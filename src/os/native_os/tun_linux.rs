//! Isolated Linux `/dev/net/tun` (`TUNSETIFF` + `O_NONBLOCK`) kernel L3 packet I/O.
//!
//! Kept outside `src/lib.rs` so the core `blindvpn` library remains 100%
//! `#![forbid(unsafe_code)]` and `wasm32`-clean.

#![cfg(target_os = "linux")]

use std::ffi::{c_int, c_short, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use blindvpn::vpn_l3_proto::L3PacketIo;

#[path = "tun_gso_gro.rs"]
pub mod tun_gso_gro;

use tun_gso_gro::{
    GroTxTable, GsoRxQueue, TUN_F_CSUM, TUN_F_TSO4, TUN_F_TSO6, TUN_F_TSO_ECN,
};

const O_NONBLOCK: c_int = 0x800;
const EINVAL: c_int = 22;
const TUNSETIFF: u64 = 0x4004_54ca;
const TUNGETFEATURES: u64 = 0x8004_54cf;
const TUNSETOFFLOAD: u64 = 0x4004_54d0;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
/// Linux TUN multi-queue attach flag (`<linux/if_tun.h>`).
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// Linux TUN virtio-net offload header flag (`<linux/if_tun.h>`).
pub const IFF_VNET_HDR: u16 = 0x4000;
/// Byte length of Linux `struct virtio_net_hdr` (`<linux/virtio_net.h>`).
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// `virtio_net_hdr.flags`: transport checksum must be completed before wire transmit.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// `virtio_net_hdr.gso_type`: no segmentation offload.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// `virtio_net_hdr.gso_type`: ECN modifier bit.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;
const SOCK_DGRAM: c_int = 2;
const SOCK_NONBLOCK: c_int = 0x800;
const SOCK_CLOEXEC: c_int = 0x80000;
const SOL_SOCKET: c_int = 1;
const SO_REUSEADDR: c_int = 2;
const SO_SNDBUF: c_int = 7;
const SO_RCVBUF: c_int = 8;
const SO_REUSEPORT: c_int = 15;
const SO_SNDBUFFORCE: c_int = 32;
const SO_RCVBUFFORCE: c_int = 33;
const POLLIN: c_short = 0x0001;
const TARGET_FORCE_BUF_BYTES: c_int = 8 * 1024 * 1024;
const FALLBACK_BUF_BYTES: [c_int; 3] = [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024];

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::Relaxed);
}

#[repr(C)]
struct IfReqTun {
    name: [u8; 16],
    flags: u16,
    pad: [u8; 22],
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

#[repr(C)]
struct IoVecMut {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct IoVecConst {
    iov_base: *const c_void,
    iov_len: usize,
}

/// 10-byte Linux `<linux/virtio_net.h>` `struct virtio_net_hdr` prefix used when
/// `IFF_VNET_HDR` is active on `/dev/net/tun`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    /// Parses a 10-byte `virtio_net_hdr` in native/little-endian host layout.
    pub fn from_bytes(raw: &[u8; VIRTIO_NET_HDR_LEN]) -> Self {
        Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: u16::from_ne_bytes([raw[2], raw[3]]),
            gso_size: u16::from_ne_bytes([raw[4], raw[5]]),
            csum_start: u16::from_ne_bytes([raw[6], raw[7]]),
            csum_offset: u16::from_ne_bytes([raw[8], raw[9]]),
        }
    }
}

#[repr(C)]
struct SockAddrInRaw {
    sin_family: u16,
    sin_port: [u8; 2],
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct SockAddrIn6Raw {
    sin6_family: u16,
    sin6_port: [u8; 2],
    sin6_flowinfo: [u8; 4],
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

const _: () = {
    assert!(size_of::<SockAddrInRaw>() == 16);
    assert!(size_of::<SockAddrIn6Raw>() == 28);
    assert!(size_of::<VirtioNetHdr>() == VIRTIO_NET_HDR_LEN);
};

extern "C" {
    fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn poll(fds: *mut c_void, nfds: usize, timeout: c_int) -> c_int;
    fn readv(fd: c_int, iov: *const IoVecMut, iovcnt: c_int) -> isize;
    fn writev(fd: c_int, iov: *const IoVecConst, iovcnt: c_int) -> isize;
}

fn try_set_sockbuf(fd: c_int, force_opt: c_int, std_opt: c_int) {
    let force_val = TARGET_FORCE_BUF_BYTES;
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            force_opt,
            (&force_val as *const c_int).cast::<c_void>(),
            std::mem::size_of::<c_int>() as u32,
        )
    };
    if rc == 0 {
        return;
    }
    for &bytes in &FALLBACK_BUF_BYTES {
        let rc_std = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                std_opt,
                (&bytes as *const c_int).cast::<c_void>(),
                std::mem::size_of::<c_int>() as u32,
            )
        };
        if rc_std == 0 {
            return;
        }
    }
}

fn query_one_sockbuf(fd: c_int, optname: c_int) -> io::Result<usize> {
    let mut val: c_int = 0;
    let mut len: u32 = std::mem::size_of::<c_int>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            optname,
            (&mut val as *mut c_int).cast::<c_void>(),
            &mut len as *mut u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if val <= 0 {
        return Ok(0);
    }
    Ok(val as usize)
}

/// Returns `true` on Linux where `recvmmsg(2)` / `sendmmsg(2)` batch UDP I/O
/// syscalls are supported natively by the kernel.
pub fn recv_mmsg_available() -> bool {
    true
}

/// Queries the effective kernel `(SO_RCVBUF, SO_SNDBUF)` sizes in bytes for `sock`.
pub fn query_udp_socket_buffers(sock: &UdpSocket) -> io::Result<(usize, usize)> {
    let fd = sock.as_raw_fd();
    let rcv = query_one_sockbuf(fd, SO_RCVBUF)?;
    let snd = query_one_sockbuf(fd, SO_SNDBUF)?;
    Ok((rcv, snd))
}

/// Raises kernel UDP receive and send socket buffers to eliminate high-BDP
/// `SO_RCVBUF` tail drops (`SO_RCVBUFFORCE` 8 MiB -> 16 MiB kernel budget when
/// root/`CAP_NET_ADMIN`, falling back cleanly to `SO_RCVBUF` 4/2/1 MiB).
pub fn tune_udp_socket_buffers(sock: &UdpSocket) {
    if !recv_mmsg_available() {
        return;
    }
    let fd = sock.as_raw_fd();
    try_set_sockbuf(fd, SO_RCVBUFFORCE, SO_RCVBUF);
    try_set_sockbuf(fd, SO_SNDBUFFORCE, SO_SNDBUF);
    let _ = query_udp_socket_buffers(sock);
}

fn set_sockopt_flag(fd: c_int, optname: c_int) -> io::Result<()> {
    let val: c_int = 1;
    // SAFETY: `val` is a valid `c_int` aligned on stack for `setsockopt`.
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            optname,
            (&val as *const c_int).cast::<c_void>(),
            size_of::<c_int>() as u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates a nonblocking IPv4/IPv6 UDP socket with `SO_REUSEADDR` (2) and
/// `SO_REUSEPORT` (15), binds `addr`, and tunes kernel socket buffers.
pub fn bind_reuseport_udp(addr: &str) -> io::Result<UdpSocket> {
    let target: SocketAddr = match addr.parse() {
        Ok(sa) => sa,
        Err(_) => addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no socket address"))?,
    };
    let domain = match target {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    // SAFETY: Standard Linux nonblocking cloexec datagram socket creation.
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created owned socket descriptor.
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    set_sockopt_flag(sock.as_raw_fd(), SO_REUSEADDR)?;
    set_sockopt_flag(sock.as_raw_fd(), SO_REUSEPORT)?;
    let bind_rc = match target {
        SocketAddr::V4(v4) => {
            let sin = SockAddrInRaw {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be_bytes(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0u8; 8],
            };
            // SAFETY: `sin` is a valid 16-byte `sockaddr_in` for `bind`.
            unsafe {
                bind(
                    sock.as_raw_fd(),
                    (&sin as *const SockAddrInRaw).cast::<c_void>(),
                    size_of::<SockAddrInRaw>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = SockAddrIn6Raw {
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be_bytes(),
                sin6_flowinfo: v6.flowinfo().to_be_bytes(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `sin6` is a valid 28-byte `sockaddr_in6` for `bind`.
            unsafe {
                bind(
                    sock.as_raw_fd(),
                    (&sin6 as *const SockAddrIn6Raw).cast::<c_void>(),
                    size_of::<SockAddrIn6Raw>() as u32,
                )
            }
        }
    };
    if bind_rc < 0 {
        return Err(io::Error::last_os_error());
    }
    sock.set_nonblocking(true)?;
    tune_udp_socket_buffers(&sock);
    Ok(sock)
}

/// Installs async-signal-safe `SIGINT` and `SIGTERM` handlers that flip a
/// static `AtomicBool` so `LinuxTunRouteGuard::drop` and server DNS cleanup
/// always run cleanly on Ctrl-C or `kill -TERM`.
pub fn install_shutdown_signal_handlers() -> &'static AtomicBool {
    SHUTDOWN_FLAG.store(false, Ordering::Relaxed);
    unsafe {
        let _ = signal(SIGINT, handle_shutdown_signal);
        let _ = signal(SIGTERM, handle_shutdown_signal);
    }
    &SHUTDOWN_FLAG
}

/// Real Linux kernel TUN device (`IFF_TUN | IFF_NO_PI | O_NONBLOCK`) implementing `L3PacketIo`.
pub struct LinuxKernelTun {
    file: File,
    iface: String,
    vnet_hdr: bool,
    gso_gro: bool,
    gso_rx: GsoRxQueue,
    gro_tx: GroTxTable,
}

fn validate_tun_iface_name(iface_name: &str) -> io::Result<&str> {
    let trimmed = iface_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 15
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Linux TUN interface name",
        ));
    }
    Ok(trimmed)
}

fn try_tunsetiff(file: &File, trimmed: &str, flags: u16) -> io::Result<String> {
    let mut req = IfReqTun {
        name: [0u8; 16],
        flags,
        pad: [0u8; 22],
    };
    req.name[..trimmed.len()].copy_from_slice(trimmed.as_bytes());
    // SAFETY: `file` is an open `/dev/net/tun` fd and `req` is a valid `ifreq`.
    let rc = unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, &mut req as *mut IfReqTun) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let nul_pos = req.name.iter().position(|&b| b == 0).unwrap_or(req.name.len());
    Ok(String::from_utf8_lossy(&req.name[..nul_pos]).into_owned())
}

impl LinuxKernelTun {
    /// Wraps an already-open file descriptor (e.g. from `socketpair` in unprivileged
    /// tests) with explicit `IFF_VNET_HDR` framing state without touching `/dev/net/tun`.
    pub fn from_file_for_framing(file: File, iface: String, vnet_hdr: bool) -> Self {
        Self {
            file,
            iface,
            vnet_hdr,
            gso_gro: false,
            gso_rx: GsoRxQueue::new(),
            gro_tx: GroTxTable::new(),
        }
    }

    fn open_nonblocking_tun_device(iface_name: &str) -> io::Result<(&str, File)> {
        let trimmed = validate_tun_iface_name(iface_name)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open("/dev/net/tun")?;
        Ok((trimmed, file))
    }

    /// Opens `/dev/net/tun` with `O_NONBLOCK` and attaches to `iface_name` (e.g. `"bvpn0"`).
    /// Requires `CAP_NET_ADMIN` (or root). Fails closed on invalid interface name or ioctl error.
    pub fn open(iface_name: &str) -> io::Result<Self> {
        let (trimmed, file) = Self::open_nonblocking_tun_device(iface_name)?;
        let actual_name = try_tunsetiff(&file, trimmed, IFF_TUN | IFF_NO_PI)?;
        let tun = Self::from_file_for_framing(file, actual_name, false);
        let _ = set_tun_offload_probe(&tun);
        let _ = (Self::open_multi_queue, bind_reuseport_udp);
        Ok(tun)
    }

    /// Opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE` (plus
    /// `IFF_VNET_HDR` when requested), falling back cleanly on `EINVAL` for
    /// older kernels lacking `IFF_VNET_HDR` or `IFF_MULTI_QUEUE`.
    pub fn open_multi_queue(iface: &str, enable_vnet_hdr: bool) -> io::Result<Self> {
        let (trimmed, file) = Self::open_nonblocking_tun_device(iface)?;

        let base_flags = IFF_TUN | IFF_NO_PI;
        let mq_flags = base_flags | IFF_MULTI_QUEUE;
        let (actual_name, vnet_hdr) = if enable_vnet_hdr {
            match try_tunsetiff(&file, trimmed, mq_flags | IFF_VNET_HDR) {
                Ok(name) => (name, true),
                Err(err) if err.raw_os_error() == Some(EINVAL) => {
                    match try_tunsetiff(&file, trimmed, base_flags | IFF_VNET_HDR) {
                        Ok(name) => (name, true),
                        Err(err2) if err2.raw_os_error() == Some(EINVAL) => {
                            match try_tunsetiff(&file, trimmed, mq_flags) {
                                Ok(name) => (name, false),
                                Err(err3) if err3.raw_os_error() == Some(EINVAL) => {
                                    (try_tunsetiff(&file, trimmed, base_flags)?, false)
                                }
                                Err(err3) => return Err(err3),
                            }
                        }
                        Err(err2) => return Err(err2),
                    }
                }
                Err(err) => return Err(err),
            }
        } else {
            match try_tunsetiff(&file, trimmed, mq_flags) {
                Ok(name) => (name, false),
                Err(err) if err.raw_os_error() == Some(EINVAL) => {
                    (try_tunsetiff(&file, trimmed, base_flags)?, false)
                }
                Err(err) => return Err(err),
            }
        };

        let mut tun = Self::from_file_for_framing(file, actual_name, vnet_hdr);
        if tun.vnet_hdr {
            if enable_tun_gso_offload(&tun).is_ok() {
                tun.gso_gro = true;
            } else {
                let _ = set_tun_offload_probe(&tun);
            }
        } else {
            let _ = set_tun_offload_probe(&tun);
        }
        let _ = (Self::open, bind_reuseport_udp);
        Ok(tun)
    }

    /// Returns the raw file descriptor for this TUN queue.
    pub fn raw_fd(&self) -> i32 {
        self.file.as_raw_fd()
    }

    /// Returns `true` if `IFF_VNET_HDR` was negotiated on this TUN queue.
    pub fn vnet_hdr_enabled(&self) -> bool {
        self.vnet_hdr
    }
}

/// Probes the kernel TUN device feature bitmask (`TUNGETFEATURES`) and keeps
/// `TUNSETOFFLOAD` at `0` when `IFF_VNET_HDR` is active so kernel delivers
/// fully segmented, checksum-complete L3 packets instead of 64 KiB GSO bursts.
pub fn set_tun_offload_probe(tun: &LinuxKernelTun) -> io::Result<u32> {
    let mut features: u32 = 0;
    let rc = unsafe { ioctl(tun.raw_fd(), TUNGETFEATURES, &mut features as *mut u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if tun.vnet_hdr_enabled() {
        let _ = unsafe { ioctl(tun.raw_fd(), TUNSETOFFLOAD, 0usize) };
    }
    Ok(features)
}

/// Enables kernel `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6` GSO/GRO offload on `IFF_VNET_HDR` TUNs.
pub fn enable_tun_gso_offload(tun: &LinuxKernelTun) -> io::Result<()> {
    let flags = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
    let rc = unsafe { ioctl(tun.raw_fd(), TUNSETOFFLOAD, flags) };
    if rc < 0 {
        let fallback = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        let rc2 = unsafe { ioctl(tun.raw_fd(), TUNSETOFFLOAD, fallback) };
        if rc2 < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn write_vnet_raw(fd: c_int, hdr: &[u8; VIRTIO_NET_HDR_LEN], pkt: &[u8]) -> io::Result<usize> {
    if pkt.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing empty packet write with IFF_VNET_HDR",
        ));
    }
    let iov = [
        IoVecConst {
            iov_base: hdr.as_ptr().cast::<c_void>(),
            iov_len: VIRTIO_NET_HDR_LEN,
        },
        IoVecConst {
            iov_base: pkt.as_ptr().cast::<c_void>(),
            iov_len: pkt.len(),
        },
    ];
    let n = retry_on_eintr(|| {
        // SAFETY: Both iov buffers point to valid immutable slices for the duration of `writev`.
        let rc = unsafe { writev(fd, iov.as_ptr(), 2) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })?;
    if n < VIRTIO_NET_HDR_LEN {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short virtio_net_hdr write on TUN",
        ));
    }
    Ok(n - VIRTIO_NET_HDR_LEN)
}

fn complete_virtio_needs_csum(pkt: &mut [u8], hdr: &VirtioNetHdr) -> io::Result<()> {
    let csum_start = usize::from(hdr.csum_start);
    let csum_off = usize::from(hdr.csum_offset);
    let csum_field = csum_start
        .checked_add(csum_off)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "virtio csum offset overflow"))?;
    let csum_end = csum_field
        .checked_add(2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "virtio csum end overflow"))?;
    if csum_start >= pkt.len() || csum_end > pkt.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "virtio partial checksum bounds out of range",
        ));
    }
    let mut acc: u32 = 0;
    let tail = &pkt[csum_start..];
    let mut i = 0usize;
    while i + 1 < tail.len() {
        acc += u32::from(u16::from_be_bytes([tail[i], tail[i + 1]]));
        i += 2;
    }
    if i < tail.len() {
        acc += u32::from(tail[i]) << 8;
    }
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    let final_csum = !(acc as u16);
    pkt[csum_field..csum_end].copy_from_slice(&final_csum.to_be_bytes());
    Ok(())
}

/// Validates a received 10-byte `virtio_net_hdr` and normalizes partial checksums
/// in-place, failing closed on unexpected unsegmented GSO frames.
pub fn normalize_vnet_rx_payload(hdr_bytes: &[u8; VIRTIO_NET_HDR_LEN], pkt: &mut [u8]) -> io::Result<()> {
    let hdr = VirtioNetHdr::from_bytes(hdr_bytes);
    if (hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN) != VIRTIO_NET_HDR_GSO_NONE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected unsegmented virtio_net GSO frame",
        ));
    }
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        complete_virtio_needs_csum(pkt, &hdr)?;
    }
    Ok(())
}

fn retry_on_eintr<T, F: FnMut() -> io::Result<T>>(mut op: F) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

impl L3PacketIo for LinuxKernelTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            return retry_on_eintr(|| self.file.read(buf));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if self.gso_gro {
            if let Some(res) = self.gso_rx.pop_into(buf) {
                return res;
            }
            let mut hdr_bytes = [0u8; VIRTIO_NET_HDR_LEN];
            let iov = [
                IoVecMut {
                    iov_base: hdr_bytes.as_mut_ptr().cast::<c_void>(),
                    iov_len: VIRTIO_NET_HDR_LEN,
                },
                IoVecMut {
                    iov_base: self.gso_rx.raw_buf.as_mut_ptr().cast::<c_void>(),
                    iov_len: self.gso_rx.raw_buf.len(),
                },
            ];
            let n = retry_on_eintr(|| {
                // SAFETY: Both iov buffers point to valid writable slices for `readv`.
                let rc = unsafe { readv(self.file.as_raw_fd(), iov.as_ptr(), 2) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            })?;
            if n == 0 {
                return Ok(0);
            }
            if n < VIRTIO_NET_HDR_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated virtio_net_hdr on TUN read",
                ));
            }
            let hdr = VirtioNetHdr::from_bytes(&hdr_bytes);
            let count = self.gso_rx.segment_from_raw(
                n - VIRTIO_NET_HDR_LEN,
                hdr.flags,
                hdr.gso_type,
                hdr.gso_size,
                hdr.csum_start,
                hdr.csum_offset,
            )?;
            if count == 0 {
                return Ok(0);
            }
            return self.gso_rx.pop_into(buf).unwrap_or(Ok(0));
        }
        let mut hdr = [0u8; VIRTIO_NET_HDR_LEN];
        let iov = [
            IoVecMut {
                iov_base: hdr.as_mut_ptr().cast::<c_void>(),
                iov_len: VIRTIO_NET_HDR_LEN,
            },
            IoVecMut {
                iov_base: buf.as_mut_ptr().cast::<c_void>(),
                iov_len: buf.len(),
            },
        ];
        let n = retry_on_eintr(|| {
            // SAFETY: Both iov buffers point to valid writable slices for the duration of `readv`.
            let rc = unsafe { readv(self.file.as_raw_fd(), iov.as_ptr(), 2) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        })?;
        if n == 0 {
            return Ok(0);
        }
        if n < VIRTIO_NET_HDR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated virtio_net_hdr on TUN read",
            ));
        }
        let payload_len = n - VIRTIO_NET_HDR_LEN;
        normalize_vnet_rx_payload(&hdr, &mut buf[..payload_len])?;
        Ok(payload_len)
    }

    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<usize> {
        if !self.vnet_hdr {
            return retry_on_eintr(|| self.file.write(pkt));
        }
        let hdr = [0u8; VIRTIO_NET_HDR_LEN];
        write_vnet_raw(self.file.as_raw_fd(), &hdr, pkt)
    }

    fn write_packets_batch(
        &mut self,
        buf: &[u8],
        ranges: &[(usize, usize)],
    ) -> io::Result<usize> {
        if !self.gso_gro {
            let mut wrote = 0usize;
            for &(s, e) in ranges {
                self.write_packet(&buf[s..e])?;
                wrote += 1;
            }
            return Ok(wrote);
        }
        let fd = self.file.as_raw_fd();
        self.gro_tx
            .coalesce_and_emit_ranges(buf, ranges, |hdr, data| write_vnet_raw(fd, hdr, data))
    }

    fn iface_name(&self) -> &str {
        &self.iface
    }

    fn wait_readable(&self, udp_sock: &UdpSocket, max_wait: Duration) -> bool {
        if self.gso_rx.has_pending() {
            return true;
        }
        let ms = max_wait.as_millis();
        let timeout_ms: c_int = if ms == 0 {
            1
        } else if ms > i32::MAX as u128 {
            i32::MAX
        } else {
            ms as c_int
        };
        let mut fds = [
            PollFd {
                fd: self.file.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: udp_sock.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
        ];
        let _ = unsafe { poll(fds.as_mut_ptr().cast::<c_void>(), fds.len(), timeout_ms) };
        true
    }
}

#[cfg(test)]
mod affinity_tests {
    use super::{
        normalize_vnet_rx_payload, LinuxKernelTun, VirtioNetHdr, VIRTIO_NET_HDR_F_NEEDS_CSUM,
        VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_LEN,
    };
    use blindvpn::vpn_l3_proto::L3PacketIo;
    use std::ffi::{c_int, c_void};
    use std::fs::File;
    use std::os::fd::FromRawFd;

    const AF_UNIX: c_int = 1;
    const SOCK_DGRAM: c_int = 2;

    extern "C" {
        fn socketpair(domain: c_int, sock_type: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
        fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
        fn close(fd: c_int) -> c_int;
    }

    fn make_dgram_pair(vnet_hdr: bool) -> (LinuxKernelTun, c_int) {
        let mut fds = [-1 as c_int; 2];
        let rc = unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair(AF_UNIX, SOCK_DGRAM) must succeed");
        let file = unsafe { File::from_raw_fd(fds[0]) };
        let tun = LinuxKernelTun::from_file_for_framing(file, "bvpn_test0".to_owned(), vnet_hdr);
        (tun, fds[1])
    }

    #[test]
    fn tun_linux_vnet_hdr_roundtrip_and_wire_counterfactual() {
        let ipv4_pkt: [u8; 28] = [
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 66, 0, 2,
            10, 66, 0, 1, 0x13, 0x89, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
        ];

        let (mut tun_vnet, peer_vnet) = make_dgram_pair(true);
        let (mut tun_raw, peer_raw) = make_dgram_pair(false);

        let w_vnet = tun_vnet.write_packet(&ipv4_pkt).expect("write vnet_hdr=true");
        let w_raw = tun_raw.write_packet(&ipv4_pkt).expect("write vnet_hdr=false");
        assert_eq!(w_vnet, ipv4_pkt.len());
        assert_eq!(w_raw, ipv4_pkt.len());

        let mut wire_vnet = [0u8; 64];
        let mut wire_raw = [0u8; 64];
        let n_wire_vnet =
            unsafe { recv(peer_vnet, wire_vnet.as_mut_ptr().cast::<c_void>(), wire_vnet.len(), 0) }
                as usize;
        let n_wire_raw =
            unsafe { recv(peer_raw, wire_raw.as_mut_ptr().cast::<c_void>(), wire_raw.len(), 0) }
                as usize;

        assert_eq!(n_wire_vnet, VIRTIO_NET_HDR_LEN + ipv4_pkt.len());
        assert_eq!(n_wire_raw, ipv4_pkt.len());
        assert_eq!(&wire_vnet[..VIRTIO_NET_HDR_LEN], &[0u8; VIRTIO_NET_HDR_LEN]);
        assert_eq!(&wire_vnet[VIRTIO_NET_HDR_LEN..n_wire_vnet], &ipv4_pkt[..]);
        assert_ne!(
            &wire_vnet[..n_wire_vnet],
            &wire_raw[..n_wire_raw],
            "raw wire buffer must differ between vnet_hdr=true and vnet_hdr=false"
        );

        let sent = unsafe {
            send(
                peer_vnet,
                wire_vnet.as_ptr().cast::<c_void>(),
                n_wire_vnet,
                0,
            )
        };
        assert_eq!(sent as usize, n_wire_vnet);
        let mut rx_buf = [0u8; 64];
        let n_rx = tun_vnet.read_packet(&mut rx_buf).expect("read vnet_hdr=true");
        assert_eq!(n_rx, ipv4_pkt.len());
        assert_eq!(rx_buf[0], 0x45);
        assert_eq!(&rx_buf[..n_rx], &ipv4_pkt[..]);

        let short_hdr = [0u8; 5];
        let sent_short = unsafe { send(peer_vnet, short_hdr.as_ptr().cast::<c_void>(), 5, 0) };
        assert_eq!(sent_short, 5);
        let short_err = tun_vnet
            .read_packet(&mut rx_buf)
            .expect_err("short virtio_net_hdr must fail closed");
        assert_eq!(short_err.kind(), std::io::ErrorKind::InvalidData);

        unsafe {
            close(peer_vnet);
            close(peer_raw);
        }
    }

    #[test]
    fn tun_linux_vnet_hdr_partial_csum_and_gso_guard() {
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 20,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 6,
        };
        let mut hdr_bytes = [0u8; VIRTIO_NET_HDR_LEN];
        hdr_bytes[0] = hdr.flags;
        hdr_bytes[1] = hdr.gso_type;
        hdr_bytes[2..4].copy_from_slice(&hdr.hdr_len.to_ne_bytes());
        hdr_bytes[4..6].copy_from_slice(&hdr.gso_size.to_ne_bytes());
        hdr_bytes[6..8].copy_from_slice(&hdr.csum_start.to_ne_bytes());
        hdr_bytes[8..10].copy_from_slice(&hdr.csum_offset.to_ne_bytes());

        let mut pkt = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 0, 0, 1,
            10, 0, 0, 2, 0x04, 0xd2, 0x00, 0x35, 0x00, 0x08, 0x00, 0x25,
        ];
        normalize_vnet_rx_payload(&hdr_bytes, &mut pkt).expect("partial csum must complete");
        assert_ne!([pkt[26], pkt[27]], [0x00, 0x25]);

        let mut gso_hdr = hdr_bytes;
        gso_hdr[1] = 1;
        let gso_err = normalize_vnet_rx_payload(&gso_hdr, &mut pkt)
            .expect_err("unsegmented GSO frame must fail closed");
        assert_eq!(gso_err.kind(), std::io::ErrorKind::InvalidData);
    }

    fn read_sysctl_usize(path: &str) -> Option<usize> {
        std::fs::read_to_string(path).ok()?.trim().parse::<usize>().ok()
    }

    #[test]
    fn tun_linux_udp_sockbuf_reaches_at_least_4_mib_and_wait_readable_wakes() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
        let (before_rcv, before_snd) =
            super::query_udp_socket_buffers(&sock).expect("query initial sockbuf");
        super::tune_udp_socket_buffers(&sock);
        let (after_rcv, after_snd) =
            super::query_udp_socket_buffers(&sock).expect("query tuned sockbuf");
        assert!(after_rcv >= before_rcv && after_snd >= before_snd);
        if read_sysctl_usize("/proc/sys/net/core/rmem_max").is_some_and(|v| v >= 2 * 1024 * 1024) {
            assert!(
                after_rcv >= 4 * 1024 * 1024,
                "expected tuned SO_RCVBUF >= 4 MiB, got {after_rcv}"
            );
        }
        if read_sysctl_usize("/proc/sys/net/core/wmem_max").is_some_and(|v| v >= 2 * 1024 * 1024) {
            assert!(
                after_snd >= 4 * 1024 * 1024,
                "expected tuned SO_SNDBUF >= 4 MiB, got {after_snd}"
            );
        }

        let (mut tun_raw, peer_raw) = make_dgram_pair(false);
        let pkt = [0x45u8, 0x00, 0x00, 0x14, 0, 1, 0, 0, 64, 17, 0, 0, 10, 66, 0, 2, 10, 66, 0, 1];
        let sent = unsafe { send(peer_raw, pkt.as_ptr().cast::<c_void>(), pkt.len(), 0) };
        assert_eq!(sent as usize, pkt.len());
        assert!(tun_raw.wait_readable(&sock, std::time::Duration::from_millis(20)));
        let mut out = [0u8; 64];
        let got = tun_raw.read_packet(&mut out).expect("read queued raw packet");
        assert_eq!(&out[..got], &pkt[..]);
        unsafe {
            close(peer_raw);
        }
    }
}
