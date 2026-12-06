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

const O_NONBLOCK: c_int = 0x800;
const EINVAL: c_int = 22;
const TUNSETIFF: u64 = 0x4004_54ca;
const TUNGETFEATURES: u64 = 0x8004_54cf;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
/// Linux TUN multi-queue attach flag (`<linux/if_tun.h>`).
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// Linux TUN virtio-net offload header flag (`<linux/if_tun.h>`).
pub const IFF_VNET_HDR: u16 = 0x4000;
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
    assert!(size_of::<[u64; 16]>() == 128);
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
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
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
    /// Opens `/dev/net/tun` with `O_NONBLOCK` and attaches to `iface_name` (e.g. `"bvpn0"`).
    /// Requires `CAP_NET_ADMIN` (or root). Fails closed on invalid interface name or ioctl error.
    pub fn open(iface_name: &str) -> io::Result<Self> {
        let trimmed = validate_tun_iface_name(iface_name)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open("/dev/net/tun")?;
        let actual_name = try_tunsetiff(&file, trimmed, IFF_TUN | IFF_NO_PI)?;
        let tun = Self {
            file,
            iface: actual_name,
            vnet_hdr: false,
        };
        let _ = set_tun_offload_probe(&tun);
        let _ = (Self::open_multi_queue, bind_reuseport_udp);
        Ok(tun)
    }

    /// Opens `/dev/net/tun` with `IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE` (plus
    /// `IFF_VNET_HDR` when requested), falling back cleanly on `EINVAL` for
    /// older kernels lacking `IFF_VNET_HDR` or `IFF_MULTI_QUEUE`.
    pub fn open_multi_queue(iface: &str, enable_vnet_hdr: bool) -> io::Result<Self> {
        let trimmed = validate_tun_iface_name(iface)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open("/dev/net/tun")?;

        let base_flags = IFF_TUN | IFF_NO_PI;
        let mq_flags = base_flags | IFF_MULTI_QUEUE;
        let (actual_name, vnet_hdr) = if enable_vnet_hdr {
            match try_tunsetiff(&file, trimmed, mq_flags | IFF_VNET_HDR) {
                Ok(name) => (name, true),
                Err(err) if err.raw_os_error() == Some(EINVAL) => {
                    match try_tunsetiff(&file, trimmed, mq_flags) {
                        Ok(name) => (name, false),
                        Err(err2) if err2.raw_os_error() == Some(EINVAL) => {
                            (try_tunsetiff(&file, trimmed, base_flags)?, false)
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

        let tun = Self {
            file,
            iface: actual_name,
            vnet_hdr,
        };
        let _ = set_tun_offload_probe(&tun);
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

/// Probes the kernel TUN device feature bitmask (`TUNGETFEATURES`) without
/// altering `IFF_NO_PI` framing. Returns the supported offload/device flags.
pub fn set_tun_offload_probe(tun: &LinuxKernelTun) -> io::Result<u32> {
    let mut features: u32 = 0;
    let _ = tun.vnet_hdr_enabled();
    let rc = unsafe { ioctl(tun.raw_fd(), TUNGETFEATURES, &mut features as *mut u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(features)
}

impl L3PacketIo for LinuxKernelTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }

    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<usize> {
        self.file.write(pkt)
    }

    fn iface_name(&self) -> &str {
        &self.iface
    }

    fn wait_readable(&self, udp_sock: &UdpSocket, max_wait: Duration) -> bool {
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
        let _ = unsafe { poll(fds.as_mut_ptr(), fds.len(), timeout_ms) };
        true
    }
}

