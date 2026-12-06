//! Isolated macOS Darwin `PF_SYSTEM` kernel `utun` (`CTLIOCGINFO` +
//! `O_NONBLOCK`) L3 packet I/O and async-signal-safe shutdown handlers.
//!
//! Kept outside `src/lib.rs` so the core `blindvpn` library remains 100%
//! `#![forbid(unsafe_code)]` and `wasm32`-clean.

#![cfg(target_os = "macos")]

use std::ffi::{c_int, c_short, c_ulong, c_void};
use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use blindvpn::vpn_l3_proto::{L3PacketIo, MAX_L3_PACKET_LEN};

pub const PF_SYSTEM: c_int = 32;
pub const AF_SYSTEM: u8 = 32;
pub const SOCK_DGRAM: c_int = 2;
pub const SYSPROTO_CONTROL: c_int = 2;
pub const AF_SYS_CONTROL: u16 = 2;
pub const CTLIOCGINFO: c_ulong = 0xc064_4e03;
pub const UTUN_OPT_IFNAME: c_int = 2;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const O_NONBLOCK: c_int = 0x0004;
pub const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 30;
pub const SOL_SOCKET: c_int = 0xffff;
pub const SO_SNDBUF: c_int = 0x1001;
pub const SO_RCVBUF: c_int = 0x1002;

const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const POLLIN: c_short = 0x0001;
const FALLBACK_BUF_BYTES: [c_int; 4] = [
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
];

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::Relaxed);
}

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockAddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, address: *const c_void, address_len: u32) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *mut c_void,
        option_len: *mut u32,
    ) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *const c_void,
        option_len: u32,
    ) -> c_int;
    fn poll(fds: *mut PollFd, nfds: u32, timeout: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

fn try_set_sockbuf(fd: c_int, opt_name: c_int) {
    for &bytes in &FALLBACK_BUF_BYTES {
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                opt_name,
                (&bytes as *const c_int).cast::<c_void>(),
                std::mem::size_of::<c_int>() as u32,
            )
        };
        if rc == 0 {
            return;
        }
    }
}

/// Raises Darwin kernel UDP receive and send socket buffers using a descending
/// `[8 MiB, 4 MiB, 2 MiB, 1 MiB]` fallback ladder so `ENOBUFS` on default
/// `kern.ipc.maxsockbuf` degrades cleanly without failing.
pub fn tune_udp_socket_buffers(sock: &UdpSocket) {
    let fd = sock.as_raw_fd();
    try_set_sockbuf(fd, SO_RCVBUF);
    try_set_sockbuf(fd, SO_SNDBUF);
}

/// Installs async-signal-safe `SIGINT` and `SIGTERM` handlers that flip a
/// static `AtomicBool` so `MacosTunRouteGuard::drop` always cleans up routes,
/// DNS, and `pf` anchor rules on Ctrl-C or `kill -TERM`.
pub fn install_shutdown_signal_handlers() -> &'static AtomicBool {
    SHUTDOWN_FLAG.store(false, Ordering::Relaxed);
    unsafe {
        let _ = signal(SIGINT, handle_shutdown_signal);
        let _ = signal(SIGTERM, handle_shutdown_signal);
    }
    &SHUTDOWN_FLAG
}

/// Real macOS Darwin kernel `utun` device implementing `L3PacketIo` with
/// 4-byte big-endian BSD AF framing (`AF_INET = 2`, `AF_INET6 = 30`).
pub struct MacosKernelTun {
    fd: OwnedFd,
    iface: String,
}

impl MacosKernelTun {
    /// Opens the next free `utunN` interface (`sc_unit = 0`), resolves the
    /// assigned `utunN` name via `getsockopt(UTUN_OPT_IFNAME)`, and sets `O_NONBLOCK`.
    /// Requires root privileges on macOS.
    pub fn open() -> io::Result<Self> {
        let raw_fd = unsafe { socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0u8; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

        if unsafe { ioctl(fd.as_raw_fd(), CTLIOCGINFO, &mut info as *mut CtlInfo) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = SockAddrCtl {
            sc_len: std::mem::size_of::<SockAddrCtl>() as u8,
            sc_family: AF_SYSTEM,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0u32; 5],
        };
        if unsafe {
            connect(
                fd.as_raw_fd(),
                &addr as *const SockAddrCtl as *const c_void,
                std::mem::size_of::<SockAddrCtl>() as u32,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            getsockopt(
                fd.as_raw_fd(),
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr() as *mut c_void,
                &mut name_len as *mut u32,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let bounded = (name_len as usize).min(name_buf.len());
        let nul_pos = name_buf[..bounded]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(bounded);
        let iface = String::from_utf8_lossy(&name_buf[..nul_pos]).into_owned();
        if !iface.starts_with("utun") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned unexpected utun interface name",
            ));
        }

        let flags = unsafe { fcntl(fd.as_raw_fd(), F_GETFL, 0) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { fcntl(fd.as_raw_fd(), F_SETFL, flags | O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd, iface })
    }
}

/// Encodes a raw IPv4 or IPv6 L3 packet into a Darwin `utun` frame with a
/// 4-byte big-endian BSD address family header (`AF_INET = 2`, `AF_INET6 = 30`).
pub fn encode_utun_frame(pkt: &[u8], out: &mut [u8]) -> io::Result<usize> {
    if pkt.is_empty() || pkt.len() > MAX_L3_PACKET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid packet length",
        ));
    }
    let af = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => AF_INET,
        6 if pkt.len() >= 40 => AF_INET6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IP packet version",
            ))
        }
    };
    let total = 4 + pkt.len();
    if out.len() < total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "utun frame buffer too small",
        ));
    }
    out[..4].copy_from_slice(&af.to_be_bytes());
    out[4..total].copy_from_slice(pkt);
    Ok(total)
}

/// Decodes a Darwin `utun` frame by validating its 4-byte big-endian BSD
/// address family header (`AF_INET = 2`, `AF_INET6 = 30`) and IP payload.
pub fn decode_utun_frame(raw: &[u8], out: &mut [u8]) -> io::Result<usize> {
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "caller buffer is empty",
        ));
    }
    let n = raw.len();
    if n <= 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short utun packet missing 4-byte AF header",
        ));
    }
    let af = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if af != AF_INET && af != AF_INET6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported utun address family header",
        ));
    }
    let payload_len = n - 4;
    let ver = raw[4] >> 4;
    let valid_ver = (af == AF_INET && ver == 4 && payload_len >= 20)
        || (af == AF_INET6 && ver == 6 && payload_len >= 40);
    if !valid_ver {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun AF header does not match IP payload",
        ));
    }
    if payload_len > out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "utun packet exceeds caller buffer",
        ));
    }
    out[..payload_len].copy_from_slice(&raw[4..n]);
    Ok(payload_len)
}

impl L3PacketIo for MacosKernelTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "caller buffer is empty",
            ));
        }
        let mut raw = [0u8; 4 + MAX_L3_PACKET_LEN];
        let read_cap = raw.len().min(4usize.saturating_add(buf.len()));
        let rc = unsafe { read(self.fd.as_raw_fd(), raw.as_mut_ptr() as *mut c_void, read_cap) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = rc as usize;
        if n > raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "utun read exceeded buffer capacity",
            ));
        }
        decode_utun_frame(&raw[..n], buf)
    }

    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<usize> {
        let mut raw = [0u8; 4 + MAX_L3_PACKET_LEN];
        let frame_len = encode_utun_frame(pkt, &mut raw)?;
        let rc = unsafe {
            write(
                self.fd.as_raw_fd(),
                raw.as_ptr() as *const c_void,
                frame_len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let written = rc as usize;
        if written <= 4 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short utun write",
            ));
        }
        Ok(written - 4)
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
                fd: self.fd.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: udp_sock.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
        ];
        let _ = unsafe { poll(fds.as_mut_ptr(), fds.len() as u32, timeout_ms) };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_utun_frames_and_deframes_ipv4_and_ipv6_without_linux_af_confusion() {
        let mut v4_pkt = [0u8; 20];
        v4_pkt[0] = 0x45;
        v4_pkt[12..16].copy_from_slice(&[10, 66, 0, 2]);
        v4_pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);

        let mut frame = [0u8; 64];
        let v4_len = encode_utun_frame(&v4_pkt, &mut frame).expect("encode v4");
        assert_eq!(v4_len, 24);
        assert_eq!(&frame[..4], &[0, 0, 0, 2]);

        let mut out = [0u8; 64];
        let decoded_v4 = decode_utun_frame(&frame[..v4_len], &mut out).expect("decode v4");
        assert_eq!(decoded_v4, 20);
        assert_eq!(&out[..20], &v4_pkt);

        let mut v6_pkt = [0u8; 40];
        v6_pkt[0] = 0x60;
        v6_pkt[8..24].copy_from_slice(&[0xfd, 0x66, 0xb1, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6_pkt[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);

        let v6_len = encode_utun_frame(&v6_pkt, &mut frame).expect("encode v6");
        assert_eq!(v6_len, 44);
        assert_eq!(&frame[..4], &[0, 0, 0, 30]);
        assert_ne!(&frame[..4], &[0, 0, 0, 10]);

        let decoded_v6 = decode_utun_frame(&frame[..v6_len], &mut out).expect("decode v6");
        assert_eq!(decoded_v6, 40);
        assert_eq!(&out[..40], &v6_pkt);

        let mut linux_v6 = [0u8; 44];
        linux_v6[..4].copy_from_slice(&10u32.to_be_bytes());
        linux_v6[4..44].copy_from_slice(&v6_pkt);
        assert!(decode_utun_frame(&linux_v6, &mut out).is_err());

        let mut mismatched = [0u8; 44];
        mismatched[..4].copy_from_slice(&AF_INET.to_be_bytes());
        mismatched[4..44].copy_from_slice(&v6_pkt);
        assert!(decode_utun_frame(&mismatched, &mut out).is_err());
    }
}
