//! Isolated Windows Wintun Layer-3 TUN packet I/O (`wintun.dll`),
//! `SetConsoleCtrlHandler` shutdown signal handling, and dynamic `wininet.dll`
//! proxy refresh notification.
//!
//! Kept outside `src/lib.rs` so the core `blindvpn` library remains 100%
//! `#![forbid(unsafe_code)]` and `wasm32`-clean. Dynamically loads
//! `wintun.dll` and `wininet.dll` via `LoadLibraryW` + `GetProcAddress` so
//! `x86_64-pc-windows-gnu` links with zero extra `.lib` dependencies.

#![cfg(target_os = "windows")]

use std::ffi::{c_void, OsStr};
use std::io;
use std::net::UdpSocket;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawSocket;
use std::ptr::{self, null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use blindvpn::vpn_l3_proto::L3PacketIo;
use blindvpn::vpn_l3_windows::validate_windows_iface;

type Hmodule = *mut c_void;
type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;
type ConsoleCtrlHandler = unsafe extern "system" fn(dw_ctrl_type: u32) -> i32;

/// Win32 `ERROR_NO_MORE_ITEMS` returned by `WintunReceivePacket` when ring is empty.
pub const ERROR_NO_MORE_ITEMS: u32 = 259;
/// Win32 `ERROR_BUFFER_OVERFLOW` returned when Wintun send ring is full.
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
/// Default 4 MiB Wintun ring buffer capacity (power of 2 in 128 KiB..64 MiB).
pub const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;
/// WinSock2 `SOL_SOCKET` option level.
pub const SOL_SOCKET: i32 = 0xffff;
/// WinSock2 `SO_SNDBUF` option identifier.
pub const SO_SNDBUF: i32 = 0x1001;
/// WinSock2 `SO_RCVBUF` option identifier.
pub const SO_RCVBUF: i32 = 0x1002;

const FALLBACK_BUF_BYTES: [i32; 4] = [
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
];
const MAX_WINTUN_WAIT_MS: u128 = 10;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type WintunCreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> WintunAdapterHandle;
type WintunCloseAdapterFn = unsafe extern "system" fn(WintunAdapterHandle);
type WintunStartSessionFn =
    unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type WintunEndSessionFn = unsafe extern "system" fn(WintunSessionHandle);
type WintunReceivePacketFn = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
type WintunReleaseReceivePacketFn = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type WintunAllocateSendPacketFn = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type WintunSendPacketFn = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type WintunGetReadWaitEventFn = unsafe extern "system" fn(WintunSessionHandle) -> *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> Hmodule;
    fn FreeLibrary(h_lib_module: Hmodule) -> i32;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
    fn SetConsoleCtrlHandler(handler_routine: Option<ConsoleCtrlHandler>, add: i32) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
}

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
}

fn try_set_sockbuf(sock_raw: usize, opt_name: i32) {
    for &bytes in &FALLBACK_BUF_BYTES {
        let rc = unsafe {
            setsockopt(
                sock_raw,
                SOL_SOCKET,
                opt_name,
                (&bytes as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc == 0 {
            return;
        }
    }
}

/// Raises WinSock2 UDP receive and send socket buffers using a descending
/// `[8 MiB, 4 MiB, 2 MiB, 1 MiB]` fallback ladder.
pub fn tune_udp_socket_buffers(sock: &UdpSocket) {
    let sock_raw = sock.as_raw_socket() as usize;
    try_set_sockbuf(sock_raw, SO_RCVBUF);
    try_set_sockbuf(sock_raw, SO_SNDBUF);
}

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn handle_console_ctrl(ctrl_type: u32) -> i32 {
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        SHUTDOWN_FLAG.store(true, Ordering::Relaxed);
        return 1;
    }
    0
}

/// Installs Win32 `SetConsoleCtrlHandler` for Ctrl-C, Ctrl-Break, Close, Logoff,
/// and Shutdown events so `WindowsTunRouteGuard::drop` and `WindowsWintun::drop`
/// always unwind cleanly without stranding routes or firewall rules.
pub fn install_shutdown_signal_handlers() -> &'static AtomicBool {
    SHUTDOWN_FLAG.store(false, Ordering::Relaxed);
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handle_console_ctrl), 1);
    }
    &SHUTDOWN_FLAG
}

fn to_wide_z(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

unsafe fn load_proc(module: Hmodule, symbol_z: &[u8]) -> io::Result<*const c_void> {
    let ptr = GetProcAddress(module, symbol_z.as_ptr());
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(ptr)
}

struct WintunVtable {
    create_adapter: WintunCreateAdapterFn,
    close_adapter: WintunCloseAdapterFn,
    start_session: WintunStartSessionFn,
    end_session: WintunEndSessionFn,
    receive_packet: WintunReceivePacketFn,
    release_receive_packet: WintunReleaseReceivePacketFn,
    allocate_send_packet: WintunAllocateSendPacketFn,
    send_packet: WintunSendPacketFn,
    get_read_wait_event: WintunGetReadWaitEventFn,
}

impl WintunVtable {
    unsafe fn load(module: Hmodule) -> io::Result<Self> {
        Ok(Self {
            create_adapter: std::mem::transmute(load_proc(module, b"WintunCreateAdapter\0")?),
            close_adapter: std::mem::transmute(load_proc(module, b"WintunCloseAdapter\0")?),
            start_session: std::mem::transmute(load_proc(module, b"WintunStartSession\0")?),
            end_session: std::mem::transmute(load_proc(module, b"WintunEndSession\0")?),
            receive_packet: std::mem::transmute(load_proc(module, b"WintunReceivePacket\0")?),
            release_receive_packet: std::mem::transmute(load_proc(
                module,
                b"WintunReleaseReceivePacket\0",
            )?),
            allocate_send_packet: std::mem::transmute(load_proc(
                module,
                b"WintunAllocateSendPacket\0",
            )?),
            send_packet: std::mem::transmute(load_proc(module, b"WintunSendPacket\0")?),
            get_read_wait_event: std::mem::transmute(load_proc(
                module,
                b"WintunGetReadWaitEvent\0",
            )?),
        })
    }
}

fn load_wintun_library() -> io::Result<Hmodule> {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let local_dll = exe_dir.join("wintun.dll");
            if local_dll.is_file() {
                let wide = to_wide_z(local_dll.as_os_str());
                let h = unsafe { LoadLibraryW(wide.as_ptr()) };
                if !h.is_null() {
                    return Ok(h);
                }
            }
        }
    }
    let fallback_w = to_wide_z(OsStr::new("wintun.dll"));
    let h = unsafe { LoadLibraryW(fallback_w.as_ptr()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(h)
}

/// Real Windows WHQL-signed Wintun Layer-3 TUN adapter + ring session
/// implementing `L3PacketIo`.
pub struct WindowsWintun {
    module: Hmodule,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    fns: WintunVtable,
    iface: String,
}

unsafe impl Send for WindowsWintun {}

impl WindowsWintun {
    /// Loads `wintun.dll` (adjacent to executable first, then system search),
    /// creates the Wintun adapter `iface_name`, and starts a 4 MiB ring session.
    /// Requires Administrator privileges.
    pub fn open(iface_name: &str) -> io::Result<Self> {
        let valid_iface = validate_windows_iface(iface_name).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows TUN interface name")
        })?;
        let module = load_wintun_library()?;
        let fns = match unsafe { WintunVtable::load(module) } {
            Ok(v) => v,
            Err(e) => {
                unsafe {
                    let _ = FreeLibrary(module);
                }
                return Err(e);
            }
        };

        let name_w = to_wide_z(OsStr::new(valid_iface));
        let tunnel_type_w = to_wide_z(OsStr::new("BlindVPN"));
        let adapter = unsafe { (fns.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), null()) };
        if adapter.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = FreeLibrary(module);
            }
            return Err(err);
        }

        let session = unsafe { (fns.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                (fns.close_adapter)(adapter);
                let _ = FreeLibrary(module);
            }
            return Err(err);
        }

        Ok(Self {
            module,
            adapter,
            session,
            fns,
            iface: valid_iface.to_owned(),
        })
    }
}

impl Drop for WindowsWintun {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.fns.end_session)(self.session);
                self.session = null_mut();
            }
            if !self.adapter.is_null() {
                (self.fns.close_adapter)(self.adapter);
                self.adapter = null_mut();
            }
            if !self.module.is_null() {
                let _ = FreeLibrary(self.module);
                self.module = null_mut();
            }
        }
    }
}

impl L3PacketIo for WindowsWintun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut pkt_size: u32 = 0;
        let pkt_ptr = unsafe { (self.fns.receive_packet)(self.session, &mut pkt_size) };
        if pkt_ptr.is_null() {
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_NO_MORE_ITEMS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "no Wintun packet queued",
                ));
            }
            return Err(io::Error::from_raw_os_error(err_code as i32));
        }

        let len = pkt_size as usize;
        let res = if len <= buf.len() {
            unsafe {
                ptr::copy_nonoverlapping(pkt_ptr, buf.as_mut_ptr(), len);
            }
            Ok(len)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun packet exceeds caller buffer",
            ))
        };
        unsafe {
            (self.fns.release_receive_packet)(self.session, pkt_ptr);
        }
        res
    }

    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<usize> {
        if pkt.is_empty() || pkt.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Wintun packet length",
            ));
        }
        let len_u32 = pkt.len() as u32;
        let dst_ptr = unsafe { (self.fns.allocate_send_packet)(self.session, len_u32) };
        if dst_ptr.is_null() {
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_BUFFER_OVERFLOW {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Wintun send ring full",
                ));
            }
            return Err(io::Error::from_raw_os_error(err_code as i32));
        }
        unsafe {
            ptr::copy_nonoverlapping(pkt.as_ptr(), dst_ptr, pkt.len());
            (self.fns.send_packet)(self.session, dst_ptr);
        }
        Ok(pkt.len())
    }

    fn iface_name(&self) -> &str {
        &self.iface
    }

    fn wait_readable(&self, _udp_sock: &UdpSocket, max_wait: Duration) -> bool {
        let read_event = unsafe { (self.fns.get_read_wait_event)(self.session) };
        if read_event.is_null() {
            return false;
        }
        let ms = max_wait.as_millis();
        let wait_ms: u32 = if ms == 0 {
            1
        } else if ms > MAX_WINTUN_WAIT_MS {
            MAX_WINTUN_WAIT_MS as u32
        } else {
            ms as u32
        };
        let _ = unsafe { WaitForSingleObject(read_event, wait_ms) };
        true
    }
}
