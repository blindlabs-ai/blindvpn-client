//! Zero-dependency Linux `recvmmsg(2)` / `sendmmsg(2)` batched UDP I/O for
//! BlindVPN L3 server and client.
//!
//! Kept outside `src/lib.rs` so the core `blindvpn` library remains 100%
//! `#![forbid(unsafe_code)]` and `wasm32`-clean.

#![cfg(target_os = "linux")]

use std::ffi::{c_int, c_uint, c_void};
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::ptr;

/// Maximum datagrams transferred per `recvmmsg` / `sendmmsg` syscall.
pub const UDP_BATCH_CAP: usize = 64;

/// Per-slot datagram buffer capacity (covers 1420 B VPN MTU + wire framing).
pub const UDP_BATCH_BUF_BYTES: usize = 2048;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const MSG_DONTWAIT: c_int = 0x40;

const SOCKADDR_IN_LEN: u32 = size_of::<SockAddrIn>() as u32;
const SOCKADDR_IN6_LEN: u32 = size_of::<SockAddrIn6>() as u32;
const SOCKADDR_STORAGE_LEN: u32 = size_of::<SockAddrStorage>() as u32;
const SOCKADDR_STORAGE_PAD_BYTES: usize = 118;

/// Linux `struct iovec`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

/// Linux `struct sockaddr_in`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: [u8; 2],
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

/// Linux `struct sockaddr_in6`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: [u8; 2],
    pub sin6_flowinfo: [u8; 4],
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

/// Linux `struct sockaddr_storage` (128 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrStorage {
    pub ss_family: u16,
    pub ss_pad: [u8; SOCKADDR_STORAGE_PAD_BYTES],
    pub ss_align: usize,
}

/// Linux 64-bit `struct msghdr`.
///
/// On little-endian 64-bit Linux (`x86_64` and `aarch64`), initializing
/// `msg_iovlen = 1` and `msg_controllen = 0` produces identical memory bytes
/// for both glibc (`usize`) and musl (`i32` + 4-byte tail padding).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgHdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: c_int,
}

/// Linux 64-bit `struct mmsghdr`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MMsgHdr {
    pub msg_hdr: MsgHdr,
    pub msg_len: c_uint,
}

#[cfg(all(target_pointer_width = "64", target_endian = "little"))]
const _: () = {
    assert!(size_of::<IoVec>() == 16);
    assert!(offset_of!(IoVec, iov_base) == 0);
    assert!(offset_of!(IoVec, iov_len) == 8);

    assert!(size_of::<SockAddrIn>() == 16);
    assert!(offset_of!(SockAddrIn, sin_family) == 0);
    assert!(offset_of!(SockAddrIn, sin_port) == 2);
    assert!(offset_of!(SockAddrIn, sin_addr) == 4);
    assert!(offset_of!(SockAddrIn, sin_zero) == 8);

    assert!(size_of::<SockAddrIn6>() == 28);
    assert!(offset_of!(SockAddrIn6, sin6_family) == 0);
    assert!(offset_of!(SockAddrIn6, sin6_port) == 2);
    assert!(offset_of!(SockAddrIn6, sin6_flowinfo) == 4);
    assert!(offset_of!(SockAddrIn6, sin6_addr) == 8);
    assert!(offset_of!(SockAddrIn6, sin6_scope_id) == 24);

    assert!(size_of::<SockAddrStorage>() == 128);
    assert!(offset_of!(SockAddrStorage, ss_family) == 0);
    assert!(offset_of!(SockAddrStorage, ss_align) == 120);

    assert!(size_of::<MsgHdr>() == 56);
    assert!(offset_of!(MsgHdr, msg_name) == 0);
    assert!(offset_of!(MsgHdr, msg_namelen) == 8);
    assert!(offset_of!(MsgHdr, msg_iov) == 16);
    assert!(offset_of!(MsgHdr, msg_iovlen) == 24);
    assert!(offset_of!(MsgHdr, msg_control) == 32);
    assert!(offset_of!(MsgHdr, msg_controllen) == 40);
    assert!(offset_of!(MsgHdr, msg_flags) == 48);

    assert!(size_of::<MMsgHdr>() == 64);
    assert!(offset_of!(MMsgHdr, msg_hdr) == 0);
    assert!(offset_of!(MMsgHdr, msg_len) == 56);
};

extern "C" {
    fn recvmmsg(
        sockfd: c_int,
        msgvec: *mut MMsgHdr,
        vlen: c_uint,
        flags: c_int,
        timeout: *mut c_void,
    ) -> c_int;

    fn sendmmsg(
        sockfd: c_int,
        msgvec: *mut MMsgHdr,
        vlen: c_uint,
        flags: c_int,
    ) -> c_int;
}

fn zero_iovec() -> IoVec {
    IoVec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }
}

fn zero_msghdr() -> MsgHdr {
    MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: ptr::null_mut(),
        msg_iovlen: 0,
        msg_control: ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    }
}

fn zero_mmsghdr() -> MMsgHdr {
    MMsgHdr {
        msg_hdr: zero_msghdr(),
        msg_len: 0,
    }
}

fn zero_sockaddr_storage() -> SockAddrStorage {
    // SAFETY: SockAddrStorage is plain old data of integers/byte arrays.
    unsafe { zeroed() }
}

fn encode_sockaddr(addr: SocketAddr, storage: &mut SockAddrStorage) -> u32 {
    *storage = zero_sockaddr_storage();
    match addr {
        SocketAddr::V4(v4) => {
            let sin = SockAddrIn {
                sin_family: AF_INET,
                sin_port: v4.port().to_be_bytes(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0u8; 8],
            };
            // SAFETY: storage is 128 bytes and aligned to 8; SockAddrIn is 16 bytes.
            unsafe {
                ptr::write((storage as *mut SockAddrStorage).cast::<SockAddrIn>(), sin);
            }
            SOCKADDR_IN_LEN
        }
        SocketAddr::V6(v6) => {
            let sin6 = SockAddrIn6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be_bytes(),
                sin6_flowinfo: v6.flowinfo().to_be_bytes(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: storage is 128 bytes and aligned to 8; SockAddrIn6 is 28 bytes.
            unsafe {
                ptr::write((storage as *mut SockAddrStorage).cast::<SockAddrIn6>(), sin6);
            }
            SOCKADDR_IN6_LEN
        }
    }
}

fn decode_sockaddr(storage: &SockAddrStorage, namelen: u32) -> Option<SocketAddr> {
    if storage.ss_family == AF_INET && namelen >= SOCKADDR_IN_LEN {
        // SAFETY: namelen >= size_of::<SockAddrIn>() and storage is 128 bytes.
        let sin = unsafe {
            ptr::read_unaligned((storage as *const SockAddrStorage).cast::<SockAddrIn>())
        };
        let ip = Ipv4Addr::from(sin.sin_addr);
        let port = u16::from_be_bytes(sin.sin_port);
        return Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
    }
    if storage.ss_family == AF_INET6 && namelen >= SOCKADDR_IN6_LEN {
        // SAFETY: namelen >= size_of::<SockAddrIn6>() and storage is 128 bytes.
        let sin6 = unsafe {
            ptr::read_unaligned((storage as *const SockAddrStorage).cast::<SockAddrIn6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr);
        let port = u16::from_be_bytes(sin6.sin6_port);
        let flowinfo = u32::from_be_bytes(sin6.sin6_flowinfo);
        return Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            flowinfo,
            sin6.sin6_scope_id,
        )));
    }
    None
}

/// Pre-allocated, move-safe 32-datagram `recvmmsg(2)` receive batch.
///
/// Backing buffers are heap-allocated once in `new()` so moving `UdpRecvBatch`
/// never overflows small musl thread stacks and the hot path performs zero
/// heap allocations.
pub struct UdpRecvBatch {
    bufs: Box<[[u8; UDP_BATCH_BUF_BYTES]]>,
    addrs: Box<[SockAddrStorage]>,
    iovs: Box<[IoVec]>,
    hdrs: Box<[MMsgHdr]>,
    count: usize,
}

// SAFETY: All raw pointers in `iovs` and `hdrs` are refreshed from `self`'s
// uniquely owned boxed slices and never aliased across threads.
unsafe impl Send for UdpRecvBatch {}
unsafe impl Sync for UdpRecvBatch {}

impl Default for UdpRecvBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpRecvBatch {
    /// Allocates a reusable 32-slot receive batch (`32 x 2048 B`).
    pub fn new() -> Self {
        Self {
            bufs: vec![[0u8; UDP_BATCH_BUF_BYTES]; UDP_BATCH_CAP].into_boxed_slice(),
            addrs: vec![zero_sockaddr_storage(); UDP_BATCH_CAP].into_boxed_slice(),
            iovs: vec![zero_iovec(); UDP_BATCH_CAP].into_boxed_slice(),
            hdrs: vec![zero_mmsghdr(); UDP_BATCH_CAP].into_boxed_slice(),
            count: 0,
        }
    }

    /// Clears the active packet count without freeing buffers.
    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Number of valid datagrams captured by the most recent `recv_batch`.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when the last `recv_batch` yielded zero packets.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Receives up to `UDP_BATCH_CAP` (32) UDP datagrams in one nonblocking
    /// `recvmmsg(..., MSG_DONTWAIT, NULL)` syscall. Maps `EAGAIN`/`EWOULDBLOCK`
    /// to `Ok(0)`.
    pub fn recv_batch(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        self.count = 0;
        for i in 0..UDP_BATCH_CAP {
            self.addrs[i].ss_family = 0;
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr().cast::<c_void>();
            self.iovs[i].iov_len = UDP_BATCH_BUF_BYTES;
            self.hdrs[i].msg_hdr = MsgHdr {
                msg_name: (&mut self.addrs[i] as *mut SockAddrStorage).cast::<c_void>(),
                msg_namelen: SOCKADDR_STORAGE_LEN,
                msg_iov: &mut self.iovs[i] as *mut IoVec,
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            self.hdrs[i].msg_len = 0;
        }

        let fd = sock.as_raw_fd();
        loop {
            // SAFETY: `hdrs` points to `UDP_BATCH_CAP` initialized `MMsgHdr` entries
            // whose `iov` and `msg_name` buffers stay alive for the call.
            let rc = unsafe {
                recvmmsg(
                    fd,
                    self.hdrs.as_mut_ptr(),
                    UDP_BATCH_CAP as c_uint,
                    MSG_DONTWAIT,
                    ptr::null_mut(),
                )
            };
            if rc >= 0 {
                let n = core::cmp::min(rc as usize, UDP_BATCH_CAP);
                self.count = n;
                return Ok(n);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
    }

    /// Returns the received payload slice and peer `SocketAddr` for slot `idx`.
    pub fn packet(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        if idx >= self.count {
            return None;
        }
        let pkt_len = core::cmp::min(self.hdrs[idx].msg_len as usize, UDP_BATCH_BUF_BYTES);
        let namelen = self.hdrs[idx].msg_hdr.msg_namelen;
        let addr = decode_sockaddr(&self.addrs[idx], namelen)?;
        Some((&self.bufs[idx][..pkt_len], addr))
    }
}

/// Pre-allocated, move-safe 32-datagram `sendmmsg(2)` transmit batch.
///
/// Performs zero heap allocations on `clear()`, `push()`, and `flush()`.
pub struct UdpSendBatch {
    bufs: Box<[[u8; UDP_BATCH_BUF_BYTES]]>,
    lens: Box<[usize]>,
    addrs: Box<[SockAddrStorage]>,
    namelens: Box<[u32]>,
    iovs: Box<[IoVec]>,
    hdrs: Box<[MMsgHdr]>,
    len: usize,
}

// SAFETY: All raw pointers in `iovs` and `hdrs` are refreshed from `self`'s
// uniquely owned boxed slices and never aliased across threads.
unsafe impl Send for UdpSendBatch {}
unsafe impl Sync for UdpSendBatch {}

impl Default for UdpSendBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpSendBatch {
    /// Allocates a reusable 32-slot transmit batch (`32 x 2048 B`).
    pub fn new() -> Self {
        Self {
            bufs: vec![[0u8; UDP_BATCH_BUF_BYTES]; UDP_BATCH_CAP].into_boxed_slice(),
            lens: vec![0usize; UDP_BATCH_CAP].into_boxed_slice(),
            addrs: vec![zero_sockaddr_storage(); UDP_BATCH_CAP].into_boxed_slice(),
            namelens: vec![0u32; UDP_BATCH_CAP].into_boxed_slice(),
            iovs: vec![zero_iovec(); UDP_BATCH_CAP].into_boxed_slice(),
            hdrs: vec![zero_mmsghdr(); UDP_BATCH_CAP].into_boxed_slice(),
            len: 0,
        }
    }

    /// Clears all queued datagrams without freeing buffers.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Number of queued datagrams waiting to be flushed.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero datagrams are queued.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Queues one datagram for `dst`. Returns `false` if the batch is full
    /// (`len == 32`) or `payload.len() > UDP_BATCH_BUF_BYTES`.
    pub fn push(&mut self, payload: &[u8], dst: SocketAddr) -> bool {
        if self.len >= UDP_BATCH_CAP || payload.len() > UDP_BATCH_BUF_BYTES {
            return false;
        }
        let idx = self.len;
        self.bufs[idx][..payload.len()].copy_from_slice(payload);
        self.lens[idx] = payload.len();
        self.namelens[idx] = encode_sockaddr(dst, &mut self.addrs[idx]);
        self.len = idx + 1;
        true
    }

    fn shift_unsent(&mut self, sent: usize) {
        if sent == 0 {
            return;
        }
        if sent >= self.len {
            self.len = 0;
            return;
        }
        let remaining = self.len - sent;
        for dst_i in 0..remaining {
            let src_i = sent + dst_i;
            let plen = self.lens[src_i];
            let (head, tail) = self.bufs.split_at_mut(src_i);
            head[dst_i][..plen].copy_from_slice(&tail[0][..plen]);
            self.lens[dst_i] = plen;
            self.addrs[dst_i] = self.addrs[src_i];
            self.namelens[dst_i] = self.namelens[src_i];
        }
        self.len = remaining;
    }

    /// Sends queued datagrams in a single nonblocking `sendmmsg(..., MSG_DONTWAIT)`
    /// syscall. Returns the exact count transmitted (`0..=self.len`), maps
    /// `EAGAIN`/`EWOULDBLOCK` to `Ok(0)`, and preserves any unsent tail on
    /// partial send.
    pub fn flush(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        if self.len == 0 {
            return Ok(0);
        }
        for i in 0..self.len {
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr().cast::<c_void>();
            self.iovs[i].iov_len = self.lens[i];
            self.hdrs[i].msg_hdr = MsgHdr {
                msg_name: (&mut self.addrs[i] as *mut SockAddrStorage).cast::<c_void>(),
                msg_namelen: self.namelens[i],
                msg_iov: &mut self.iovs[i] as *mut IoVec,
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            self.hdrs[i].msg_len = 0;
        }

        let fd = sock.as_raw_fd();
        loop {
            // SAFETY: `hdrs[0..self.len]` points to initialized `MMsgHdr` entries
            // referencing valid `iovs`, `bufs`, and `addrs` slots.
            let rc = unsafe {
                sendmmsg(
                    fd,
                    self.hdrs.as_mut_ptr(),
                    self.len as c_uint,
                    MSG_DONTWAIT,
                )
            };
            if rc >= 0 {
                let sent = core::cmp::min(rc as usize, self.len);
                self.shift_unsent(sent);
                return Ok(sent);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn partial_send_shift_unsent_preserves_tail_exact() {
        let mut batch = UdpSendBatch::new();
        for seq in 0..UDP_BATCH_CAP {
            let dst = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(127, 0, 0, 1),
                10000 + seq as u16,
            ));
            let payload = vec![seq as u8; 64 + seq];
            assert!(batch.push(&payload, dst));
        }
        assert_eq!(batch.len(), UDP_BATCH_CAP);

        batch.shift_unsent(0);
        assert_eq!(batch.len(), UDP_BATCH_CAP);

        let rem = UDP_BATCH_CAP - 13;
        batch.shift_unsent(13);
        assert_eq!(batch.len(), rem);
        for i in 0..rem {
            let orig_seq = 13 + i;
            assert_eq!(batch.lens[i], 64 + orig_seq);
            assert!(batch.bufs[i][..batch.lens[i]]
                .iter()
                .all(|&b| b == orig_seq as u8));
            let decoded = decode_sockaddr(&batch.addrs[i], batch.namelens[i]).expect("addr");
            assert_eq!(
                decoded,
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(127, 0, 0, 1),
                    10000 + orig_seq as u16,
                ))
            );
        }

        batch.shift_unsent(rem);
        assert!(batch.is_empty());
    }
}
