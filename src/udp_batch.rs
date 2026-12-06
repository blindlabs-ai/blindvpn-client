//! Client UDP batching trait, portable single-datagram fallback, and OS CSPRNG.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, UdpSocket};

const UDP_RECV_BUF_LEN: usize = 4096;

/// Minimal CSPRNG error type for client ephemeral key generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsPrngError {
    Unavailable,
}

/// Fills `dst` from the OS CSPRNG (`/dev/urandom` on Unix, deterministic fallback error otherwise).
pub fn csprng_fill(dst: &mut [u8]) -> Result<(), CsPrngError> {
    if dst.is_empty() {
        return Ok(());
    }
    let mut f = File::open("/dev/urandom").map_err(|_| CsPrngError::Unavailable)?;
    f.read_exact(dst).map_err(|_| CsPrngError::Unavailable)
}

/// Trait abstracting batched non-blocking UDP I/O (`recvmmsg`/`sendmmsg` on Linux,
/// single-datagram fallback on macOS/Windows).
pub trait L3UdpBatchDriver {
    fn recv_batch(&mut self, sock: &UdpSocket) -> std::io::Result<usize>;
    fn recv_packet(&self, idx: usize) -> Option<(&[u8], SocketAddr)>;
    fn push_send(&mut self, payload: &[u8], dst: SocketAddr) -> bool;
    fn flush_sends(&mut self, sock: &UdpSocket) -> (usize, usize);
}

/// Portable single-datagram `L3UdpBatchDriver` backed by `std::net::UdpSocket`.
pub struct StdUdpSingleDriver {
    rx_buf: [u8; UDP_RECV_BUF_LEN],
    rx_len: usize,
    rx_peer: Option<SocketAddr>,
    tx_buf: Vec<u8>,
    tx_dst: Option<SocketAddr>,
}

impl StdUdpSingleDriver {
    pub fn new() -> Self {
        Self {
            rx_buf: [0u8; UDP_RECV_BUF_LEN],
            rx_len: 0,
            rx_peer: None,
            tx_buf: Vec::with_capacity(2048),
            tx_dst: None,
        }
    }
}

impl Default for StdUdpSingleDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl L3UdpBatchDriver for StdUdpSingleDriver {
    fn recv_batch(&mut self, sock: &UdpSocket) -> std::io::Result<usize> {
        match sock.recv_from(&mut self.rx_buf) {
            Ok((n, peer)) => {
                self.rx_len = n;
                self.rx_peer = Some(peer);
                Ok(1)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                self.rx_len = 0;
                self.rx_peer = None;
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    fn recv_packet(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        if idx == 0 {
            self.rx_peer.map(|p| (&self.rx_buf[..self.rx_len], p))
        } else {
            None
        }
    }

    fn push_send(&mut self, payload: &[u8], dst: SocketAddr) -> bool {
        if self.tx_dst.is_some() {
            return false;
        }
        self.tx_buf.clear();
        self.tx_buf.extend_from_slice(payload);
        self.tx_dst = Some(dst);
        true
    }

    fn flush_sends(&mut self, sock: &UdpSocket) -> (usize, usize) {
        let Some(dst) = self.tx_dst.take() else {
            return (0, 0);
        };
        let res = match sock.send_to(&self.tx_buf, dst) {
            Ok(_) => (1, 0),
            Err(_) => (0, 1),
        };
        self.tx_buf.clear();
        res
    }
}
