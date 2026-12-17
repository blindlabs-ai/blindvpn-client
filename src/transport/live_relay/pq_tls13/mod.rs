//! Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` RFC 8446 TLS 1.3 client
//! with FIPS 203 `X25519MLKEM768` (`0x11EC`) post-quantum hybrid key exchange,
//! `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), and pure-Rust ECDSA P-384 X.509
//! certificate chain verification. Zero `openssl` subprocesses on any OS.

pub mod ecdsa_p384;
pub mod sha3_mlkem768;
pub mod x509;

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::chacha_poly::{chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::sha256_hkdf::{ct_eq_32, hkdf_expand, hkdf_extract, hmac_sha256, sha256};
use crate::x25519_kdf::{x25519, x25519_basepoint};
use crate::VpnError;

use self::ecdsa_p384::verify_p384_sha384;
use self::sha3_mlkem768::{MlKem768KeyPair, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use self::x509::verify_p384_chain_for_host;

const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const GROUP_X25519_MLKEM768: u16 = 0x11EC;
const GROUP_X25519: u16 = 0x001D;
const SIG_ECDSA_SECP384R1_SHA384: u16 = 0x0503;

const REC_CHANGE_CIPHER_SPEC: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_HANDSHAKE: u8 = 22;
const REC_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

fn os_random_32(salt: u64) -> [u8; 32] {
    let mut csprng_buf = [0u8; 32];
    if crate::udp_batch::csprng_fill(&mut csprng_buf).is_ok() {
        return csprng_buf;
    }
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    let mut seed = Vec::with_capacity(48);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(&salt.to_le_bytes());
    seed.extend_from_slice(&(&seed as *const Vec<u8> as usize).to_le_bytes());
    sha256(&seed)
}

fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_label_len + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, len).unwrap_or_else(|_| vec![0u8; len])
}

fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let v = hkdf_expand_label(secret, label, transcript_hash, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v[..32]);
    out
}

fn derive_traffic_key_iv(traffic_secret: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let kv = hkdf_expand_label(traffic_secret, b"key", &[], 32);
    let ivv = hkdf_expand_label(traffic_secret, b"iv", &[], 12);
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    key.copy_from_slice(&kv[..32]);
    iv.copy_from_slice(&ivv[..12]);
    (key, iv)
}

fn build_record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

struct TrafficCipher {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn new(secret: &[u8; 32]) -> Self {
        let (key, iv) = derive_traffic_key_iv(secret);
        Self { key, iv, seq: 0 }
    }

    fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> Result<Vec<u8>, VpnError> {
        let mut inner = Vec::with_capacity(payload.len() + 1);
        inner.extend_from_slice(payload);
        inner.push(inner_type);
        let ct_len = inner.len() + 16;
        let hdr = [
            REC_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let nonce = build_record_nonce(&self.iv, self.seq);
        self.seq = self.seq.checked_add(1).ok_or(VpnError::HandshakeFailed)?;
        let (ct, tag) = chacha20_poly1305_seal(&self.key, &nonce, &hdr, &inner);
        let mut out = Vec::with_capacity(5 + ct.len() + 16);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_record(&mut self, hdr: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), VpnError> {
        if body.len() < 16 {
            return Err(VpnError::HandshakeFailed);
        }
        let (ct, tag_slice) = body.split_at(body.len() - 16);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);
        let nonce = build_record_nonce(&self.iv, self.seq);
        self.seq = self.seq.checked_add(1).ok_or(VpnError::HandshakeFailed)?;
        let mut plain = chacha20_poly1305_open(&self.key, &nonce, hdr, ct, &tag)
            .map_err(|_| VpnError::HandshakeFailed)?;
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_type = plain.pop().ok_or(VpnError::HandshakeFailed)?;
        Ok((inner_type, plain))
    }
}

fn read_raw_record(stream: &mut TcpStream) -> Result<(u8, [u8; 5], Vec<u8>), VpnError> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| VpnError::IoError(format!("tls_read_hdr: {e}")))?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > 18432 {
        return Err(VpnError::InvalidLength);
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|e| VpnError::IoError(format!("tls_read_body: {e}")))?;
    Ok((hdr[0], hdr, body))
}

fn build_client_hello(
    host: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    mlkem_ek: &[u8; MLKEM768_EK_LEN],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(1400);

    // 1. server_name (0x0000)
    let hb = host.as_bytes();
    let sni_list_len = 3 + hb.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    exts.extend_from_slice(hb);

    // 2. supported_versions (0x002B): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000A): X25519MLKEM768 (0x11EC), X25519 (0x001D)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04]);
    exts.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());

    // 4. signature_algorithms (0x000D): ecdsa_secp384r1_sha384 (0x0503)
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02]);
    exts.extend_from_slice(&SIG_ECDSA_SECP384R1_SHA384.to_be_bytes());

    // 5. key_share (0x0033): X25519MLKEM768 (1216 B) + X25519 (32 B)
    let pq_entry_len = MLKEM768_EK_LEN + 32;
    let ks_entries_len = (4 + pq_entry_len) + (4 + 32);
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((2 + ks_entries_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(ks_entries_len as u16).to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    exts.extend_from_slice(&(pq_entry_len as u16).to_be_bytes());
    exts.extend_from_slice(mlkem_ek);
    exts.extend_from_slice(x25519_pub);
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn parse_server_hello(hs_body: &[u8]) -> Result<(u16, Vec<u8>), VpnError> {
    if hs_body.len() < 38 {
        return Err(VpnError::HandshakeFailed);
    }
    let sid_len = usize::from(hs_body[34]);
    let mut pos = 35 + sid_len;
    if pos + 5 > hs_body.len() {
        return Err(VpnError::HandshakeFailed);
    }
    let cipher = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
    if cipher != CIPHER_CHACHA20_POLY1305_SHA256 {
        return Err(VpnError::HandshakeFailed);
    }
    pos += 3; // cipher(2) + compression(1)
    let ext_len = usize::from(u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]));
    pos += 2;
    if pos + ext_len > hs_body.len() {
        return Err(VpnError::HandshakeFailed);
    }
    let end = pos + ext_len;
    let mut tls13_ok = false;
    let mut ks: Option<(u16, Vec<u8>)> = None;
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
        let elen = usize::from(u16::from_be_bytes([hs_body[pos + 2], hs_body[pos + 3]]));
        pos += 4;
        if pos + elen > end {
            return Err(VpnError::HandshakeFailed);
        }
        let edata = &hs_body[pos..pos + elen];
        pos += elen;
        if etype == 0x002b && edata == [0x03, 0x04] {
            tls13_ok = true;
        } else if etype == 0x0033 && edata.len() >= 4 {
            let grp = u16::from_be_bytes([edata[0], edata[1]]);
            let klen = usize::from(u16::from_be_bytes([edata[2], edata[3]]));
            if 4 + klen == edata.len() {
                ks = Some((grp, edata[4..].to_vec()));
            }
        }
    }
    if !tls13_ok {
        return Err(VpnError::HandshakeFailed);
    }
    ks.ok_or(VpnError::HandshakeFailed)
}

fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, VpnError> {
    if body.len() < 4 {
        return Err(VpnError::HandshakeFailed);
    }
    let ctx_len = usize::from(body[0]);
    let mut pos = 1 + ctx_len;
    if pos + 3 > body.len() {
        return Err(VpnError::HandshakeFailed);
    }
    let total_len =
        (usize::from(body[pos]) << 16) | (usize::from(body[pos + 1]) << 8) | usize::from(body[pos + 2]);
    pos += 3;
    let end = pos + total_len;
    if end > body.len() {
        return Err(VpnError::HandshakeFailed);
    }
    let mut certs = Vec::new();
    while pos + 5 <= end {
        let clen =
            (usize::from(body[pos]) << 16) | (usize::from(body[pos + 1]) << 8) | usize::from(body[pos + 2]);
        pos += 3;
        if pos + clen + 2 > end {
            return Err(VpnError::HandshakeFailed);
        }
        certs.push(body[pos..pos + clen].to_vec());
        pos += clen;
        let elen = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos + elen > end {
            return Err(VpnError::HandshakeFailed);
        }
        pos += elen;
    }
    Ok(certs)
}

pub struct PqTls13Reader {
    stream: TcpStream,
    cipher: TrafficCipher,
    pending: Vec<u8>,
    pending_off: usize,
    eof: bool,
}

impl Read for PqTls13Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pending_off < self.pending.len() {
                let avail = self.pending.len() - self.pending_off;
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.pending[self.pending_off..self.pending_off + n]);
                self.pending_off += n;
                if self.pending_off == self.pending.len() {
                    self.pending.clear();
                    self.pending_off = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            let (rtype, hdr, body) = match read_raw_record(&mut self.stream) {
                Ok(v) => v,
                Err(_) => {
                    self.eof = true;
                    return Ok(0);
                }
            };
            if rtype == REC_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype != REC_APPLICATION_DATA {
                self.eof = true;
                return Ok(0);
            }
            let (inner_type, plain) = self
                .cipher
                .decrypt_record(&hdr, &body)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls13_decrypt_failed"))?;
            match inner_type {
                REC_APPLICATION_DATA => {
                    if !plain.is_empty() {
                        self.pending = plain;
                        self.pending_off = 0;
                    }
                }
                REC_HANDSHAKE => {
                    // Post-handshake messages such as NewSessionTicket are safely ignored.
                }
                REC_ALERT => {
                    self.eof = true;
                    return Ok(0);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls13_unexpected_inner_type",
                    ));
                }
            }
        }
    }
}

pub struct PqTls13Writer {
    stream: TcpStream,
    cipher: TrafficCipher,
}

impl Write for PqTls13Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = &buf[..buf.len().min(16384)];
        let rec = self
            .cipher
            .encrypt_record(REC_APPLICATION_DATA, chunk)
            .map_err(|_| io::Error::other("tls13_encrypt_failed"))?;
        self.stream.write_all(&rec)?;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Connects a pure-Rust, zero-dependency, post-quantum TLS 1.3 (`X25519MLKEM768` + `X25519`,
/// `TLS_CHACHA20_POLY1305_SHA256`) stream to `(host, port)` with full ECDSA P-384 X.509
/// verification and returns `(reader, writer, shutdown_handle, negotiated_group)`.
pub fn connect_pq_tls13(
    host: &str,
    port: u16,
) -> Result<(PqTls13Reader, PqTls13Writer, TcpStream, u16), VpnError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| VpnError::IoError(format!("tls_dns_failed: {e}")))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| VpnError::IoError("tls_dns_empty".to_owned()))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| VpnError::IoError(format!("tls_tcp_connect: {e}")))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let client_random = os_random_32(1);
    let session_id = os_random_32(2);
    let x25519_sk = os_random_32(3);
    let x25519_pub = x25519_basepoint(&x25519_sk);
    let mlkem_kp = MlKem768KeyPair::keygen(os_random_32(4), os_random_32(5));

    let ch_msg = build_client_hello(host, &client_random, &session_id, &mlkem_kp.ek, &x25519_pub);
    let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
    ch_rec.extend_from_slice(&[
        REC_HANDSHAKE,
        0x03,
        0x01,
        ((ch_msg.len() >> 8) & 0xff) as u8,
        (ch_msg.len() & 0xff) as u8,
    ]);
    ch_rec.extend_from_slice(&ch_msg);
    stream
        .write_all(&ch_rec)
        .and_then(|()| stream.flush())
        .map_err(|e| VpnError::IoError(format!("tls_write_ch: {e}")))?;

    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&ch_msg);

    // Read ServerHello
    let (sh_type, _, sh_rec_body) = read_raw_record(&mut stream)?;
    if sh_type != REC_HANDSHAKE || sh_rec_body.len() < 4 || sh_rec_body[0] != HS_SERVER_HELLO {
        return Err(VpnError::HandshakeFailed);
    }
    let sh_len = (usize::from(sh_rec_body[1]) << 16)
        | (usize::from(sh_rec_body[2]) << 8)
        | usize::from(sh_rec_body[3]);
    if 4 + sh_len > sh_rec_body.len() {
        return Err(VpnError::HandshakeFailed);
    }
    let sh_msg = &sh_rec_body[..4 + sh_len];
    let (negotiated_group, server_ks) = parse_server_hello(&sh_msg[4..])?;
    transcript.extend_from_slice(sh_msg);

    let shared_secret: Vec<u8> = match negotiated_group {
        GROUP_X25519_MLKEM768 => {
            if server_ks.len() != MLKEM768_CT_LEN + 32 {
                return Err(VpnError::HandshakeFailed);
            }
            let mut ct = [0u8; MLKEM768_CT_LEN];
            ct.copy_from_slice(&server_ks[..MLKEM768_CT_LEN]);
            let mut peer_x = [0u8; 32];
            peer_x.copy_from_slice(&server_ks[MLKEM768_CT_LEN..]);
            let ss_pq = mlkem_kp.decaps(&ct);
            let ss_x = x25519(&x25519_sk, &peer_x);
            if ss_x == [0u8; 32] {
                return Err(VpnError::HandshakeFailed);
            }
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&ss_pq);
            combined.extend_from_slice(&ss_x);
            combined
        }
        GROUP_X25519 => {
            if server_ks.len() != 32 {
                return Err(VpnError::HandshakeFailed);
            }
            let mut peer_x = [0u8; 32];
            peer_x.copy_from_slice(&server_ks);
            let ss_x = x25519(&x25519_sk, &peer_x);
            if ss_x == [0u8; 32] {
                return Err(VpnError::HandshakeFailed);
            }
            ss_x.to_vec()
        }
        _ => return Err(VpnError::HandshakeFailed),
    };

    let empty_hash = sha256(&[]);
    let early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let derived1 = derive_secret(&early_secret, b"derived", &empty_hash);
    let handshake_secret = hkdf_extract(&derived1, &shared_secret);
    let ch_sh_hash = sha256(&transcript);
    let c_hs_traffic = derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash);
    let s_hs_traffic = derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash);

    let mut srv_hs_cipher = TrafficCipher::new(&s_hs_traffic);
    let mut cli_hs_cipher = TrafficCipher::new(&c_hs_traffic);

    // Read encrypted server handshake flight: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let mut hs_buf = Vec::new();
    let mut leaf_pub: Option<[u8; 97]> = None;
    let mut got_ee = false;
    let mut got_cv = false;
    let mut got_fin = false;

    while !got_fin {
        while hs_buf.len() >= 4 {
            let mtype = hs_buf[0];
            let mlen = (usize::from(hs_buf[1]) << 16)
                | (usize::from(hs_buf[2]) << 8)
                | usize::from(hs_buf[3]);
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
            let body = &msg[4..];
            match mtype {
                HS_ENCRYPTED_EXTENSIONS => {
                    got_ee = true;
                    transcript.extend_from_slice(&msg);
                }
                HS_CERTIFICATE => {
                    let certs = parse_certificate_list(body)?;
                    let slices: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
                    let verified_pub = verify_p384_chain_for_host(&slices, host)
                        .map_err(|e| VpnError::IoError(format!("tls_x509_{e}")))?;
                    leaf_pub = Some(verified_pub);
                    transcript.extend_from_slice(&msg);
                }
                HS_CERTIFICATE_VERIFY => {
                    let pubkey = leaf_pub.ok_or(VpnError::HandshakeFailed)?;
                    if body.len() < 4 {
                        return Err(VpnError::HandshakeFailed);
                    }
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
                    if scheme != SIG_ECDSA_SECP384R1_SHA384 || 4 + sig_len != body.len() {
                        return Err(VpnError::HandshakeFailed);
                    }
                    let th = sha256(&transcript);
                    let mut cv_input = Vec::with_capacity(64 + 34 + 32);
                    cv_input.extend_from_slice(&[0x20u8; 64]);
                    cv_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    cv_input.extend_from_slice(&th);
                    if !verify_p384_sha384(&pubkey, &cv_input, &body[4..]) {
                        return Err(VpnError::AuthFailed);
                    }
                    got_cv = true;
                    transcript.extend_from_slice(&msg);
                }
                HS_FINISHED => {
                    if !got_ee || !got_cv || body.len() != 32 {
                        return Err(VpnError::HandshakeFailed);
                    }
                    let fin_key = hkdf_expand_label(&s_hs_traffic, b"finished", &[], 32);
                    let expected = hmac_sha256(&fin_key, &sha256(&transcript));
                    let mut got = [0u8; 32];
                    got.copy_from_slice(body);
                    if !ct_eq_32(&expected, &got) {
                        return Err(VpnError::AuthFailed);
                    }
                    transcript.extend_from_slice(&msg);
                    got_fin = true;
                    break;
                }
                _ => {
                    transcript.extend_from_slice(&msg);
                }
            }
        }
        if got_fin {
            break;
        }
        let (rtype, hdr, body) = read_raw_record(&mut stream)?;
        if rtype == REC_CHANGE_CIPHER_SPEC {
            continue;
        }
        if rtype != REC_APPLICATION_DATA {
            return Err(VpnError::HandshakeFailed);
        }
        let (inner_type, plain) = srv_hs_cipher.decrypt_record(&hdr, &body)?;
        if inner_type != REC_HANDSHAKE {
            return Err(VpnError::HandshakeFailed);
        }
        hs_buf.extend_from_slice(&plain);
    }

    // Derive application traffic secrets BEFORE client Finished
    let s_fin_hash = sha256(&transcript);
    let derived2 = derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = hkdf_extract(&derived2, &[0u8; 32]);
    let c_ap_traffic = derive_secret(&master_secret, b"c ap traffic", &s_fin_hash);
    let s_ap_traffic = derive_secret(&master_secret, b"s ap traffic", &s_fin_hash);

    // Send client ChangeCipherSpec (middlebox compat) + encrypted client Finished
    let c_fin_key = hkdf_expand_label(&c_hs_traffic, b"finished", &[], 32);
    let c_fin_mac = hmac_sha256(&c_fin_key, &s_fin_hash);
    let mut c_fin_msg = Vec::with_capacity(36);
    c_fin_msg.extend_from_slice(&[HS_FINISHED, 0, 0, 32]);
    c_fin_msg.extend_from_slice(&c_fin_mac);
    let c_fin_rec = cli_hs_cipher.encrypt_record(REC_HANDSHAKE, &c_fin_msg)?;
    stream
        .write_all(&[REC_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
        .and_then(|()| stream.write_all(&c_fin_rec))
        .and_then(|()| stream.flush())
        .map_err(|e| VpnError::IoError(format!("tls_write_cfin: {e}")))?;

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let writer_stream = stream
        .try_clone()
        .map_err(|e| VpnError::IoError(format!("tls_clone_w: {e}")))?;
    let shutdown_stream = stream
        .try_clone()
        .map_err(|e| VpnError::IoError(format!("tls_clone_s: {e}")))?;

    let reader = PqTls13Reader {
        stream,
        cipher: TrafficCipher::new(&s_ap_traffic),
        pending: Vec::new(),
        pending_off: 0,
        eof: false,
    };
    let writer = PqTls13Writer {
        stream: writer_stream,
        cipher: TrafficCipher::new(&c_ap_traffic),
    };
    Ok((reader, writer, shutdown_stream, negotiated_group))
}
