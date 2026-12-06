//! Shared zero-allocation RFC 1035 wire primitives, QNAME parser/encoder, and sinkhole builder.

use crate::VpnError;

use super::blocklist::{fnv1a64_lower, lower_ascii_byte};
use super::consts::{
    DNS_HEADER_LEN, DNS_MAX_LABEL_LEN, DNS_MAX_NAME_LEN, DNS_MAX_POINTER_HOPS,
    DNS_MAX_WIRE_NAME_LEN, DNS_MAX_WIRE_REPLY_LEN, DNS_MIN_QUERY_LEN, DNS_QCLASS_IN,
    DNS_QTYPE_A, DNS_QTYPE_AAAA, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN,
};

/// Parsed RFC 1035 DNS question on the stack (`0` heap allocations, 64 B aligned).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub qname: [u8; 256],
    pub len: usize,
    pub question_end: usize,
    pub qname_hash: u64,
    pub txid: u16,
    pub flags: u16,
    pub qtype: u16,
    pub qclass: u16,
}

impl DnsQuery {
    pub fn qname_bytes(&self) -> &[u8] {
        let bounded = if self.len <= self.qname.len() {
            self.len
        } else {
            self.qname.len()
        };
        self.qname.get(..bounded).unwrap_or(&[])
    }
}


/// Parse an RFC 1035 wire QNAME starting at `start_offset` into `out` as lowercase ASCII.
///
/// Enforces label `<= 63`, total ASCII name `<= 253`, wire length `<= 255`, hop cap `<= 16`,
/// and strictly backward compression pointers (`ptr >= 12 && ptr < max_ptr`) so pointer loops
/// are impossible in `O(1)` stack space with `0` heap allocations and `0` panics.
pub fn parse_dns_qname(
    pkt: &[u8],
    start_offset: usize,
    out: &mut [u8; 256],
) -> Result<(usize, usize), VpnError> {
    let pkt_len = pkt.len();
    if start_offset < DNS_HEADER_LEN || start_offset >= pkt_len {
        return Err(VpnError::InvalidLength);
    }

    let mut cursor = start_offset;
    let mut out_len = 0usize;
    let mut wire_len = 0usize;
    let mut hops = 0usize;
    let mut max_ptr = pkt_len;
    let mut jumped = false;
    let mut end_offset = start_offset;
    let mut steps = 0usize;

    while steps <= DNS_MAX_WIRE_NAME_LEN {
        steps += 1;
        let len_byte = pkt.get(cursor).copied().ok_or(VpnError::InvalidLength)?;
        let tag = len_byte & 0xC0;

        if len_byte == 0 {
            wire_len += 1;
            if wire_len > DNS_MAX_WIRE_NAME_LEN {
                return Err(VpnError::InvalidInput);
            }
            if !jumped {
                end_offset = cursor + 1;
            }
            return Ok((out_len, end_offset));
        }

        if tag == 0xC0 {
            let next_byte = pkt
                .get(cursor + 1)
                .copied()
                .ok_or(VpnError::InvalidLength)?;
            if !jumped {
                end_offset = cursor + 2;
                jumped = true;
            }
            hops += 1;
            if hops > DNS_MAX_POINTER_HOPS {
                return Err(VpnError::InvalidInput);
            }
            let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(next_byte);
            if ptr < DNS_HEADER_LEN || ptr >= cursor || ptr >= max_ptr || ptr >= pkt_len {
                return Err(VpnError::InvalidInput);
            }
            max_ptr = ptr;
            cursor = ptr;
            continue;
        }

        if tag != 0 {
            return Err(VpnError::InvalidInput);
        }

        let label_len = usize::from(len_byte);
        if label_len > DNS_MAX_LABEL_LEN {
            return Err(VpnError::InvalidInput);
        }
        wire_len += 1 + label_len;
        if wire_len > DNS_MAX_WIRE_NAME_LEN {
            return Err(VpnError::InvalidInput);
        }

        let label_start = cursor + 1;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or(VpnError::InvalidLength)?;
        if label_end > pkt_len {
            return Err(VpnError::InvalidLength);
        }

        if out_len > 0 {
            if out_len >= DNS_MAX_NAME_LEN {
                return Err(VpnError::InvalidInput);
            }
            if let Some(slot) = out.get_mut(out_len) {
                *slot = b'.';
            } else {
                return Err(VpnError::InvalidLength);
            }
            out_len += 1;
        }

        if out_len + label_len > DNS_MAX_NAME_LEN {
            return Err(VpnError::InvalidInput);
        }

        let mut i = 0usize;
        while i < label_len {
            let ch = pkt
                .get(label_start + i)
                .copied()
                .ok_or(VpnError::InvalidLength)?;
            if ch == 0 || ch == b'.' {
                return Err(VpnError::InvalidInput);
            }
            let lower = lower_ascii_byte(ch);
            if let Some(slot) = out.get_mut(out_len) {
                *slot = lower;
            } else {
                return Err(VpnError::InvalidLength);
            }
            out_len += 1;
            i += 1;
        }

        cursor = label_end;
    }

    Err(VpnError::InvalidInput)
}

/// Read big-endian `u16` safely without unchecked indexing.
#[inline(always)]
pub fn read_u16_be(pkt: &[u8], offset: usize) -> Result<u16, VpnError> {
    let hi = pkt.get(offset).copied().ok_or(VpnError::InvalidLength)?;
    let lo = pkt
        .get(offset + 1)
        .copied()
        .ok_or(VpnError::InvalidLength)?;
    Ok(u16::from_be_bytes([hi, lo]))
}

/// Write big-endian `u16` safely into `[u8; 512]`.
#[inline(always)]
pub fn write_u16_be(buf: &mut [u8; 512], offset: usize, val: u16) -> Result<(), VpnError> {
    let bytes = val.to_be_bytes();
    let s0 = buf.get_mut(offset).ok_or(VpnError::InvalidLength)?;
    *s0 = bytes[0];
    let s1 = buf.get_mut(offset + 1).ok_or(VpnError::InvalidLength)?;
    *s1 = bytes[1];
    Ok(())
}

/// Write big-endian `u32` safely into `[u8; 512]`.
#[inline(always)]
pub fn write_u32_be(buf: &mut [u8; 512], offset: usize, val: u32) -> Result<(), VpnError> {
    let bytes = val.to_be_bytes();
    let mut i = 0usize;
    while i < 4 {
        let dst = buf.get_mut(offset + i).ok_or(VpnError::InvalidLength)?;
        *dst = bytes.get(i).copied().unwrap_or(0);
        i += 1;
    }
    Ok(())
}

/// Parse an RFC 1035 DNS query packet on the stack (`0` heap allocations, `0` panics).
pub fn parse_dns_query(pkt: &[u8]) -> Result<DnsQuery, VpnError> {
    if pkt.len() < DNS_MIN_QUERY_LEN {
        return Err(VpnError::InvalidLength);
    }

    let txid = read_u16_be(pkt, 0)?;
    let flags = read_u16_be(pkt, 2)?;
    let qdcount = read_u16_be(pkt, 4)?;

    // Require QR=0 (query) and at least 1 question.
    if (flags & 0x8000) != 0 || qdcount == 0 {
        return Err(VpnError::InvalidInput);
    }

    let mut qname = [0u8; 256];
    let (len, after_qname) = parse_dns_qname(pkt, DNS_HEADER_LEN, &mut qname)?;
    if len == 0 {
        return Err(VpnError::InvalidInput);
    }

    let question_end = after_qname
        .checked_add(4)
        .ok_or(VpnError::InvalidLength)?;
    if question_end > pkt.len() {
        return Err(VpnError::InvalidLength);
    }

    let qtype = read_u16_be(pkt, after_qname)?;
    let qclass = read_u16_be(pkt, after_qname + 2)?;
    let qname_slice = qname.get(..len).unwrap_or(&[]);
    let qname_hash = fnv1a64_lower(qname_slice);

    Ok(DnsQuery {
        qname,
        len,
        question_end,
        qname_hash,
        txid,
        flags,
        qtype,
        qclass,
    })
}

/// Encode dotted lowercase `qname` bytes into RFC 1035 wire labels inside `out[offset..]`.
pub fn write_wire_qname(
    qname: &[u8],
    out: &mut [u8; 512],
    start_offset: usize,
) -> Result<usize, VpnError> {
    if qname.is_empty() || qname.len() > DNS_MAX_NAME_LEN {
        return Err(VpnError::InvalidInput);
    }
    let mut cursor = start_offset;
    let mut pos = 0usize;
    let total = qname.len();

    while pos < total {
        let mut label_len = 0usize;
        while pos + label_len < total {
            let ch = qname.get(pos + label_len).copied().unwrap_or(0);
            if ch == b'.' {
                break;
            }
            label_len += 1;
        }
        if label_len == 0 || label_len > DNS_MAX_LABEL_LEN {
            return Err(VpnError::InvalidInput);
        }
        let len_slot = out.get_mut(cursor).ok_or(VpnError::InvalidLength)?;
        *len_slot = label_len as u8;
        cursor += 1;

        let mut i = 0usize;
        while i < label_len {
            let ch = qname.get(pos + i).copied().unwrap_or(0);
            let dst = out.get_mut(cursor + i).ok_or(VpnError::InvalidLength)?;
            *dst = lower_ascii_byte(ch);
            i += 1;
        }
        cursor += label_len;
        pos += label_len;
        if pos < total {
            pos += 1; // Skip '.'
            if pos == total {
                return Err(VpnError::InvalidInput);
            }
        }
    }

    let term = out.get_mut(cursor).ok_or(VpnError::InvalidLength)?;
    *term = 0;
    Ok(cursor + 1)
}

/// Write an RFC 1035 12-byte header (`qdcount=1`) + lowercase QNAME + QTYPE + QCLASS into `out`.
pub fn write_dns_question_header(
    txid: u16,
    flags: u16,
    ancount: u16,
    qname: &[u8],
    qtype: u16,
    qclass: u16,
    out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
) -> Result<usize, VpnError> {
    write_u16_be(out, 0, txid)?;
    write_u16_be(out, 2, flags)?;
    write_u16_be(out, 4, 1)?;
    write_u16_be(out, 6, ancount)?;
    write_u16_be(out, 8, 0)?;
    write_u16_be(out, 10, 0)?;
    let cursor = write_wire_qname(qname, out, DNS_HEADER_LEN)?;
    write_u16_be(out, cursor, qtype)?;
    write_u16_be(out, cursor + 2, qclass)?;
    Ok(cursor + 4)
}

/// Build an exact RFC 1035 `NXDOMAIN` or `0.0.0.0`/`::` sinkhole wire reply into `out` (`0` allocs).
pub fn build_sinkhole_reply(
    query: &DnsQuery,
    nxdomain: bool,
    ttl_secs: u32,
    out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
) -> Result<usize, VpnError> {
    let emit_zero_answer = !nxdomain
        && query.qclass == DNS_QCLASS_IN
        && (query.qtype == DNS_QTYPE_A || query.qtype == DNS_QTYPE_AAAA);

    let rcode = if nxdomain {
        DNS_RCODE_NXDOMAIN
    } else {
        DNS_RCODE_NOERROR
    };
    let opcode_rd = query.flags & 0x7900;
    let resp_flags: u16 = 0x8080 | opcode_rd | rcode;
    let ancount: u16 = if emit_zero_answer { 1 } else { 0 };

    let mut cursor = write_dns_question_header(
        query.txid,
        resp_flags,
        ancount,
        query.qname_bytes(),
        query.qtype,
        query.qclass,
        out,
    )?;

    if emit_zero_answer {
        // Compression pointer 0xC00C points directly to Question QNAME at byte 12.
        write_u16_be(out, cursor, 0xC00C)?;
        write_u16_be(out, cursor + 2, query.qtype)?;
        write_u16_be(out, cursor + 4, query.qclass)?;
        write_u32_be(out, cursor + 6, ttl_secs)?;
        if query.qtype == DNS_QTYPE_A {
            write_u16_be(out, cursor + 10, 4)?;
            write_u32_be(out, cursor + 12, 0)?;
            cursor += 16;
        } else {
            write_u16_be(out, cursor + 10, 16)?;
            let mut z = 0usize;
            while z < 16 {
                let dst = out.get_mut(cursor + 12 + z).ok_or(VpnError::InvalidLength)?;
                *dst = 0;
                z += 1;
            }
            cursor += 28;
        }
    }

    Ok(cursor)
}


/// Build an RFC 1035 standard A-record query wire packet into `out` (`0` heap allocs).
pub fn build_sample_dns_query(
    txid: u16,
    domain: &[u8],
    qtype: u16,
    out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
) -> Result<usize, VpnError> {
    write_dns_question_header(txid, 0x0100, 0, domain, qtype, DNS_QCLASS_IN, out)
}

