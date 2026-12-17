//! Minimal strict DER X.509 certificate parser and P-384 chain verifier
//! anchored on Let's Encrypt ISRG Root X2 (secp384r1).

use std::time::{SystemTime, UNIX_EPOCH};

use super::ecdsa_p384::verify_p384_sha384;

/// Built-in ISRG Root X2 uncompressed P-384 public key (97 bytes: 0x04 || X || Y).
pub const ISRG_ROOT_X2_P384_PUB: [u8; 97] = [
    0x04, 0xcd, 0x9b, 0xd5, 0x9f, 0x80, 0x83, 0x0a, 0xec, 0x09, 0x4a, 0xf3, 0x16, 0x4a, 0x3e, 0x5c,
    0xcf, 0x77, 0xac, 0xde, 0x67, 0x05, 0x0d, 0x1d, 0x07, 0xb6, 0xdc, 0x16, 0xfb, 0x5a, 0x8b, 0x14,
    0xdb, 0xe2, 0x71, 0x60, 0xc4, 0xba, 0x45, 0x95, 0x11, 0x89, 0x8e, 0xea, 0x06, 0xdf, 0xf7, 0x2a,
    0x16, 0x1c, 0xa4, 0xb9, 0xc5, 0xc5, 0x32, 0xe0, 0x03, 0xe0, 0x1e, 0x82, 0x18, 0x38, 0x8b, 0xd7,
    0x45, 0xd8, 0x0a, 0x6a, 0x6e, 0xe6, 0x00, 0x77, 0xfb, 0x02, 0x51, 0x7d, 0x22, 0xd8, 0x0a, 0x6e,
    0x9a, 0x5b, 0x77, 0xdf, 0xf0, 0xfa, 0x41, 0xec, 0x39, 0xdc, 0x75, 0xca, 0x68, 0x07, 0x0c, 0x1f,
    0xea,
];

/// OID 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
const OID_ECDSA_SHA384: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// OID 1.3.132.0.34 (secp384r1)
const OID_SECP384R1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// OID 2.5.29.17 (subjectAltName)
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

#[derive(Debug, Clone)]
pub struct ParsedX509<'a> {
    pub tbs_raw: &'a [u8],
    pub sig_is_ecdsa_sha384: bool,
    pub signature: &'a [u8],
    pub p384_pubkey: Option<&'a [u8]>,
    pub dns_names: Vec<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, hdr_len) = if data[1] & 0x80 == 0 {
        (usize::from(data[1]), 2usize)
    } else {
        let n = usize::from(data[1] & 0x7f);
        if n == 0 || n > 3 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | usize::from(data[2 + i]);
        }
        (l, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[..end], &data[hdr_len..end], &data[end..]))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_x509_time(tag: u8, val: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(val).ok()?;
    let (y, rest) = if tag == 0x17 && s.len() == 13 && s.ends_with('Z') {
        let yy: i64 = s[0..2].parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, &s[2..12])
    } else if tag == 0x18 && s.len() == 15 && s.ends_with('Z') {
        let y: i64 = s[0..4].parse().ok()?;
        (y, &s[4..14])
    } else {
        return None;
    };
    let mo: i64 = rest[0..2].parse().ok()?;
    let da: i64 = rest[2..4].parse().ok()?;
    let hh: i64 = rest[4..6].parse().ok()?;
    let mm: i64 = rest[6..8].parse().ok()?;
    let ss: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, da) * 86400 + hh * 3600 + mm * 60 + ss)
}

fn extract_san_dns_names(ext_seq: &[u8], out: &mut Vec<String>) {
    let mut cur = ext_seq;
    while !cur.is_empty() {
        let Some((tag, _, ext_body, rest)) = read_tlv(cur) else {
            break;
        };
        cur = rest;
        if tag != 0x30 {
            continue;
        }
        let Some((oid_tag, _, oid_val, after_oid)) = read_tlv(ext_body) else {
            continue;
        };
        if oid_tag != 0x06 || oid_val != OID_SAN {
            continue;
        }
        let Some((mut vtag, _, mut vval, after_v)) = read_tlv(after_oid) else {
            continue;
        };
        if vtag == 0x01 {
            let Some((nt, _, nv, _)) = read_tlv(after_v) else {
                continue;
            };
            vtag = nt;
            vval = nv;
        }
        if vtag != 0x04 {
            continue;
        }
        let Some((0x30, _, mut names_cur, _)) = read_tlv(vval) else {
            continue;
        };
        while !names_cur.is_empty() {
            let Some((ntag, _, nval, nrest)) = read_tlv(names_cur) else {
                break;
            };
            names_cur = nrest;
            if ntag == 0x82 {
                if let Ok(name) = std::str::from_utf8(nval) {
                    out.push(name.to_ascii_lowercase());
                }
            }
        }
    }
}

pub fn parse_x509_der(der: &[u8]) -> Option<ParsedX509<'_>> {
    let (0x30, _, cert_body, rem) = read_tlv(der)? else {
        return None;
    };
    if !rem.is_empty() {
        return None;
    }
    let (0x30, tbs_raw, tbs_body, after_tbs) = read_tlv(cert_body)? else {
        return None;
    };
    let (0x30, _, sig_alg_body, after_sig_alg) = read_tlv(after_tbs)? else {
        return None;
    };
    let (0x03, _, sig_bits, tail) = read_tlv(after_sig_alg)? else {
        return None;
    };
    if !tail.is_empty() || sig_bits.is_empty() || sig_bits[0] != 0 {
        return None;
    }
    let signature = &sig_bits[1..];
    let sig_is_ecdsa_sha384 = sig_alg_body
        .windows(OID_ECDSA_SHA384.len())
        .any(|w| w == OID_ECDSA_SHA384);

    // Walk TBS fields: [0] version (opt), serial, sigAlg, issuer, validity, subject, spki, [3] exts
    let mut cur = tbs_body;
    let (t0, _, _, r0) = read_tlv(cur)?;
    if t0 == 0xA0 {
        cur = r0;
    }
    let (_, _, _, r1) = read_tlv(cur)?; // serialNumber
    let (_, _, _, r2) = read_tlv(r1)?; // signature
    let (_, _, _, r3) = read_tlv(r2)?; // issuer
    let (0x30, _, val_body, r4) = read_tlv(r3)? else {
        return None;
    };
    let (t_nb, _, v_nb, after_nb) = read_tlv(val_body)?;
    let (t_na, _, v_na, _) = read_tlv(after_nb)?;
    let not_before_unix = parse_x509_time(t_nb, v_nb)?;
    let not_after_unix = parse_x509_time(t_na, v_na)?;

    let (_, _, _, r5) = read_tlv(r4)?; // subject
    let (0x30, _, spki_body, mut r6) = read_tlv(r5)? else {
        return None;
    };
    let (0x30, _, spki_alg, after_spki_alg) = read_tlv(spki_body)? else {
        return None;
    };
    let (0x03, _, spki_bits, _) = read_tlv(after_spki_alg)? else {
        return None;
    };
    let is_p384 = spki_alg
        .windows(OID_SECP384R1.len())
        .any(|w| w == OID_SECP384R1);
    let p384_pubkey = if is_p384 && spki_bits.len() == 98 && spki_bits[0] == 0 && spki_bits[1] == 0x04 {
        Some(&spki_bits[1..])
    } else {
        None
    };

    let mut dns_names = Vec::new();
    while !r6.is_empty() {
        let Some((et, _, ev, er)) = read_tlv(r6) else {
            break;
        };
        r6 = er;
        if et == 0xA3 {
            if let Some((0x30, _, exts, _)) = read_tlv(ev) {
                extract_san_dns_names(exts, &mut dns_names);
            }
        }
    }

    Some(ParsedX509 {
        tbs_raw,
        sig_is_ecdsa_sha384,
        signature,
        p384_pubkey,
        dns_names,
        not_before_unix,
        not_after_unix,
    })
}

pub fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some(dot) = h.find('.') {
            return dot > 0 && &h[dot + 1..] == suffix;
        }
    }
    false
}

/// Verifies a DER certificate chain (`[leaf, inter1, ...]`) for `host` anchored on `ISRG_ROOT_X2_P384_PUB`.
/// Returns the verified leaf 97-byte P-384 public key on success.
pub fn verify_p384_chain_for_host(chain_der: &[&[u8]], host: &str) -> Result<[u8; 97], &'static str> {
    if chain_der.is_empty() {
        return Err("empty_cert_chain");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut parsed = Vec::with_capacity(chain_der.len());
    for raw in chain_der {
        parsed.push(parse_x509_der(raw).ok_or("x509_parse_failed")?);
    }

    let leaf = &parsed[0];
    if now > 0 && (now < leaf.not_before_unix || now > leaf.not_after_unix) {
        return Err("leaf_cert_expired");
    }
    if !leaf.dns_names.iter().any(|n| dns_name_matches(n, host)) {
        return Err("hostname_mismatch");
    }
    let leaf_pub_slice = leaf.p384_pubkey.ok_or("leaf_not_p384")?;
    let mut leaf_pub = [0u8; 97];
    leaf_pub.copy_from_slice(leaf_pub_slice);

    // Walk chain from leaf upward until a cert verifies directly under ISRG_ROOT_X2_P384_PUB
    let mut anchored = false;
    for i in 0..parsed.len() {
        let cert = &parsed[i];
        if now > 0 && (now < cert.not_before_unix || now > cert.not_after_unix) {
            return Err("chain_cert_expired");
        }
        if cert.sig_is_ecdsa_sha384
            && verify_p384_sha384(&ISRG_ROOT_X2_P384_PUB, cert.tbs_raw, cert.signature)
        {
            anchored = true;
            break;
        }
        if i + 1 >= parsed.len() {
            return Err("chain_not_anchored_to_isrg_root_x2");
        }
        let issuer = &parsed[i + 1];
        let issuer_pub = issuer.p384_pubkey.ok_or("issuer_not_p384")?;
        if !cert.sig_is_ecdsa_sha384
            || !verify_p384_sha384(issuer_pub, cert.tbs_raw, cert.signature)
        {
            return Err("chain_signature_invalid");
        }
    }
    if !anchored {
        return Err("chain_unanchored");
    }
    Ok(leaf_pub)
}
