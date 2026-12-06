#![forbid(unsafe_code)]

//! BlindVPN (`BVPN0001`) standalone zero-dependency cryptographic VPN client core.

use core::fmt;

pub mod boundary_fsm;
pub mod chacha_poly;
pub mod client_support;
pub mod compress_frame;
mod compress_lzss;
pub mod dns_turbo;
pub mod fec_turbo;
pub mod handshake;
pub mod l3_downlink_qos;
pub mod l3_erasure_fec;
pub mod leak_killswitch;
pub mod live_relay;
pub mod maat_native_canvas;
pub mod maat_native_ui;
#[cfg(unix)]
pub mod maat_native_x11;
pub mod multihop_onion;
pub mod native_relay;
pub mod os_drivers;
mod os_drivers_mobile;
mod poly1305;
pub mod self_update;
pub mod sha256_hkdf;
pub mod socks5_wss;
pub mod state_atom;
pub mod stream_qos;
pub mod udp_batch;
pub mod vpn_l3_client;
pub mod vpn_l3_macos;
pub mod vpn_l3_proto;
pub mod vpn_l3_windows;
pub mod wire_packet;
pub mod x25519_kdf;

pub use boundary_fsm::{
    classify_io_error_kind, classify_std_io_error, commutator_defect, io_error_tag_from_std,
    BoundaryEvent, BoundarySnapshot, IoErrorTag, IoFaultClass, L3BoundaryFsm, TransientDecision,
    TunnelHealthState, MAX_TRANSIENT_CONSECUTIVE,
};
pub use chacha_poly::{chacha20_poly1305_open, chacha20_poly1305_seal, ct_eq_16};
pub use compress_frame::{
    decode_pre_aead_frame, encode_pre_aead_frame, shannon_entropy_bits_per_byte, CompressOptions,
    CompressStats, CODEC_LZSS, CODEC_RAW, DEFAULT_PAD_BUCKET, ENTROPY_BYPASS_THRESHOLD,
};
pub use dns_turbo::{
    build_sample_dns_query, build_sinkhole_reply, cache_slot_index, fnv1a64_lower,
    is_tracker_domain, lower_ascii_byte, parse_dns_qname, parse_dns_query,
    run_dns_turbo_self_bench, run_dns_turbo_telemetry, DnsBenchSummary, DnsCacheEntry,
    DnsCacheLookup, DnsQuery, DnsTurboCache, DnsTurboConfig, DnsTurboReport, DnsVerdict,
    TRACKER_DOMAIN_HASHES,
};
pub use fec_turbo::{
    choose_parity_shards, decode_block_into, encode_block_into, gf256_inv, gf256_mul,
    gf256_mul_acc8, run_fec_turbo_self_bench, run_fec_turbo_telemetry, xor_parity8,
    BbrPacingState, FecBenchSummary, FecTelemetry, FecTurboConfig, FecTurboDecoder,
    FecTurboEncoder, FecTurboReport,
};
pub use handshake::{
    BlindPassToken, HandshakeInitMsg, HandshakeInitiator, HandshakeRespMsg, HandshakeResponder,
    SessionKeys,
};
pub use leak_killswitch::{
    evaluate_egress_packet, is_allowed, EgressPacket, FirewallVerdict, IpAddrKind, IpProto,
    KillSwitchPolicy, SplitTunnelRule,
};
pub use multihop_onion::{
    peel_entry_hop, peel_exit_hop, seal_onion_2hop, seal_onion_2hop_with_opts, EntryPeelResult,
    ExitPeelResult, HopSession, OnionExitRoute,
};
pub use os_drivers::{
    all_platforms, compile_os_config, parse_platform, CompiledOsConfig, OsPlatform, TunnelProfile,
};
pub use sha256_hkdf::{hkdf_expand, hkdf_expand_32, hkdf_extract, hmac_sha256, sha256};
pub use socks5_wss::{
    build_wss_upgrade_request, classify_socks5_target, decode_ws_frame, encode_socks5_method_ok,
    encode_socks5_reply, encode_ws_binary_frame, parse_socks5_connect, parse_socks5_greeting,
    Socks5Addr, Socks5ConnectReq, Socks5TurboDecision,
};
pub use stream_qos::{
    classify_stream_host, is_streaming_tracker_host, run_stream_qos_telemetry, FlowBehavior,
    FlowCadenceEntry, FlowCadenceTracker, FqCodelScheduler, QueuedPacket, StreamAbrScheduler,
    StreamPlatform, StreamPolicy, StreamQosReport, CODEL_INTERVAL_MS, CODEL_TARGET_MS,
};
pub use wire_packet::{
    nonce_from_counter, open_wire_packet, seal_wire_packet, seal_wire_packet_with_opts,
    ReplayWindow64, WirePacket, FLAG_FEC_SHARD, FLAG_PRE_AEAD_FRAME,
};
pub use x25519_kdf::{x25519, x25519_basepoint, KeyPair, X25519_BASEPOINT};

pub const BVPN_MAGIC: [u8; 8] = *b"BVPN0001";
pub const BVPN_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnError {
    InvalidLength,
    BadMagic,
    AuthFailed,
    ReplayDetected,
    InvalidInput,
    UnsupportedPlatform,
    HandshakeFailed,
    IoError(String),
}

impl fmt::Display for VpnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid packet or buffer length"),
            Self::BadMagic => f.write_str("bad BVPN0001 wire magic"),
            Self::AuthFailed => f.write_str("AEAD authentication tag mismatch"),
            Self::ReplayDetected => f.write_str("anti-replay window rejected counter"),
            Self::InvalidInput => f.write_str("invalid input parameters"),
            Self::UnsupportedPlatform => f.write_str("unsupported target OS platform"),
            Self::HandshakeFailed => f.write_str("handshake verification failed"),
            Self::IoError(msg) => {
                f.write_str("io error: ")?;
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for VpnError {}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, VpnError> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(VpnError::InvalidLength);
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = hex_nibble(*raw.get(idx).ok_or(VpnError::InvalidLength)?)?;
        let lo = hex_nibble(*raw.get(idx + 1).ok_or(VpnError::InvalidLength)?)?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, VpnError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VpnError::InvalidInput),
    }
}
