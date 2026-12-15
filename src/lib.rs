#![forbid(unsafe_code)]

//! BlindVPN (`BVPN0001`) standalone zero-dependency cryptographic VPN client core.

use core::fmt;

// ============================================================================
// Cryptographic Core (`src/crypto/`)
// ============================================================================
#[path = "crypto/chacha_poly.rs"]
pub mod chacha_poly;
#[path = "crypto/handshake.rs"]
pub mod handshake;
#[path = "crypto/multihop_onion.rs"]
pub mod multihop_onion;
#[path = "crypto/poly1305.rs"]
mod poly1305;
#[path = "crypto/sha256_hkdf.rs"]
pub mod sha256_hkdf;
#[path = "crypto/wire_packet.rs"]
pub mod wire_packet;
#[path = "crypto/x25519_kdf.rs"]
pub mod x25519_kdf;

// ============================================================================
// Transport, FEC, QoS, DNS & Relay (`src/transport/`)
// ============================================================================
#[path = "transport/boundary_fsm.rs"]
pub mod boundary_fsm;
#[path = "transport/compress_frame.rs"]
pub mod compress_frame;
#[path = "transport/compress_lzss.rs"]
mod compress_lzss;
#[path = "transport/dns_turbo/mod.rs"]
pub mod dns_turbo;
#[path = "transport/fec_turbo.rs"]
pub mod fec_turbo;
#[path = "transport/l3_downlink_qos/mod.rs"]
pub mod l3_downlink_qos;
#[path = "transport/l3_erasure_fec.rs"]
pub mod l3_erasure_fec;
#[path = "transport/live_relay/mod.rs"]
pub mod live_relay;
#[path = "transport/native_relay.rs"]
pub mod native_relay;
#[path = "transport/socks5_wss.rs"]
pub mod socks5_wss;
#[path = "transport/stream_qos/mod.rs"]
pub mod stream_qos;
#[path = "transport/udp_batch.rs"]
pub mod udp_batch;
#[path = "transport/vpn_l3_proto.rs"]
pub mod vpn_l3_proto;

// ============================================================================
// OS Drivers, Kill-Switch & TUN Runners (`src/os/`)
// ============================================================================
#[path = "os/leak_killswitch.rs"]
pub mod leak_killswitch;
#[path = "os/os_drivers.rs"]
pub mod os_drivers;
#[path = "os/os_drivers_mobile.rs"]
mod os_drivers_mobile;
#[path = "os/vpn_l3_client/mod.rs"]
pub mod vpn_l3_client;
#[path = "os/vpn_l3_macos.rs"]
pub mod vpn_l3_macos;
#[path = "os/vpn_l3_windows.rs"]
pub mod vpn_l3_windows;

// ============================================================================
// Maat Native UI, Canvas, X11 & Updater (`src/ui/`)
// ============================================================================
#[path = "ui/client_support.rs"]
pub mod client_support;
#[path = "ui/maat_native_canvas.rs"]
pub mod maat_native_canvas;
#[path = "ui/maat_native_ui/mod.rs"]
pub mod maat_native_ui;
#[cfg(unix)]
#[path = "ui/maat_native_x11.rs"]
pub mod maat_native_x11;
#[path = "ui/self_update.rs"]
pub mod self_update;
#[path = "ui/state_atom.rs"]
pub mod state_atom;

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

/// Suppress console window flashes for background helper subprocesses on Windows.
pub fn hide_windows_console(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Detach a spawned Windows GUI process from any parent console / terminal group.
pub fn detach_windows_gui_process(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}
