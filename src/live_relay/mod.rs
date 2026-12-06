#![forbid(unsafe_code)]

//! Production RFC 6455 WebSocket (`WSS :443`) BlindVPN egress relay,
//! SSRF-hardened target validator, and persistent multi-connection SOCKS5 -> WSS
//! client daemon (`0` external crates, `#![forbid(unsafe_code)]`).

mod consts;
mod egress;
mod forward;
mod socks5;
mod ws_frame;

pub use consts::{
    DEFAULT_LIVE_RELAY_WSS_URL, DEFAULT_OPS_TARGET_ADDR, OPS_ATTEST_HEADER_NAME,
    OPS_INTERNAL_HOSTS, RELAY_BUF_SIZE, WS_GUID, WS_MAX_FRAME_PAYLOAD, WS_OP_BINARY, WS_OP_CLOSE,
    WS_OP_CONT, WS_OP_PING, WS_OP_PONG, WS_OP_TEXT,
};
pub use egress::{
    build_ops_vpn_attest_value, inject_ops_vpn_attest_header, is_ops_internal_target,
    serve_ws_relay_session, serve_ws_relay_session_with_ops,
    serve_ws_relay_session_with_ops_attest, serve_ws_relay_session_with_prefix,
    validate_egress_target, validate_egress_target_with_ops, RelayCounters,
};
pub use forward::{
    parse_relay_url, serve_tcp_wss_forward_daemon, serve_tcp_wss_forward_listener, RelayEndpoint,
};
pub use socks5::{serve_socks5_wss_daemon, serve_socks5_wss_listener};
pub use ws_frame::{
    base64_encode, compute_ws_accept, read_ws_frame_from_stream, rfc6455_ws_accept_digest,
    write_ws_binary_frame,
    write_ws_frame, WsFrame,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_encode;
    use crate::VpnError;
    use std::io::Cursor;
    use std::net::SocketAddr;

    #[test]
    fn rfc3174_sha1_and_rfc6455_accept_key_match_exact_vectors() {
        assert_eq!(
            hex_encode(&rfc6455_ws_accept_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_encode(&rfc6455_ws_accept_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_ne!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQA=")
        );
    }

    #[test]
    fn streaming_ws_frames_roundtrip_small_medium_64k_and_control_opcodes() {
        let payloads = [
            Vec::new(),
            b"hello-blindvpn".to_vec(),
            vec![0x5Au8; 1024],
            vec![0xA5u8; WS_MAX_FRAME_PAYLOAD],
        ];
        for (idx, p) in payloads.iter().enumerate() {
            let mut wire = Vec::new();
            let mask = if idx % 2 == 0 { Some([0x12, 0x34, 0x56, 0x78]) } else { None };
            write_ws_binary_frame(&mut wire, p, mask).expect("write binary ws frame");
            let mut cur = Cursor::new(wire);
            let got = read_ws_frame_from_stream(&mut cur).expect("read binary ws frame");
            assert!(got.fin);
            assert_eq!(got.opcode, WS_OP_BINARY);
            assert_eq!(got.payload, *p);
        }

        let mut ctl = Vec::new();
        write_ws_frame(&mut ctl, WS_OP_PING, b"ping-1", Some([1, 2, 3, 4])).expect("write ping");
        write_ws_frame(&mut ctl, WS_OP_PONG, b"ping-1", None).expect("write pong");
        write_ws_frame(&mut ctl, WS_OP_CLOSE, &[], Some([9, 8, 7, 6])).expect("write close");
        let mut cur = Cursor::new(ctl);
        let f1 = read_ws_frame_from_stream(&mut cur).expect("read ping");
        let f2 = read_ws_frame_from_stream(&mut cur).expect("read pong");
        let f3 = read_ws_frame_from_stream(&mut cur).expect("read close");
        assert_eq!((f1.opcode, f1.payload.as_slice()), (WS_OP_PING, b"ping-1".as_slice()));
        assert_eq!((f2.opcode, f2.payload.as_slice()), (WS_OP_PONG, b"ping-1".as_slice()));
        assert_eq!(f3.opcode, WS_OP_CLOSE);

        let oversized = vec![0u8; WS_MAX_FRAME_PAYLOAD + 1];
        let mut sink = Vec::new();
        assert_eq!(
            write_ws_binary_frame(&mut sink, &oversized, None),
            Err(VpnError::InvalidLength)
        );
    }

    #[test]
    fn ssrf_validator_blocks_all_private_metadata_smtp_and_mapped_ipv6_ranges() {
        let blocked = [
            ("127.0.0.1", 80, false),
            ("127.255.255.254", 443, false),
            ("10.0.0.1", 443, false),
            ("172.16.0.1", 443, false),
            ("172.31.255.254", 443, false),
            ("192.168.1.1", 443, false),
            ("169.254.169.254", 80, false),
            ("100.64.0.1", 443, false),
            ("100.127.255.254", 443, false),
            ("0.0.0.0", 443, false),
            ("224.0.0.1", 443, false),
            ("255.255.255.255", 443, false),
            ("::1", 443, false),
            ("::", 443, false),
            ("fc00::1", 443, false),
            ("fd12:3456::1", 443, false),
            ("fe80::1", 443, false),
            ("ff02::1", 443, false),
            ("::ffff:127.0.0.1", 80, false),
            ("::ffff:169.254.169.254", 80, false),
            ("::ffff:10.0.0.1", 443, false),
            ("1.1.1.1", 25, false),
            ("1.1.1.1", 0, false),
            ("127.0.0.1", 25, true),
            ("127.0.0.1", 0, true),
        ];
        for (host, port, allow_lo) in blocked {
            assert!(
                validate_egress_target(host, port, allow_lo).is_err(),
                "expected SSRF block for ({host}, {port}, allow_lo={allow_lo})"
            );
        }

        let public_ok = validate_egress_target("1.1.1.1", 443, false);
        assert_eq!(public_ok, Ok(SocketAddr::from(([1, 1, 1, 1], 443))));
        let lo_ok = validate_egress_target("127.0.0.1", 8080, true);
        assert_eq!(lo_ok, Ok(SocketAddr::from(([127, 0, 0, 1], 8080))));
        assert_ne!(
            validate_egress_target("127.0.0.1", 80, false).is_ok(),
            public_ok.is_ok()
        );
    }

    #[test]
    fn relay_url_parser_supports_wss_ws_default_ports_and_rejects_bad_schemes() {
        let ep1 = parse_relay_url("wss://blindvpn.lol/vpn/api/relay").expect("wss url");
        assert_eq!(
            ep1,
            RelayEndpoint {
                tls: true,
                host: "blindvpn.lol".to_owned(),
                port: 443,
                path: "/vpn/api/relay".to_owned(),
            }
        );
        let ep2 = parse_relay_url("ws://127.0.0.1:8099/vpn/api/relay").expect("ws url");
        assert!(!ep2.tls);
        assert_eq!(ep2.host, "127.0.0.1");
        assert_eq!(ep2.port, 8099);
        assert_eq!(ep2.path, "/vpn/api/relay");

        assert!(parse_relay_url("https://blindvpn.lol/vpn/api/relay").is_err());
        assert!(parse_relay_url("wss://-evil-flag/vpn/api/relay").is_err());
        assert!(parse_relay_url("ws://127.0.0.1:0/vpn/api/relay").is_err());
    }
}
