//! Unit tests for `dns_turbo` wire helpers, blocklist, and zero-log cache.

use super::wire_io::{read_u16_be, write_u16_be, write_u32_be, write_wire_qname};
use super::{
    build_sample_dns_query, is_tracker_domain, parse_dns_query, run_dns_turbo_telemetry,
    DnsTurboCache, DnsTurboConfig, DnsVerdict, DNS_HEADER_LEN, DNS_MAX_WIRE_REPLY_LEN,
    DNS_QTYPE_A,
};

#[test]
fn wire_io_primitives_roundtrip_and_reject_oob() {
    let mut buf = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    write_u16_be(&mut buf, 0, 0xBEEF).expect("write u16");
    write_u32_be(&mut buf, 2, 0x0102_0304).expect("write u32");
    assert_eq!(read_u16_be(&buf, 0), Ok(0xBEEF));
    assert_eq!(read_u16_be(&buf, 2), Ok(0x0102));
    assert_eq!(read_u16_be(&buf, 4), Ok(0x0304));
    assert!(write_u16_be(&mut buf, DNS_MAX_WIRE_REPLY_LEN - 1, 1).is_err());
    assert!(write_u32_be(&mut buf, DNS_MAX_WIRE_REPLY_LEN - 2, 1).is_err());

    let end = write_wire_qname(b"Example.COM", &mut buf, DNS_HEADER_LEN).expect("qname");
    assert_eq!(&buf[DNS_HEADER_LEN..end], b"\x07example\x03com\x00");
    assert!(write_wire_qname(b"", &mut buf, DNS_HEADER_LEN).is_err());
    assert!(write_wire_qname(b"bad..name", &mut buf, DNS_HEADER_LEN).is_err());
}

#[test]
fn blocklist_and_cache_counterfactual_smoke() {
    assert!(is_tracker_domain(b"stats.g.doubleclick.net"));
    assert!(!is_tracker_domain(b"blindvpn.lol"));

    let mut tracker_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let tlen = build_sample_dns_query(0x1234, b"stats.g.doubleclick.net", DNS_QTYPE_A, &mut tracker_pkt)
        .expect("build tracker");
    let mut clean_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let clen = build_sample_dns_query(0x5678, b"blindvpn.lol", DNS_QTYPE_A, &mut clean_pkt)
        .expect("build clean");

    let mut cache = DnsTurboCache::new(DnsTurboConfig::default_config());
    let mut reply = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let (v_track, rlen) = cache
        .process_wire_query(&tracker_pkt[..tlen], 100, &mut reply)
        .expect("sinkhole");
    assert_eq!(v_track, DnsVerdict::Sinkholed);
    assert!(rlen >= DNS_HEADER_LEN);

    let q_clean = parse_dns_query(&clean_pkt[..clen]).expect("parse clean");
    assert_eq!(cache.evaluate_query(&q_clean, 100), DnsVerdict::Pass);
    cache.insert_query(&q_clean, DnsVerdict::Pass, [1, 2, 3, 4], 60, 100);
    assert_eq!(cache.evaluate_query(&q_clean, 110), DnsVerdict::CacheHit);

    let rep = run_dns_turbo_telemetry();
    assert!(rep.sample_blocked && rep.sample_passed);
}
