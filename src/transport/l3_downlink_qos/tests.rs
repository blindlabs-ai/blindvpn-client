//! Unit tests for `l3_downlink_qos` 5-tuple hashing, ECN marking, and fair pacer.

use super::{
    extract_flow_hash, extract_flow_tuple, extract_session_key, try_mark_ip_ecn_ce,
    L3FlowFairPacer,
};

fn sample_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, tos: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45;
    pkt[1] = tos;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
    pkt
}

#[test]
fn tuple_session_and_ecn_roundtrip() {
    let mut pkt = sample_ipv4_udp([1, 1, 1, 1], [10, 66, 2, 7], 53, 55555, 0x02);
    let (tuple, sparse) = extract_flow_tuple(&pkt);
    assert_eq!(tuple.ip_ver, 4);
    assert!(sparse);
    assert_eq!(extract_session_key(&pkt), (2 << 8) | 7);
    assert_ne!(extract_flow_hash(&pkt), 0);

    assert!(try_mark_ip_ecn_ce(&mut pkt));
    assert_eq!(pkt[1] & 0x03, 0x03);
    assert!(!try_mark_ip_ecn_ce(&mut pkt));
}

#[test]
fn pacer_enqueue_dequeue_smoke() {
    let pkt = sample_ipv4_udp([1, 1, 1, 1], [10, 66, 0, 2], 443, 12345, 0);
    let mut pacer = L3FlowFairPacer::new();
    let out_enq = pacer.enqueue(&pkt, 100);
    assert!(out_enq.accepted);
    assert_eq!(pacer.queued_packets(), 1);

    let mut out = Vec::new();
    let meta = pacer.dequeue_into(200, &mut out).expect("dequeued");
    assert_eq!(meta.len, pkt.len());
    assert_eq!(out, pkt);
    assert!(pacer.is_empty());
}
