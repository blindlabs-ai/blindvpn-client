//! Unit tests for `stream_qos` L4 cadence classification, FQ-CoDel, and host policies.

use super::{
    classify_stream_host, is_streaming_tracker_host, run_stream_qos_telemetry, FlowBehavior,
    FlowCadenceTracker, FqCodelScheduler, QueuedPacket, StreamPlatform,
};

#[test]
fn host_classifier_protects_unseen_and_sinkholes_trackers() {
    assert!(is_streaming_tracker_host(b"spade.twitch.tv"));
    assert!(classify_stream_host(b"spade.twitch.tv").allow_sinkhole);

    let unseen = classify_stream_host(b"origin.unseen-stream.example:443");
    assert!(!unseen.allow_sinkhole);
    assert!(unseen.tcp_nodelay);
    assert_eq!(unseen.platform, StreamPlatform::Bulk);

    let twitch = classify_stream_host(b"video-weaver.jtvnw.net");
    assert!(!twitch.allow_sinkhole);
    assert_eq!(twitch.platform, StreamPlatform::Twitch);
    assert_eq!(twitch.priority_lane, 0);
}

#[test]
fn fq_codel_and_telemetry_smoke() {
    let mut tracker = FlowCadenceTracker::new();
    assert_eq!(
        tracker.observe_packet(0x42, 128, 10, false),
        FlowBehavior::SparseInteractive
    );

    let mut sched = FqCodelScheduler::new();
    let (_, q_bulk) = sched.enqueue_flow(
        0x1111,
        QueuedPacket {
            enqueue_us: 1_000,
            flow_id: 9,
            bytes: 1_460,
            seq: 1,
            lane: 2,
            cache_pad: [0u8; 11],
        },
        10,
        true,
    );
    assert!(q_bulk);
    assert!(sched.dequeue(11).is_some());

    let report = run_stream_qos_telemetry();
    assert!(report.unseen_sites_locked);
    assert_eq!(report.qos_fec_rebuffers, 0);
}
