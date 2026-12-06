//! Shared constants and domain classification tables for `stream_qos`.

pub const STREAM_TARGET_BUFFER_MS: u32 = 2_000;
pub const INTERACTIVE_TARGET_BUFFER_MS: u32 = 150;
pub const LLHLS_PARTIAL_SEGMENTS: usize = 120;
pub const LLHLS_SEGMENT_DURATION_MS: u32 = 250;
pub const LANE_QUEUE_CAP: usize = 64;

pub const CODEL_TARGET_MS: u32 = 5;
pub const CODEL_INTERVAL_MS: u32 = 100;
pub const FLOW_TABLE_CAP: usize = 64;
pub const FLOW_PAUSE_THRESHOLD_MS: u32 = 120;
pub const FQ_BUCKETS: usize = 8;
pub const FQ_BUCKET_CAP: usize = 64;

pub(super) const FEC_DATA_SHARDS_PER_BLOCK: usize = 8;
pub(super) const FEC_MAX_PARITY_PER_BLOCK: usize = 4;
pub(super) const FEC_VERIFY_SHARD_BYTES: usize = 32;

pub(super) const LINK_BYTES_PER_MS: f64 = 2_250.0;
pub(super) const INV_LINK_BYTES_PER_MS: f64 = 1.0 / LINK_BYTES_PER_MS;
pub(super) const ONE_BULK_MTU_MS: f64 = 1_460.0 / LINK_BYTES_PER_MS;

pub(super) const CLASS_TWITCH: u8 = 0;
pub(super) const CLASS_KICK: u8 = 1;
pub(super) const CLASS_YOUTUBE: u8 = 2;
pub(super) const CLASS_GENERAL_LIVE: u8 = 3;
pub(super) const CLASS_INTERACTIVE: u8 = 4;
pub(super) const CLASS_BULK: u8 = 5;
pub(super) const CLASS_TRACKER: u8 = 6;

pub(super) const BEHAVIOR_SPARSE_INTERACTIVE: u8 = 0;
pub(super) const BEHAVIOR_PERIODIC_MEDIA: u8 = 1;
pub(super) const BEHAVIOR_SUSTAINED_BULK: u8 = 2;

pub(super) const FLOW_PROBE_LIMIT: usize = 8;

pub(super) const EXPLICIT_STREAM_TRACKERS: &[&[u8]] = &[
    b"spade.twitch.tv",
    b"trowel.twitch.tv",
    b"countess.twitch.tv",
    b"imasdk.googleapis.com",
    b"pagead2.googlesyndication.com",
    b"googleads.g.doubleclick.net",
    b"doubleclick.net",
    b"criteo.com",
];

pub(super) const TWITCH_SUFFIXES: &[&[u8]] = &[
    b"ttvnw.net",
    b"usher.ttvnw.net",
    b"gql.twitch.tv",
    b"twitch.tv",
    b"jtvnw.net",
];

pub(super) const KICK_SUFFIXES: &[&[u8]] = &[
    b"live-video.net",
    b"kick.com",
    b"edge.kick.com",
];

pub(super) const YOUTUBE_SUFFIXES: &[&[u8]] = &[
    b"googlevideo.com",
    b"youtube.com",
    b"ytimg.com",
    b"youtu.be",
];

pub(super) const GENERAL_LIVE_SUFFIXES: &[&[u8]] = &[
    b"cloudflarestream.com",
    b"fastly.net",
    b"akamaized.net",
    b"mux.com",
    b"vimeo.com",
];

pub(super) const GENERAL_LIVE_LABELS: &[&[u8]] = &[b"hls", b"llhls", b"live-cdn"];

pub(super) const INTERACTIVE_SUFFIXES: &[&[u8]] = &[b"discord.gg", b"discord.com", b"zoom.us"];

pub(super) const INTERACTIVE_LABELS: &[&[u8]] = &[b"dns", b"stun", b"turn"];

pub(super) const CODEL_STEP_TABLE: [u32; 16] = [
    100, 70, 57, 50, 44, 40, 37, 35, 33, 31, 30, 28, 27, 26, 25, 25,
];
