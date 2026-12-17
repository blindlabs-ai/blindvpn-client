pub const DEFAULT_LIVE_RELAY_WSS_URL: &str = "wss://blindvpn.io/vpn/api/relay";
pub const OPS_INTERNAL_HOSTS: &[&str] = &["ops.blind.internal", "ops.blind.localhost"];
pub const DEFAULT_OPS_TARGET_ADDR: &str = "127.0.0.1:8100";
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const WS_MAX_FRAME_PAYLOAD: usize = 65_536;
pub const RELAY_BUF_SIZE: usize = 16_384;

pub const WS_OP_CONT: u8 = 0x00;
pub const WS_OP_TEXT: u8 = 0x01;
pub const WS_OP_BINARY: u8 = 0x02;
pub const WS_OP_CLOSE: u8 = 0x08;
pub const WS_OP_PING: u8 = 0x09;
pub const WS_OP_PONG: u8 = 0x0A;

pub const OPS_ATTEST_HEADER_NAME: &str = "X-BlindVPN-Attest";
pub(super) const MAX_OPS_HTTP_HEADER_BYTES: usize = 16_384;
