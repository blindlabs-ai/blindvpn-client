include!(concat!(env!("OUT_DIR"), "/maat_cockpit_gen.rs"));

/// Sign-in field placeholder (generic; never suggests any internal account).
pub const INPUT_PLACEHOLDER: &str = "16-digit account, share code, or email";

pub(super) const C_TEXT: u32 = 0x00E8_EDF4;
pub(super) const C_TEXT_2: u32 = 0x0094_A3B8;
pub(super) const C_MUTED: u32 = 0x0064_748B;
pub(super) const C_CARD_TOP: u32 = 0x0011_1924;
pub(super) const C_CARD_BOT: u32 = 0x000E_151F;
pub(super) const C_HAIRLINE: u32 = 0x001C_2736;
pub(super) const C_HAIRLINE_HOT: u32 = 0x002E_4A52;
pub(super) const C_EMERALD: u32 = 0x0010_B981;
pub(super) const C_EMERALD_LT: u32 = 0x0034_D399;
pub(super) const C_CYAN: u32 = 0x0022_D3EE;
pub(super) const C_AMBER: u32 = 0x00F5_9E0B;
pub(super) const C_AMBER_LT: u32 = 0x00FC_D34D;
pub(super) const C_RED: u32 = 0x00EF_4444;
