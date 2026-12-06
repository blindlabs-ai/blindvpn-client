// BlindVPN Declarative Maat Cockpit Spec: Phi[X(sigma)] -> Native Rust (Desktop + Android)
// Single source of truth for layout geometry, continuous 60 FPS ring animation,
// live /vpn/api/zones Location Picker, and compile-time zero-overlap AABB proofs.
//
// Compiled at build time by `build.rs` (zero handwritten layout constants in Rust,
// zero CMake on Android; Desktop X11/macOS/Windows and Android ANativeWindow share
// 100% of the same compiled UI, animation math, and static overlap invariants).

export const BLINDVPN_MAAT_COCKPIT = {
  schema: "maat.cockpit/v1",
  viewport: { width: 460, height: 760, titlebar_h: 44, footer_h: 44, pad_x: 20, min_gap: 8 },
  animation: {
    continuous_foreground_fps: 60,
    frame_interval_ms: 16,
    idle_sleep_ms: 100,
    ring_count: 2,
    ring_phase_rate: 0.42,
    halo_pulse_rate: 2.2,
    animate_without_hover: true,
  },
  zones: {
    live_endpoint: "/vpn/api/zones",
    picker_mode: "modal_sheet",
    max_visible_rows: 6,
    row_height: 56,
    row_gap: 8,
    header_height: 50,
    reconnect_on_switch: true,
  },
  layout: {
    orb_radius: { default: 64, show_ops: 56, one_banner: 50, one_banner_ops: 46, two_banners: 42 },
    orb_top_pad: { default: 18, compact: 12 },
    title_gap: { default: 20, compact: 14 },
    after_title_gap: { default: 56, compact: 50 },
    zone_card_h: 56,
    ks_card_h: 94,
    card_gap: 8,
    button_h: { default: 38, show_ops: 36 },
  },
  no_overlap_groups: ["root", "account_controls", "ks_seg", "zone_rows"],
  states_to_prove: [
    { name: "signed_out", banners: 0, show_ops: false, signed_out: true, notice_lines: 1 },
    { name: "signed_in_user", banners: 0, show_ops: false, signed_out: false, notice_lines: 1 },
    { name: "signed_in_ops_connected", banners: 0, show_ops: true, signed_out: false, notice_lines: 1 },
    { name: "ops_connected_update_banner", banners: 1, show_ops: true, signed_out: false, notice_lines: 1 },
    { name: "faulted_with_update_banner", banners: 2, show_ops: false, signed_out: false, notice_lines: 2 },
  ],
};
