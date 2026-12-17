use crate::maat_native_canvas::{
    rect_contains, NativeFrameBuffer, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR,
};
use crate::state_atom::TUN_CONNECTING;
use crate::vpn_l3_proto::KillSwitchMode;

use super::consts::{
    C_AMBER_LT, C_CARD_BOT, C_CARD_TOP, C_EMERALD_LT, C_HAIRLINE, C_HAIRLINE_HOT, C_TEXT_2,
    INPUT_PLACEHOLDER, TITLEBAR_H,
};
use super::types::{LayoutRect, NativeCockpitApp};

// Unified BlindLabs 4-Color Signal Grammar & Obsidian Canvas tokens
pub(super) const C_BG: u32 = 0x000B_1018;
pub(super) const C_CARD: u32 = 0x0011_1824;
pub(super) const C_ELEV: u32 = 0x0016_1F2E;
pub(super) const C_MUTED: u32 = 0x008B_97A8;
pub(super) const C_TEXT: u32 = super::consts::C_TEXT;
pub(super) const C_EMERALD: u32 = super::consts::C_EMERALD;
pub(super) const C_AMBER: u32 = super::consts::C_AMBER;
pub(super) const C_RED: u32 = super::consts::C_RED;
pub(super) const C_CYAN: u32 = 0x0038_BDF8;

const _: u32 = super::consts::C_CYAN;

/// Vertical text origin that optically centers one line of `size` px text in an `h` px box.
#[inline]
fn vcenter(top: i32, h: i32, size: f32) -> i32 {
    top + ((h as f32) * 0.5 - size * 0.5).round() as i32
}

/// Greedy proportional word-wrap into at most `max_lines`; overflow ellipsizes the last line.
fn wrap_text(text: &str, size: f32, max_w: i32, max_lines: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let cand = if cur.is_empty() {
            word.to_owned()
        } else {
            format!("{cur} {word}")
        };
        if cur.is_empty() || NativeFrameBuffer::measure_text(&cand, size, 0.0) <= max_w {
            cur = cand;
        } else if out.len() + 1 < max_lines.max(1) {
            out.push(std::mem::replace(&mut cur, word.to_owned()));
        } else {
            cur = cand;
        }
    }
    if !cur.is_empty() {
        out.push(NativeFrameBuffer::fit_text(&cur, size, 0.0, max_w));
    }
    out
}

fn draw_primary_button(
    fb: &mut NativeFrameBuffer,
    r: (i32, i32, i32, i32),
    hover: bool,
    label: &str,
) {
    let (top, bot) = if hover {
        (0x0020_D39D, 0x0012_B184)
    } else {
        (0x0013_C08C, 0x000E_A274)
    };
    fb.fill_round_rect(r, 10.0, top, bot, None);
    fb.draw_text_center(
        r.0 + r.2 / 2,
        vcenter(r.1, r.3, 14.0),
        14.0,
        WEIGHT_BOLD,
        label,
        0x0003_2419,
    );
}

fn draw_secondary_button(
    fb: &mut NativeFrameBuffer,
    r: (i32, i32, i32, i32),
    hover: bool,
    label: &str,
) {
    let bg = if hover { C_ELEV } else { C_CARD };
    fb.fill_round_rect(
        r,
        10.0,
        bg,
        bg,
        Some(if hover { 0x0034_455C } else { 0x0026_3345 }),
    );
    fb.draw_text_center(
        r.0 + r.2 / 2,
        vcenter(r.1, r.3, 14.0),
        14.0,
        WEIGHT_MEDIUM,
        label,
        C_TEXT,
    );
}

#[derive(Clone, Copy)]
enum FooterPillTone {
    Neutral,
    Accent,
    Danger,
}

fn draw_footer_pill(
    fb: &mut NativeFrameBuffer,
    r: (i32, i32, i32, i32),
    hover: bool,
    label: &str,
    tone: FooterPillTone,
) {
    let (bg, border, fg) = match tone {
        FooterPillTone::Neutral => (
            if hover { C_ELEV } else { C_CARD },
            if hover { 0x0034_455C } else { 0x0022_2E3F },
            if hover { C_TEXT } else { C_TEXT_2 },
        ),
        FooterPillTone::Accent => (
            if hover { C_ELEV } else { C_CARD },
            if hover { 0x0016_5E4A } else { 0x0022_2E3F },
            if hover { C_EMERALD_LT } else { 0x006E_E7B7 },
        ),
        FooterPillTone::Danger => (
            if hover { 0x0033_1219 } else { C_CARD },
            if hover { C_RED } else { 0x0022_2E3F },
            if hover { 0x00FE_CACA } else { C_TEXT_2 },
        ),
    };
    fb.fill_round_rect(r, 8.0, bg, bg, Some(border));
    fb.draw_text_center(
        r.0 + r.2 / 2,
        vcenter(r.1, r.3, 11.5),
        11.5,
        WEIGHT_MEDIUM,
        label,
        fg,
    );
}

impl NativeCockpitApp {
    fn render_titlebar(
        &mut self,
        fb: &mut NativeFrameBuffer,
        connected: bool,
        proxy_only: bool,
        faulted: bool,
    ) {
        let w = self.width as i32;
        fb.fill_rect((0, 0, w, TITLEBAR_H), 0x0006_0A10, 120);
        fb.fill_rect((0, TITLEBAR_H - 1, w, 1), C_HAIRLINE, 255);
        fb.draw_shield_mark(24, TITLEBAR_H / 2, 10, C_EMERALD, 0x0008_1410);
        fb.draw_text_ex(
            42,
            vcenter(0, TITLEBAR_H, 15.0),
            15.0,
            WEIGHT_BOLD,
            0.2,
            140,
            "BlindVPN",
            C_TEXT,
        );

        let (min_btn, close_btn) = self.chrome_button_rects();
        let min_h = rect_contains(min_btn, self.mouse_x, self.mouse_y);
        let close_h = rect_contains(close_btn, self.mouse_x, self.mouse_y);
        if min_h {
            fb.fill_rect(min_btn, 0x0022_2D3D, 200);
        }
        if close_h {
            fb.fill_rect(close_btn, 0x00E5_484D, 235);
        }
        let mcx = (min_btn.0 + min_btn.2 / 2) as f32;
        let mcy = (TITLEBAR_H / 2) as f32;
        fb.draw_line_aa(
            mcx - 5.0,
            mcy + 0.5,
            mcx + 5.0,
            mcy + 0.5,
            1.4,
            if min_h { C_TEXT } else { C_TEXT_2 },
        );
        let ccx = (close_btn.0 + close_btn.2 / 2) as f32;
        let xc = if close_h { 0x00FF_FFFF } else { C_TEXT_2 };
        fb.draw_line_aa(ccx - 4.6, mcy - 4.6, ccx + 4.6, mcy + 4.6, 1.4, xc);
        fb.draw_line_aa(ccx - 4.6, mcy + 4.6, ccx + 4.6, mcy - 4.6, 1.4, xc);

        // Subtle status pill (dot + tracked caps), right-aligned before the window buttons
        let badge_txt = self.status_badge_text();
        let raw_exposed = self.raw_egress_exposed();
        let (pill_bg, pill_border, dot, fg) = if connected {
            (0x000B_2A22, 0x0016_5E4A, C_EMERALD_LT, 0x006E_E7B7)
        } else if proxy_only || (faulted && !raw_exposed) {
            (0x002A_1F0A, 0x005C_430F, C_AMBER, C_AMBER_LT)
        } else if faulted {
            (0x0033_1015, 0x007F_1D1D, C_RED, 0x00FE_CACA)
        } else {
            (0x0012_1A26, 0x0024_3042, super::consts::C_MUTED, C_TEXT_2)
        };
        let tw = NativeFrameBuffer::measure_text(badge_txt, 10.5, 0.7);
        let pw = tw + 30;
        let pr = (min_btn.0 - 8 - pw, (TITLEBAR_H - 22) / 2, pw, 22);
        if pr.0 > 150 {
            fb.fill_round_rect(pr, 11.0, pill_bg, pill_bg, Some(pill_border));
            fb.fill_circle((pr.0 + 12) as f32, (pr.1 + 11) as f32, 3.0, dot, 255);
            fb.draw_text_ex(
                pr.0 + 20,
                vcenter(pr.1, pr.3, 10.5) + 1,
                10.5,
                WEIGHT_MEDIUM,
                0.7,
                i32::MAX,
                badge_txt,
                fg,
            );
        }
    }

    pub fn render(&mut self, fb: &mut NativeFrameBuffer) {
        fb.resize(self.width, self.height);
        let phase = self.started_at.elapsed().as_secs_f32();
        fb.fill_obsidian_aurora(phase);

        let w = self.width as i32;
        let h = self.height as i32;
        let cx = w / 2;
        let inner_w = (w - 40).min(440);
        let inner_x = cx - inner_w / 2;

        let connected = self.is_connected();
        let proxy_only = self.is_proxy_only();
        let connecting = self.engine.atom().tun_state == TUN_CONNECTING && !proxy_only;
        let faulted = self.tunnel_state == "faulted" && !connected && !proxy_only;
        let raw_exposed = self.raw_egress_exposed();
        let signed_out = self.account_masked.is_empty();
        let show_ops = !signed_out && self.ops_vpn && (connected || proxy_only);
        let foot_y = h - 44;

        self.layout_rects.clear();
        self.layout_rects.push(LayoutRect {
            name: "titlebar",
            group: "root",
            rect: (0, 0, w, TITLEBAR_H),
        });
        self.render_titlebar(fb, connected, proxy_only, faulted);

        let mut y = TITLEBAR_H + 12;
        // Loud Danger-Model Fault Banner
        let mut banners = 0;
        if let Some(fault_msg) = self.tunnel_fault_banner.clone() {
            let (d_bg, d_border, d_tag_col, d_fg, d_tag) = if raw_exposed {
                (
                    0x0030_0D12,
                    0x00B9_2C2C,
                    0x00FC_A5A5,
                    0x00FE_CACA,
                    "DANGER: RAW EGRESS EXPOSED",
                )
            } else {
                (
                    0x0029_1D08,
                    0x00A1_6207,
                    C_AMBER_LT,
                    0x00FD_E68A,
                    "TUNNEL FAULT - KILL-SWITCH HELD",
                )
            };
            let lines = wrap_text(&fault_msg, 12.0, inner_w - 28, 2);
            let bh = 34 + 16 * (lines.len() as i32);
            let db = (inner_x, y, inner_w, bh);
            fb.fill_round_rect(db, 12.0, d_bg, d_bg, Some(d_border));
            fb.draw_text_ex(
                db.0 + 14,
                db.1 + 10,
                10.5,
                WEIGHT_BOLD,
                0.8,
                db.2 - 28,
                d_tag,
                d_tag_col,
            );
            for (i, ln) in lines.iter().enumerate() {
                fb.draw_text(
                    db.0 + 14,
                    db.1 + 28 + 16 * (i as i32),
                    12.0,
                    WEIGHT_REGULAR,
                    db.2 - 28,
                    ln,
                    d_fg,
                );
            }
            self.layout_rects.push(LayoutRect {
                name: "fault_banner",
                group: "root",
                rect: db,
            });
            y += bh + 8;
            banners += 1;
        }
        // Optional Update Banner
        self.hits.update_btn = (0, 0, 0, 0);
        if self.update_available {
            let ub = (inner_x, y, inner_w, 42);
            self.layout_rects.push(LayoutRect {
                name: "update_banner",
                group: "root",
                rect: ub,
            });
            fb.fill_round_rect(ub, 12.0, 0x0026_1B08, 0x0026_1B08, Some(0x0092_400E));
            fb.fill_circle((ub.0 + 18) as f32, (ub.1 + 21) as f32, 3.5, C_AMBER, 255);
            fb.draw_text(
                ub.0 + 30,
                vcenter(ub.1, ub.3, 13.0),
                13.0,
                WEIGHT_MEDIUM,
                ub.2 - 150,
                "Verified update ready",
                0x00FD_E68A,
            );
            let btn = (ub.0 + ub.2 - 112, ub.1 + 7, 104, 28);
            let bh = rect_contains(btn, self.mouse_x, self.mouse_y);
            fb.fill_round_rect(
                btn,
                8.0,
                if bh { C_AMBER_LT } else { C_AMBER },
                if bh { C_AMBER } else { 0x00D9_7706 },
                None,
            );
            fb.draw_text_center(
                btn.0 + btn.2 / 2,
                vcenter(btn.1, btn.3, 12.5),
                12.5,
                WEIGHT_BOLD,
                "Update Now",
                C_BG,
            );
            self.hits.update_btn = btn;
            y += 50;
            banners += 1;
        }

        // Hero Power Ring (compact smoothly when Ops button or banners are visible so footer never overlaps)
        let compact = banners > 0 || show_ops;
        let orb_r: i32 = if banners >= 2 {
            42
        } else if banners == 1 && show_ops {
            46
        } else if banners > 0 {
            50
        } else if show_ops {
            56
        } else {
            64
        };
        let orb_top_pad = if compact { 12 } else { 18 };
        let orb_cy = y + orb_r + orb_top_pad;
        self.hits.orb = (cx - orb_r, orb_cy - orb_r, orb_r * 2, orb_r * 2);
        self.layout_rects.push(LayoutRect {
            name: "orb",
            group: "root",
            rect: self.hits.orb,
        });
        let orb_hover = rect_contains(self.hits.orb, self.mouse_x, self.mouse_y);
        fb.draw_connect_orb(
            cx,
            orb_cy,
            orb_r as f32,
            connected,
            proxy_only || connecting,
            orb_hover,
            phase,
        );
        let glyph_col = if connected {
            0x006E_E7B7
        } else if proxy_only {
            C_AMBER_LT
        } else if connecting {
            C_CYAN
        } else if faulted {
            if raw_exposed {
                0x00F8_7171
            } else {
                C_AMBER_LT
            }
        } else if orb_hover {
            C_TEXT
        } else {
            0x0094_A3B8
        };
        fb.draw_power_glyph(
            cx as f32,
            orb_cy as f32 + 2.0,
            (orb_r as f32) * 0.30,
            3.4,
            glyph_col,
        );

        let (orb_title, orb_sub, sub_col) = if connected {
            (
                "Protected",
                "Device-wide TUN active - tap to disconnect",
                0x00A7_F3D0,
            )
        } else if proxy_only {
            (
                "Proxy Only",
                "Manual SOCKS5 - not device-wide TUN",
                C_AMBER_LT,
            )
        } else if connecting {
            ("Connecting...", "Establishing encrypted tunnel", C_CYAN)
        } else if faulted {
            (
                "Connection Dropped",
                "Tunnel lost - tap the ring to reconnect",
                if raw_exposed { 0x00FC_A5A5 } else { C_AMBER_LT },
            )
        } else if !self.account_active {
            ("Not Connected", "Sign in below to protect this device", C_TEXT_2)
        } else {
            ("Not Protected", "Tap the ring to connect", C_TEXT_2)
        };
        let title_y = orb_cy + orb_r + if compact { 14 } else { 20 };
        fb.draw_text_center(cx, title_y, 20.0, WEIGHT_BOLD, orb_title, C_TEXT);
        fb.draw_text_center(cx, title_y + 26, 12.5, WEIGHT_REGULAR, orb_sub, sub_col);

        y = title_y + if compact { 50 } else { 56 };
        // Location card (opens live Location Picker sheet)
        let zone_rect = (inner_x, y, inner_w, 56);
        self.hits.zone = zone_rect;
        self.layout_rects.push(LayoutRect {
            name: "zone_card",
            group: "root",
            rect: zone_rect,
        });
        let z_hover = !self.location_picker_open && rect_contains(zone_rect, self.mouse_x, self.mouse_y);
        fb.fill_round_rect(
            zone_rect,
            12.0,
            C_CARD_TOP,
            C_CARD_BOT,
            Some(if z_hover || self.location_picker_open {
                C_HAIRLINE_HOT
            } else {
                C_HAIRLINE
            }),
        );
        fb.draw_text_ex(
            zone_rect.0 + 16,
            zone_rect.1 + 10,
            10.5,
            WEIGHT_MEDIUM,
            1.0,
            200,
            "LOCATION",
            C_MUTED,
        );
        let z_label = self
            .current_zone_label()
            .trim_end_matches(" (Live)")
            .to_owned();
        let z_healthy = self.current_zone_healthy();
        let z_status = match (z_healthy, self.current_zone_ewma_ms()) {
            (true, Some(ms)) => format!("{ms} ms"),
            (true, None) => "Live".to_owned(),
            (false, _) => "Offline".to_owned(),
        };
        let z_status_col = if z_healthy { C_EMERALD_LT } else { C_RED };
        let z_status_w = NativeFrameBuffer::measure_text(&z_status, 12.5, 0.0);
        let live_x = zone_rect.0 + zone_rect.2 - z_status_w - 42;
        fb.draw_text(
            zone_rect.0 + 16,
            zone_rect.1 + 27,
            14.5,
            WEIGHT_MEDIUM,
            (live_x - (zone_rect.0 + 24)).max(80),
            &z_label,
            C_TEXT,
        );
        fb.fill_circle(
            (live_x + 4) as f32,
            (zone_rect.1 + 28) as f32,
            3.5,
            z_status_col,
            255,
        );
        fb.draw_text(
            live_x + 13,
            vcenter(zone_rect.1, zone_rect.3, 12.5),
            12.5,
            WEIGHT_MEDIUM,
            z_status_w + 6,
            &z_status,
            z_status_col,
        );
        let chx = (zone_rect.0 + zone_rect.2 - 18) as f32;
        let chy = (zone_rect.1 + 28) as f32;
        if self.location_picker_open {
            fb.draw_line_aa(chx - 4.5, chy + 2.0, chx, chy - 2.5, 1.6, C_EMERALD_LT);
            fb.draw_line_aa(chx, chy - 2.5, chx + 4.5, chy + 2.0, 1.6, C_EMERALD_LT);
        } else {
            fb.draw_line_aa(chx - 4.5, chy - 2.0, chx, chy + 2.5, 1.6, C_TEXT_2);
            fb.draw_line_aa(chx, chy + 2.5, chx + 4.5, chy - 2.0, 1.6, C_TEXT_2);
        }

        y += 56 + 8;
        // Kill-Switch card: header cycles modes; segmented pills select directly
        let ks_card = (inner_x, y, inner_w, 94);
        let ks_head = (inner_x, y, inner_w, 44);
        self.hits.kill_switch = ks_head;
        self.layout_rects.push(LayoutRect {
            name: "ks_card",
            group: "root",
            rect: ks_card,
        });
        let ks_hover = rect_contains(ks_head, self.mouse_x, self.mouse_y);
        fb.fill_round_rect(
            ks_card,
            12.0,
            C_CARD_TOP,
            C_CARD_BOT,
            Some(if ks_hover { C_HAIRLINE_HOT } else { C_HAIRLINE }),
        );
        fb.draw_text_ex(
            ks_card.0 + 16,
            ks_card.1 + 11,
            10.5,
            WEIGHT_MEDIUM,
            1.0,
            200,
            "KILL-SWITCH",
            C_MUTED,
        );
        fb.draw_text(
            ks_card.0 + 16,
            ks_card.1 + 27,
            12.5,
            WEIGHT_REGULAR,
            ks_card.2 - 32,
            self.kill_switch_help_text(),
            C_TEXT_2,
        );
        let seg_box = (ks_card.0 + 12, ks_card.1 + 52, ks_card.2 - 24, 32);
        fb.fill_round_rect(seg_box, 9.0, 0x0009_0E15, 0x0009_0E15, Some(0x001A_2433));
        let seg_w = (seg_box.2 - 6) / 3;
        let modes = [
            (KillSwitchMode::Off, "Off", 0x0026_3244, 0x003A_4A60, C_TEXT),
            (
                KillSwitchMode::Standard,
                "LAN-Safe",
                0x000F_3A2F,
                C_EMERALD,
                0x006E_E7B7,
            ),
            (
                KillSwitchMode::StrictLockdown,
                "Strict",
                0x0035_270A,
                C_AMBER,
                C_AMBER_LT,
            ),
        ];
        for (i, (mode, label, sel_bg, sel_border, sel_fg)) in modes.iter().enumerate() {
            let sx = seg_box.0 + 3 + seg_w * (i as i32);
            let sw = if i == 2 {
                seg_box.2 - 6 - seg_w * 2
            } else {
                seg_w
            };
            let sr = (sx, seg_box.1 + 3, sw, seg_box.3 - 6);
            self.hits.ks_seg[i] = sr;
            self.layout_rects.push(LayoutRect {
                name: match i {
                    0 => "ks_seg_off",
                    1 => "ks_seg_std",
                    _ => "ks_seg_strict",
                },
                group: "ks_seg",
                rect: sr,
            });
            let selected = self.kill_switch_mode == *mode;
            let hov = rect_contains(sr, self.mouse_x, self.mouse_y);
            if selected {
                fb.fill_round_rect(sr, 7.0, *sel_bg, *sel_bg, Some(*sel_border));
            } else if hov {
                fb.fill_round_rect(sr, 7.0, 0x0014_1C28, 0x0014_1C28, None);
            }
            let fg = if selected {
                *sel_fg
            } else if hov {
                C_TEXT
            } else {
                C_MUTED
            };
            let wt = if selected {
                WEIGHT_MEDIUM
            } else {
                WEIGHT_REGULAR
            };
            fb.draw_text_center(
                sr.0 + sr.2 / 2,
                vcenter(sr.1, sr.3, 12.5),
                12.5,
                wt,
                label,
                fg,
            );
        }

        y += 94 + 8;
        // Account / Auth Card (sized to content and bounded strictly above footer)
        self.hits.input = (0, 0, 0, 0);
        self.hits.sign_in = (0, 0, 0, 0);
        self.hits.create_acct = (0, 0, 0, 0);
        self.hits.ops_btn = (0, 0, 0, 0);
        self.hits.buy_btn = (0, 0, 0, 0);
        self.hits.sign_out = (0, 0, 0, 0);
        let px = inner_x + 16;
        let pw = inner_w - 32;
        let notice_col = if self.status_is_err {
            0x00FE_CACA
        } else if proxy_only {
            C_AMBER_LT
        } else {
            0x00A7_F3D0
        };
        let notice_lines = wrap_text(&self.status_notice, 12.0, pw, 2);
        let notice_h = if notice_lines.is_empty() {
            0
        } else {
            6 + 16 * (notice_lines.len() as i32)
        };
        let btn_h = if show_ops { 36 } else { 38 };
        let body_h = if signed_out {
            10 + 18 + 40 + 10 + btn_h
        } else {
            10 + 22 + 20 + 22 + btn_h + if show_ops { btn_h + 8 } else { 0 }
        };
        let max_panel_h = (foot_y - 8 - y).max(80);
        let panel_h = (body_h + notice_h + 12).min(max_panel_h);
        let panel = (inner_x, y, inner_w, panel_h);
        self.layout_rects.push(LayoutRect {
            name: "account_card",
            group: "root",
            rect: panel,
        });
        fb.fill_round_rect(panel, 12.0, C_CARD_TOP, C_CARD_BOT, Some(C_HAIRLINE));
        let mut py = panel.1 + 10;

        if signed_out {
            fb.draw_text_ex(px, py, 10.5, WEIGHT_MEDIUM, 1.0, pw, "SIGN IN", C_MUTED);
            py += 18;
            let inp = (px, py, pw, 40);
            self.hits.input = inp;
            self.layout_rects.push(LayoutRect {
                name: "sign_in_input",
                group: "account_controls",
                rect: inp,
            });
            let inp_hover = rect_contains(inp, self.mouse_x, self.mouse_y);
            let inp_border = if self.input_focused {
                0x0010_9C74
            } else if inp_hover {
                C_HAIRLINE_HOT
            } else {
                0x0022_2E3F
            };
            fb.fill_round_rect(inp, 10.0, 0x0008_0C13, 0x0008_0C13, Some(inp_border));
            let show_cursor = self.input_focused && self.cursor_visible;
            let tx = inp.0 + 14;
            let avail = inp.2 - 28;
            let ty = vcenter(inp.1, inp.3, 14.0);
            let caret_x = if self.input_text.is_empty() {
                fb.draw_text(
                    tx + 4,
                    ty,
                    14.0,
                    WEIGHT_REGULAR,
                    avail - 4,
                    INPUT_PLACEHOLDER,
                    0x0055_6378,
                );
                tx
            } else {
                let mut shown: &str = &self.input_text;
                while !shown.is_empty()
                    && NativeFrameBuffer::measure_text(shown, 14.0, 0.0) > avail - 4
                {
                    shown = &shown[1..];
                }
                tx + fb.draw_text(tx, ty, 14.0, WEIGHT_REGULAR, i32::MAX, shown, C_TEXT) + 1
            };
            if show_cursor {
                fb.fill_rect((caret_x, inp.1 + 12, 2, inp.3 - 24), C_EMERALD_LT, 230);
            }

            py += 40 + 10;
            let half_w = (pw - 10) / 2;
            let btn_si = (px, py, half_w, btn_h);
            let btn_cr = (px + half_w + 10, py, pw - half_w - 10, btn_h);
            self.hits.sign_in = btn_si;
            self.hits.create_acct = btn_cr;
            self.layout_rects.push(LayoutRect {
                name: "sign_in_btn",
                group: "account_controls",
                rect: btn_si,
            });
            self.layout_rects.push(LayoutRect {
                name: "create_acct_btn",
                group: "account_controls",
                rect: btn_cr,
            });
            let si_h = rect_contains(btn_si, self.mouse_x, self.mouse_y);
            let cr_h = rect_contains(btn_cr, self.mouse_x, self.mouse_y);
            draw_primary_button(
                fb,
                btn_si,
                si_h,
                if self.busy_signin {
                    "Signing In..."
                } else {
                    "Sign In"
                },
            );
            draw_secondary_button(fb, btn_cr, cr_h, "Create Account");
            py += btn_h;
        } else {
            let right_tag = if self.ops_vpn {
                "Ops - Unlimited".to_owned()
            } else {
                format!("{} days left", self.days_remaining)
            };
            let tag_w = NativeFrameBuffer::measure_text(&right_tag, 11.5, 0.0) + 20;
            let tag_r = (px + pw - tag_w, py, tag_w, 22);
            fb.fill_round_rect(tag_r, 11.0, 0x000B_2A22, 0x000B_2A22, Some(0x0016_5E4A));
            fb.draw_text_center(
                tag_r.0 + tag_r.2 / 2,
                vcenter(tag_r.1, tag_r.3, 11.5),
                11.5,
                WEIGHT_MEDIUM,
                &right_tag,
                0x006E_E7B7,
            );
            fb.draw_text_ex(
                px,
                py + 1,
                10.5,
                WEIGHT_MEDIUM,
                1.0,
                pw - tag_w - 8,
                "ACCOUNT",
                C_MUTED,
            );
            py += 22;
            let acct = self.account_masked.clone();
            fb.draw_text(px, py, 15.0, WEIGHT_MEDIUM, pw, &acct, C_TEXT);
            py += 20;
            let line2 = format!("Local SOCKS5  {}", self.socks_addr);
            fb.draw_text(px, py, 12.0, WEIGHT_REGULAR, pw, &line2, C_MUTED);
            py += 22;

            if show_ops {
                let ob = (px, py, pw, btn_h);
                self.hits.ops_btn = ob;
                self.layout_rects.push(LayoutRect {
                    name: "ops_btn",
                    group: "account_controls",
                    rect: ob,
                });
                let oh = !self.location_picker_open && rect_contains(ob, self.mouse_x, self.mouse_y);
                fb.fill_round_rect(
                    ob,
                    10.0,
                    if oh { 0x0012_2B40 } else { 0x000D_2030 },
                    0x000D_2030,
                    Some(if oh { C_CYAN } else { 0x001E_4B6B }),
                );
                fb.draw_text_center(
                    ob.0 + ob.2 / 2,
                    vcenter(ob.1, ob.3, 13.5),
                    13.5,
                    WEIGHT_MEDIUM,
                    "Open BlindOps Console",
                    0x00BA_E6FD,
                );
                py += btn_h + 8;
            }

            if self.ops_vpn {
                let btn_out = (px, py, pw, btn_h);
                self.hits.sign_out = btn_out;
                self.layout_rects.push(LayoutRect {
                    name: "sign_out_btn",
                    group: "account_controls",
                    rect: btn_out,
                });
                draw_secondary_button(
                    fb,
                    btn_out,
                    !self.location_picker_open && rect_contains(btn_out, self.mouse_x, self.mouse_y),
                    "Sign Out",
                );
            } else {
                let half_w = (pw - 10) / 2;
                let btn_buy = (px, py, half_w, btn_h);
                let btn_out = (px + half_w + 10, py, pw - half_w - 10, btn_h);
                self.hits.buy_btn = btn_buy;
                self.hits.sign_out = btn_out;
                self.layout_rects.push(LayoutRect {
                    name: "buy_btn",
                    group: "account_controls",
                    rect: btn_buy,
                });
                self.layout_rects.push(LayoutRect {
                    name: "sign_out_btn",
                    group: "account_controls",
                    rect: btn_out,
                });
                draw_primary_button(
                    fb,
                    btn_buy,
                    !self.location_picker_open && rect_contains(btn_buy, self.mouse_x, self.mouse_y),
                    "Buy / Extend",
                );
                draw_secondary_button(
                    fb,
                    btn_out,
                    !self.location_picker_open && rect_contains(btn_out, self.mouse_x, self.mouse_y),
                    "Sign Out",
                );
            }
            py += btn_h;
        }

        // Status / Feedback Notice (only drawn when it fits inside the card)
        if !notice_lines.is_empty() && py + 18 <= panel.1 + panel.3 - 4 {
            py += 6;
            for (i, ln) in notice_lines.iter().enumerate() {
                let ly = py + 16 * (i as i32);
                if ly + 13 <= panel.1 + panel.3 - 4 {
                    fb.draw_text(px, ly, 12.0, WEIGHT_REGULAR, pw, ln, notice_col);
                }
            }
        }

        // Footer: Maat Native meta + Support, Updates, Earn 30%, Quit (strictly disjoint from account_card)
        let footer_bar = (inner_x, foot_y, inner_w, 32);
        self.layout_rects.push(LayoutRect {
            name: "footer_bar",
            group: "root",
            rect: footer_bar,
        });
        let footer_specs = [
            ("quit_btn", "Quit", 50, FooterPillTone::Danger),
            ("refer_btn", "Earn 30%", 56, FooterPillTone::Accent),
            ("updates_btn", "Updates", 54, FooterPillTone::Neutral),
            ("support_btn", "Support", 54, FooterPillTone::Neutral),
        ];
        let mut cursor_x = inner_x + inner_w;
        let mut f_rects = [(0, 0, 0, 0); 4];
        for (idx, (name, label, min_w, tone)) in footer_specs.iter().enumerate() {
            let bw = (NativeFrameBuffer::measure_text(label, 11.5, 0.0) + 14).max(*min_w);
            let bx = cursor_x - bw;
            let br = (bx, foot_y + 2, bw, 28);
            f_rects[idx] = br;
            cursor_x = bx - 6;
            self.layout_rects.push(LayoutRect {
                name,
                group: "footer_controls",
                rect: br,
            });
            let hov = !self.location_picker_open && rect_contains(br, self.mouse_x, self.mouse_y);
            draw_footer_pill(fb, br, hov, label, *tone);
        }
        self.hits.quit_btn = f_rects[0];
        self.hits.refer_btn = f_rects[1];
        self.hits.updates_btn = f_rects[2];
        self.hits.support_btn = f_rects[3];

        let meta_max_w = (cursor_x - inner_x - 2).max(0);
        if meta_max_w >= 24 {
            let full_meta = format!(
                "Maat Native  |  {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            let short_meta = format!("Maat | {}/{}", std::env::consts::OS, std::env::consts::ARCH);
            let meta = if NativeFrameBuffer::measure_text(&full_meta, 11.0, 0.0) <= meta_max_w {
                full_meta
            } else if NativeFrameBuffer::measure_text(&short_meta, 11.0, 0.0) <= meta_max_w {
                short_meta
            } else {
                "Maat".to_owned()
            };
            fb.draw_text(
                inner_x + 2,
                vcenter(foot_y, 32, 11.0),
                11.0,
                WEIGHT_REGULAR,
                meta_max_w,
                &meta,
                C_MUTED,
            );
        }

        // Tasteful Live Server Location Picker Modal Sheet
        self.hits.zone_sheet = (0, 0, 0, 0);
        self.hits.zone_close = (0, 0, 0, 0);
        self.hits.zone_rows.clear();
        if self.location_picker_open && !self.disclosure_modal_open {
            self.render_location_picker_sheet(fb, w, h, inner_x, inner_w);
        }

        // Blocking VPN Privacy Disclosure Modal (Apple Guideline 5.4)
        self.hits.disclosure_sheet = (0, 0, 0, 0);
        self.hits.disclosure_accept = (0, 0, 0, 0);
        self.hits.disclosure_decline = (0, 0, 0, 0);
        if self.disclosure_modal_open {
            self.render_disclosure_modal(fb, w, h, inner_x, inner_w);
        }
        self.dirty = false;
    }

    fn render_disclosure_modal(
        &mut self,
        fb: &mut NativeFrameBuffer,
        w: i32,
        h: i32,
        inner_x: i32,
        inner_w: i32,
    ) {
        fb.fill_rect((0, TITLEBAR_H, w, (h - TITLEBAR_H).max(0)), 0x0004_070C, 200);

        let modal_w = inner_w.min(412).max(280);
        let modal_x = (w - modal_w) / 2;
        let text_max = (modal_w - 32).max(200);
        let body_1 = wrap_text(
            "BlindVPN routes device network traffic through an end-to-end encrypted BlindVPN tunnel to protect your connection.",
            12.5,
            text_max,
            4,
        );
        let body_2 = wrap_text(
            "Strict zero logs: no browsing history, no DNS queries, no destination IPs, and zero third-party ad or analytics SDKs.",
            12.0,
            text_max,
            4,
        );
        let line_h = 18;
        let text_lines = (body_1.len() + body_2.len()) as i32;
        let modal_h = (52 + text_lines * line_h + 14 + 44 + 20).min((h - TITLEBAR_H - 24).max(196));
        let modal_y = (TITLEBAR_H + ((h - TITLEBAR_H - modal_h) / 2)).max(TITLEBAR_H + 12);
        let sheet = (modal_x, modal_y, modal_w, modal_h);
        self.hits.disclosure_sheet = sheet;
        self.layout_rects.push(LayoutRect {
            name: "disclosure_sheet",
            group: "disclosure_modal",
            rect: sheet,
        });
        fb.fill_round_rect(sheet, 14.0, 0x0010_1824, 0x000A_1019, Some(0x0026_4A48));

        fb.draw_text(
            sheet.0 + 16,
            sheet.1 + 16,
            15.5,
            WEIGHT_BOLD,
            text_max,
            "VPN Privacy Disclosure",
            C_TEXT,
        );

        let mut ty = sheet.1 + 46;
        for line in &body_1 {
            fb.draw_text(sheet.0 + 16, ty, 12.5, WEIGHT_REGULAR, text_max, line, C_TEXT_2);
            ty += line_h;
        }
        ty += 6;
        for line in &body_2 {
            fb.draw_text(sheet.0 + 16, ty, 12.0, WEIGHT_REGULAR, text_max, line, C_MUTED);
            ty += line_h;
        }

        let btn_y = sheet.1 + sheet.3 - 54;
        let btn_h = 38;
        let gap = 10;
        let decline_w = ((modal_w - 32 - gap) * 38 / 100).max(96);
        let accept_w = (modal_w - 32 - gap - decline_w).max(140);
        let decline_r = (sheet.0 + 16, btn_y, decline_w, btn_h);
        let accept_r = (decline_r.0 + decline_r.2 + gap, btn_y, accept_w, btn_h);
        self.hits.disclosure_decline = decline_r;
        self.hits.disclosure_accept = accept_r;
        self.layout_rects.push(LayoutRect {
            name: "disclosure_decline",
            group: "disclosure_btns",
            rect: decline_r,
        });
        self.layout_rects.push(LayoutRect {
            name: "disclosure_accept",
            group: "disclosure_btns",
            rect: accept_r,
        });

        let dec_hover = rect_contains(decline_r, self.mouse_x, self.mouse_y);
        let acc_hover = rect_contains(accept_r, self.mouse_x, self.mouse_y);
        draw_secondary_button(fb, decline_r, dec_hover, "Decline");
        draw_primary_button(fb, accept_r, acc_hover, "Accept & Continue");
        let _ = inner_x;
    }

    fn render_location_picker_sheet(
        &mut self,
        fb: &mut NativeFrameBuffer,
        w: i32,
        h: i32,
        inner_x: i32,
        inner_w: i32,
    ) {
        // Subtle scrim below the LOCATION card so focus locks onto the dropdown bar
        let anchor_bottom = self.hits.zone.1 + self.hits.zone.3;
        fb.fill_rect((0, anchor_bottom, w, (h - anchor_bottom).max(0)), 0x0004_070C, 155);

        let max_rows = self.zones.len().max(1).min(6);
        let row_h = 48;
        let row_gap = 6;
        let pad = 10;
        let header_h = 30;
        let sheet_h = header_h + (max_rows as i32) * (row_h + row_gap) + pad;
        let sheet_y = (anchor_bottom + 4).min((h - 12 - sheet_h).max(TITLEBAR_H + 8));
        let sheet = (inner_x, sheet_y, inner_w, sheet_h);
        self.hits.zone_sheet = sheet;
        self.layout_rects.push(LayoutRect {
            name: "zone_sheet",
            group: "modal",
            rect: sheet,
        });
        fb.fill_round_rect(sheet, 12.0, 0x0010_1824, 0x000B_111B, Some(0x0026_4A48));

        let live_cnt = self.zones.iter().filter(|z| z.healthy).count();
        fb.draw_text_ex(
            sheet.0 + 14,
            sheet.1 + 10,
            10.0,
            WEIGHT_BOLD,
            1.0,
            220,
            &format!("SELECT LOCATION  ({live_cnt} LIVE)"),
            C_TEXT_2,
        );

        let close_r = (sheet.0 + sheet.2 - 30, sheet.1 + 5, 22, 22);
        self.hits.zone_close = close_r;
        let ch = rect_contains(close_r, self.mouse_x, self.mouse_y);
        let cx = (close_r.0 + close_r.2 / 2) as f32;
        let cy = (close_r.1 + close_r.3 / 2) as f32;
        let xcol = if ch { C_TEXT } else { C_MUTED };
        fb.draw_line_aa(cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5, 1.5, xcol);
        fb.draw_line_aa(cx + 3.5, cy - 3.5, cx - 3.5, cy + 3.5, 1.5, xcol);

        let mut ry = sheet.1 + header_h;
        for (idx, zone) in self.zones.iter().take(max_rows).enumerate() {
            let row = (sheet.0 + 10, ry, sheet.2 - 20, row_h);
            self.hits.zone_rows.push(row);
            self.layout_rects.push(LayoutRect {
                name: "zone_row",
                group: "zone_rows",
                rect: row,
            });
            let selected = idx == self.zone_idx;
            let hovered = rect_contains(row, self.mouse_x, self.mouse_y);
            let (bg_t, bg_b, border) = if selected {
                (0x000D_2B25, 0x000A_211D, C_EMERALD)
            } else if hovered {
                (0x0015_2030, 0x0011_1A28, C_HAIRLINE_HOT)
            } else {
                (0x0011_1924, 0x000E_151F, C_HAIRLINE)
            };
            fb.fill_round_rect(row, 9.0, bg_t, bg_b, Some(border));

            let dot_x = (row.0 + 16) as f32;
            let dot_y = (row.1 + row.3 / 2) as f32;
            fb.fill_circle(
                dot_x,
                dot_y,
                if selected { 4.5 } else { 3.5 },
                if selected { C_EMERALD_LT } else { 0x002C_3D52 },
                255,
            );

            let clean_label = zone.label.trim_end_matches(" (Live)");
            let sub = zone.udp_endpoint.as_deref().unwrap_or("Auto-routed edge");
            let badge_txt = match (zone.healthy, zone.ewma_ms) {
                (true, Some(ms)) => format!("{ms} ms"),
                (true, None) => "Live".to_owned(),
                (false, _) => "Offline".to_owned(),
            };
            let badge_col = if zone.healthy { C_EMERALD_LT } else { C_RED };
            let badge_w = NativeFrameBuffer::measure_text(&badge_txt, 11.5, 0.0) + 16;
            let badge_r = (row.0 + row.2 - badge_w - 10, row.1 + 13, badge_w, 22);
            fb.fill_round_rect(
                badge_r,
                11.0,
                if zone.healthy { 0x000B_2620 } else { 0x002D_1116 },
                if zone.healthy { 0x000B_2620 } else { 0x002D_1116 },
                Some(if zone.healthy { 0x0016_5E4A } else { 0x007F_1D1D }),
            );
            fb.draw_text_center(
                badge_r.0 + badge_r.2 / 2,
                vcenter(badge_r.1, badge_r.3, 11.5),
                11.5,
                WEIGHT_MEDIUM,
                &badge_txt,
                badge_col,
            );

            let text_max = (badge_r.0 - (row.0 + 36)).max(80);
            fb.draw_text(row.0 + 30, row.1 + 8, 13.5, WEIGHT_MEDIUM, text_max, clean_label, C_TEXT);
            fb.draw_text(row.0 + 30, row.1 + 26, 11.0, WEIGHT_REGULAR, text_max, sub, C_MUTED);
            ry += row_h + row_gap;
        }
    }
}
