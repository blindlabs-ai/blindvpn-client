use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::client_support::{
    extract_json_bool, extract_json_str, extract_json_u64, json_escape, mask_from_response,
    proxy_gateway_get, proxy_gateway_post,
};
use crate::maat_native_canvas::rect_contains;
use crate::self_update::{
    apply_verified_update_to_path, check_for_update_at, downloads_base_from_api_base,
    platform_artifact_name,
};
use crate::state_atom::OP_SET_ROUTE;
use crate::vpn_l3_proto::KillSwitchMode;

use super::tunnels::parse_zones_json;
use super::types::{BgReply, NativeCockpitApp, NativeEvent, WindowAction};

pub fn spawn_and_reap(mut cmd: Command) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn() {
        let _ = std::thread::spawn(move || {
            let _ = child.wait();
        });
        true
    } else {
        false
    }
}

pub fn open_os_url(url: &str) {
    if !(url.starts_with("https://")
        || url.starts_with("http://blindops.localhost")
        || url.starts_with("http://127.0.0.1"))
    {
        return;
    }
    #[cfg(target_os = "windows")]
    let cmd = {
        let mut c = Command::new("cmd");
        crate::hide_windows_console(&mut c);
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(target_os = "macos")]
    let cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = spawn_and_reap(cmd);
}

impl NativeCockpitApp {
    pub(super) fn spawn_fetch_zones(&self) {
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let fallback_wss = self.relay_wss_default.clone();
        let _ = std::thread::spawn(move || {
            if let Some(("200 OK", body)) = proxy_gateway_get(&api, "/vpn/api/zones") {
                let parsed = parse_zones_json(&body, &fallback_wss);
                if !parsed.is_empty() {
                    let _ = tx.send(BgReply::Zones(parsed));
                }
            }
        });
    }

    pub(super) fn spawn_check_update(&self) {
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            let Some(art) = platform_artifact_name() else {
                return;
            };
            let Ok(dl) = downloads_base_from_api_base(&api) else {
                return;
            };
            let Ok(exe) = std::env::current_exe() else {
                return;
            };
            let chk = check_for_update_at(&dl, &exe, art);
            if chk.update_available {
                let _ = tx.send(BgReply::UpdateAvailable(true));
            }
        });
    }

    fn spawn_apply_update(&mut self) {
        self.status_notice = "Verifying SHA-256 and updating BlindVPN...".to_owned();
        self.status_is_err = false;
        self.dirty = true;
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            let (Some(art), Ok(dl), Ok(exe)) = (
                platform_artifact_name(),
                downloads_base_from_api_base(&api),
                std::env::current_exe(),
            ) else {
                let _ = tx.send(BgReply::UpdateApplied {
                    restarting: false,
                    notice: "Update unavailable on this build.".to_owned(),
                    is_err: true,
                });
                return;
            };
            match apply_verified_update_to_path(&dl, &exe, art, None, true) {
                Ok(res) if res.updated => {
                    let mut relaunch = Command::new(&exe);
                    crate::detach_windows_gui_process(&mut relaunch);
                    let _ = relaunch
                        .arg("desktop")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    let _ = tx.send(BgReply::UpdateApplied {
                        restarting: true,
                        notice: "Updated! Relaunching BlindVPN...".to_owned(),
                        is_err: false,
                    });
                }
                Ok(_) => {
                    let _ = tx.send(BgReply::UpdateApplied {
                        restarting: false,
                        notice: "Already on the latest version.".to_owned(),
                        is_err: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(BgReply::UpdateApplied {
                        restarting: false,
                        notice: format!("Update failed: {e}"),
                        is_err: true,
                    });
                }
            }
        });
    }

    pub fn submit_sign_in(&mut self) {
        let raw = self.input_text.trim().to_owned();
        if raw.is_empty() || self.busy_signin {
            return;
        }
        if raw.starts_with("bp1_") && raw.len() >= 16 {
            self.blindpass = Some(raw);
            self.account_masked = "BlindPass Linked".to_owned();
            self.account_active = true;
            self.days_remaining = 30;
            self.input_text.clear();
            self.status_notice = "BlindPass linked! Click the orb to connect.".to_owned();
            self.status_is_err = false;
            self.dirty = true;
            return;
        }
        self.busy_signin = true;
        self.status_notice = "Signing in...".to_owned();
        self.status_is_err = false;
        self.dirty = true;
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            if raw.contains('@') {
                let payload = format!("{{\"email\":\"{}\"}}", json_escape(&raw));
                let (st, body) = proxy_gateway_post(&api, "/vpn/api/account/email-link", &payload);
                if st == "200 OK" && extract_json_bool(&body, "ok") == Some(true) {
                    let pid = extract_json_str(&body, "poll_id").unwrap_or_default();
                    let _ = tx.send(BgReply::EmailLinkSent {
                        poll_token: pid,
                        notice: "Magic link sent! Click it in your email to auto-sign in."
                            .to_owned(),
                    });
                } else {
                    let msg = extract_json_str(&body, "message")
                        .or_else(|| extract_json_str(&body, "error"))
                        .unwrap_or_else(|| "Could not send magic link.".to_owned());
                    let _ = tx.send(BgReply::Notice {
                        text: msg,
                        is_err: true,
                    });
                }
                return;
            }
            let (path, payload) = if raw.to_ascii_uppercase().starts_with("BVPN-") {
                (
                    "/vpn/api/account/redeem-share",
                    format!("{{\"share_code\":\"{}\"}}", json_escape(&raw)),
                )
            } else {
                (
                    "/vpn/api/account/lookup",
                    format!("{{\"account_number\":\"{}\"}}", json_escape(&raw)),
                )
            };
            let (st, body) = proxy_gateway_post(&api, path, &payload);
            if st == "200 OK"
                && extract_json_bool(&body, "ok") == Some(true)
                && extract_json_bool(&body, "requires_account_number") != Some(true)
            {
                let bp = extract_json_str(&body, "blindpass").filter(|s| !s.is_empty());
                let masked =
                    mask_from_response(&body).unwrap_or_else(|| "Account Linked".to_owned());
                let days = extract_json_u64(&body, "days_remaining").unwrap_or(0);
                let ops = extract_json_bool(&body, "ops_vpn").unwrap_or(false);
                let active = extract_json_bool(&body, "active").unwrap_or(bp.is_some());
                let notice = if active {
                    if ops {
                        "Founder / Ops access ready! Click the orb to connect.".to_owned()
                    } else {
                        "Signed in! Click the orb to connect.".to_owned()
                    }
                } else {
                    "Account found (no active days yet -- click Buy / Extend).".to_owned()
                };
                let _ = tx.send(BgReply::SignedIn {
                    blindpass: bp,
                    account_masked: masked,
                    days_remaining: days,
                    ops_vpn: ops,
                    active,
                    notice,
                    is_err: !active,
                });
            } else {
                let msg = extract_json_str(&body, "message")
                    .or_else(|| extract_json_str(&body, "error"))
                    .unwrap_or_else(|| "Sign-in failed.".to_owned());
                let _ = tx.send(BgReply::Notice {
                    text: msg,
                    is_err: true,
                });
            }
        });
    }

    fn spawn_create_account(&mut self) {
        if self.busy_signin {
            return;
        }
        self.busy_signin = true;
        self.status_notice = "Creating anonymous 16-digit account...".to_owned();
        self.status_is_err = false;
        self.dirty = true;
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            let (st, body) = proxy_gateway_post(&api, "/vpn/api/account/create", "{}");
            if st == "200 OK" && extract_json_bool(&body, "ok") == Some(true) {
                let acct = extract_json_str(&body, "account_number").unwrap_or_default();
                let masked = mask_from_response(&body).unwrap_or_else(|| acct.clone());
                let _ = tx.send(BgReply::SignedIn {
                    blindpass: None,
                    account_masked: masked,
                    days_remaining: 0,
                    ops_vpn: false,
                    active: false,
                    notice: format!("Account {acct} created -- click Buy / Extend to activate."),
                    is_err: false,
                });
            } else {
                let _ = tx.send(BgReply::Notice {
                    text: "Could not reach BlindVPN server.".to_owned(),
                    is_err: true,
                });
            }
        });
    }

    fn maybe_poll_email_link(&mut self) {
        let Some(tok) = self.pending_poll_token.clone() else {
            return;
        };
        if tok.is_empty() || self.last_email_poll.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_email_poll = Instant::now();
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            let payload = format!("{{\"poll_id\":\"{}\"}}", json_escape(&tok));
            let (st, body) =
                proxy_gateway_post(&api, "/vpn/api/account/poll-email-link", &payload);
            if st == "200 OK"
                && extract_json_bool(&body, "ok") == Some(true)
                && extract_json_str(&body, "status").as_deref() == Some("approved")
            {
                let bp = extract_json_str(&body, "blindpass").filter(|s| !s.is_empty());
                let masked = mask_from_response(&body).unwrap_or_else(|| "Verified".to_owned());
                let days = extract_json_u64(&body, "days_remaining").unwrap_or(30);
                let ops = extract_json_bool(&body, "ops_vpn").unwrap_or(false);
                let active = extract_json_bool(&body, "active").unwrap_or(bp.is_some());
                let notice = if ops {
                    "Founder / Ops access verified! Click the orb to connect.".to_owned()
                } else {
                    "Magic link verified! Click the orb to connect.".to_owned()
                };
                let _ = tx.send(BgReply::SignedIn {
                    blindpass: bp,
                    account_masked: masked,
                    days_remaining: days,
                    ops_vpn: ops,
                    active,
                    notice,
                    is_err: false,
                });
            }
        });
    }

    pub fn tick(&mut self) -> bool {
        self.maybe_poll_email_link();
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                BgReply::Zones(z) => {
                    if !z.is_empty() {
                        let prev_id = self.zones.get(self.zone_idx).map(|x| x.id.clone());
                        self.zones = z;
                        if let Some(pid) = prev_id {
                            self.zone_idx = self
                                .zones
                                .iter()
                                .position(|x| x.id == pid)
                                .unwrap_or(0);
                        } else if self.zone_idx >= self.zones.len() {
                            self.zone_idx = 0;
                        }
                    }
                }
                BgReply::UpdateAvailable(avail) => {
                    self.update_available = avail;
                }
                BgReply::SignedIn {
                    blindpass,
                    account_masked,
                    days_remaining,
                    ops_vpn,
                    active,
                    notice,
                    is_err,
                } => {
                    self.busy_signin = false;
                    self.pending_poll_token = None;
                    self.blindpass = blindpass;
                    self.account_masked = account_masked;
                    self.days_remaining = days_remaining;
                    self.ops_vpn = ops_vpn;
                    self.account_active = active;
                    self.input_text.clear();
                    self.status_notice = notice;
                    self.status_is_err = is_err;
                }
                BgReply::EmailLinkSent { poll_token, notice } => {
                    self.busy_signin = false;
                    self.pending_poll_token = if poll_token.is_empty() {
                        None
                    } else {
                        Some(poll_token)
                    };
                    self.last_email_poll = Instant::now();
                    self.status_notice = notice;
                    self.status_is_err = false;
                }
                BgReply::Notice { text, is_err } => {
                    self.busy_signin = false;
                    self.status_notice = text;
                    self.status_is_err = is_err;
                }
                BgReply::UpdateApplied {
                    restarting,
                    notice,
                    is_err,
                } => {
                    self.status_notice = notice;
                    self.status_is_err = is_err;
                    if restarting {
                        self.should_quit = true;
                    }
                }
            }
            self.dirty = true;
        }
        self.poll_connect_result();
        self.poll_l3_tun();
        let now = Instant::now();
        let active_anim = self.wants_continuous_animation();
        let cursor_active = self.account_masked.is_empty() && self.input_focused;

        let mut pulse_ticked = false;
        if active_anim {
            if now.duration_since(self.last_pulse_tick) >= Duration::from_millis(16) {
                self.last_pulse_tick = now;
                self.pulse_step = self.pulse_step.wrapping_add(1);
                self.engine.tick_frame(1.0 / 60.0);
                pulse_ticked = true;
            }
        } else {
            self.last_pulse_tick = now;
        }

        let mut cursor_ticked = false;
        if cursor_active {
            if now.duration_since(self.last_cursor_tick) >= Duration::from_millis(500) {
                self.last_cursor_tick = now;
                self.cursor_visible = !self.cursor_visible;
                cursor_ticked = true;
            }
        } else {
            self.last_cursor_tick = now;
        }

        if self.dirty {
            self.engine.tick_frame(1.0 / 60.0);
        }

        // Smooth 30 FPS pulse while connected/connecting/proxy-only, zero idle repaints when disconnected.
        let out = self.dirty || pulse_ticked || cursor_ticked;
        self.dirty = false;
        out
    }

    pub fn handle_event(&mut self, ev: NativeEvent) {
        match ev {
            NativeEvent::Close => {
                self.stop_tunnels();
                self.mark_disconnected();
                self.should_quit = true;
            }
            NativeEvent::Resize { w, h } => {
                self.width = u32::from(w.max(360));
                self.height = u32::from(h.max(540));
                self.dirty = true;
            }
            NativeEvent::PointerMove { x, y } => {
                if self.mouse_x != x || self.mouse_y != y {
                    self.mouse_x = x;
                    self.mouse_y = y;
                    self.dirty = true;
                }
            }
            NativeEvent::MouseDown { x, y } => {
                self.mouse_x = x;
                self.mouse_y = y;
                self.handle_click(x, y);
                self.dirty = true;
            }
            NativeEvent::MouseUp { .. } => {}
            NativeEvent::Char(ch) => {
                if self.input_focused
                    && ch.is_ascii()
                    && !ch.is_ascii_control()
                    && self.input_text.len() < 128
                {
                    self.input_text.push(ch);
                    self.dirty = true;
                }
            }
            NativeEvent::Backspace => {
                if self.input_focused {
                    self.input_text.pop();
                    self.dirty = true;
                }
            }
            NativeEvent::Paste(s) => {
                if self.input_focused {
                    for ch in s.chars() {
                        if ch.is_ascii() && !ch.is_ascii_control() && self.input_text.len() < 128 {
                            self.input_text.push(ch);
                        }
                    }
                    self.dirty = true;
                }
            }
            NativeEvent::Enter => {
                if self.location_picker_open {
                    self.location_picker_open = false;
                    self.dirty = true;
                } else if self.account_masked.is_empty() && !self.input_text.trim().is_empty() {
                    self.submit_sign_in();
                } else {
                    self.toggle_connect();
                }
            }
            NativeEvent::Escape => {
                if self.location_picker_open {
                    self.location_picker_open = false;
                    self.dirty = true;
                }
            }
        }
    }

    fn handle_click(&mut self, x: i32, y: i32) {
        match self.window_action_at(x, y) {
            WindowAction::None => {}
            WindowAction::Close => {
                self.handle_event(NativeEvent::Close);
                self.pending_window_action = WindowAction::Close;
                return;
            }
            act => {
                self.input_focused = false;
                self.pending_window_action = act;
                return;
            }
        }
        if self.location_picker_open {
            if rect_contains(self.hits.zone_close, x, y) || rect_contains(self.hits.zone, x, y) {
                self.location_picker_open = false;
                self.dirty = true;
                return;
            }
            for (idx, row_rect) in self.hits.zone_rows.iter().copied().enumerate() {
                if rect_contains(row_rect, x, y) && idx < self.zones.len() {
                    let changed = self.zone_idx != idx;
                    self.zone_idx = idx;
                    self.location_picker_open = false;
                    self.apply_op(OP_SET_ROUTE, 0, (self.zone_idx as u16).saturating_add(1));
                    let chosen = self.current_zone_label().to_owned();
                    if changed && (self.is_connected() || self.proxy_active) {
                        self.stop_tunnels_nonblocking();
                        self.start_tunnels();
                        self.status_notice = format!("Switching to {chosen}...");
                        self.status_is_err = false;
                    } else if changed {
                        self.status_notice = format!("Location set to {chosen}.");
                        self.status_is_err = false;
                    }
                    self.dirty = true;
                    return;
                }
            }
            if !rect_contains(self.hits.zone_sheet, x, y) {
                self.location_picker_open = false;
                self.dirty = true;
            }
            return;
        }
        if rect_contains(self.hits.quit_btn, x, y) {
            self.stop_tunnels();
            self.mark_disconnected();
            self.should_quit = true;
            return;
        }
        if self.update_available && rect_contains(self.hits.update_btn, x, y) {
            self.spawn_apply_update();
            return;
        }
        if rect_contains(self.hits.orb, x, y) {
            self.toggle_connect();
            return;
        }
        if rect_contains(self.hits.zone, x, y) {
            self.location_picker_open = true;
            self.spawn_fetch_zones();
            self.dirty = true;
            return;
        }
        for (i, mode) in [
            KillSwitchMode::Off,
            KillSwitchMode::Standard,
            KillSwitchMode::StrictLockdown,
        ]
        .into_iter()
        .enumerate()
        {
            if rect_contains(self.hits.ks_seg[i], x, y) {
                if self.kill_switch_mode != mode {
                    self.set_kill_switch_mode(mode);
                }
                return;
            }
        }
        if rect_contains(self.hits.kill_switch, x, y) {
            self.cycle_kill_switch_mode();
            return;
        }
        if self.account_masked.is_empty() {
            self.input_focused = rect_contains(self.hits.input, x, y);
            if rect_contains(self.hits.sign_in, x, y) {
                self.submit_sign_in();
            } else if rect_contains(self.hits.create_acct, x, y) {
                self.spawn_create_account();
            }
        } else if self.ops_vpn
            && (self.is_connected() || self.proxy_active)
            && rect_contains(self.hits.ops_btn, x, y)
        {
            if !self.disable_tunnels_for_test {
                open_os_url(&self.ops_url);
            }
        } else if rect_contains(self.hits.buy_btn, x, y) {
            if !self.disable_tunnels_for_test {
                let pricing_url = if self.api_base.contains("blindlabs.ai") {
                    "https://blindvpn.io/#pricingSection".to_owned()
                } else {
                    format!("{}/#pricingSection", self.api_base.trim_end_matches('/'))
                };
                open_os_url(&pricing_url);
            }
        } else if rect_contains(self.hits.sign_out, x, y) {
            self.stop_tunnels_nonblocking();
            self.mark_disconnected();
            self.blindpass = None;
            self.account_masked.clear();
            self.account_active = false;
            self.days_remaining = 0;
            self.ops_vpn = false;
            self.pending_poll_token = None;
            self.input_focused = true;
            self.status_notice = "Signed out.".to_owned();
            self.status_is_err = false;
        }
    }
}
