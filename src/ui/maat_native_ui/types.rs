use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use crate::udp_batch::csprng_fill;
use crate::client_support::{
    desktop_settings_file_path, extract_json_bool, extract_json_str, extract_json_u64, json_escape,
    read_desktop_kill_switch_setting, resolve_api_base, resolve_relay_wss_url, OPS_LOCAL_HOSTNAME,
};
use crate::maat_native_canvas::rect_contains;
use crate::self_update::cleanup_stale_old_binary;
use crate::sha256_hkdf::sha256;
use crate::state_atom::{
    StateAtom64, StateAtomEngine, FLAG_DISCLOSURE_ACCEPTED, OP_ACCEPT_DISCLOSURE, OP_CONNECT,
    TUN_CONNECTING, TUN_PROTECTED,
};
use crate::vpn_l3_client::{clear_stale_system_proxy, L3TunProcessHandle, SystemProxyGuard};
use crate::vpn_l3_proto::KillSwitchMode;

use super::consts::{DEFAULT_NATIVE_H, DEFAULT_NATIVE_W, TITLEBAR_H};

/// Custom frameless window-chrome action raised by a pointer press, executed by each OS backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WindowAction {
    #[default]
    None,
    Drag,
    Minimize,
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeEvent {
    PointerMove { x: i32, y: i32 },
    MouseDown { x: i32, y: i32 },
    MouseUp { x: i32, y: i32 },
    Char(char),
    Backspace,
    Enter,
    Escape,
    Paste(String),
    Resize { w: u16, h: u16 },
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeZone {
    pub id: String,
    pub label: String,
    pub relay_wss_url: String,
    pub udp_endpoint: Option<String>,
    pub ewma_ms: Option<u32>,
    pub healthy: bool,
}

/// Recorded axis-aligned bounding box for static/runtime zero-overlap verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutRect {
    pub name: &'static str,
    pub group: &'static str,
    pub rect: (i32, i32, i32, i32),
}

pub fn rects_overlap(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    if a.2 <= 0 || a.3 <= 0 || b.2 <= 0 || b.3 <= 0 {
        return false;
    }
    a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
}

pub(super) enum BgReply {
    Zones(Vec<NativeZone>),
    UpdateAvailable(bool),
    SignedIn {
        blindpass: Option<String>,
        account_number: Option<String>,
        account_masked: String,
        days_remaining: u64,
        ops_vpn: bool,
        active: bool,
        notice: String,
        is_err: bool,
    },
    EmailLinkSent {
        poll_token: String,
        notice: String,
    },
    Notice {
        text: String,
        is_err: bool,
    },
    UpdateApplied {
        restarting: bool,
        notice: String,
        is_err: bool,
    },
    ExternalUrlReady {
        url: String,
        notice: String,
        is_err: bool,
    },
}

#[derive(Clone, Default)]
pub(super) struct HitRects {
    pub(super) orb: (i32, i32, i32, i32),
    pub(super) zone: (i32, i32, i32, i32),
    pub(super) zone_sheet: (i32, i32, i32, i32),
    pub(super) zone_close: (i32, i32, i32, i32),
    pub(super) zone_rows: Vec<(i32, i32, i32, i32)>,
    pub(super) kill_switch: (i32, i32, i32, i32),
    pub(super) ks_seg: [(i32, i32, i32, i32); 3],
    pub(super) input: (i32, i32, i32, i32),
    pub(super) sign_in: (i32, i32, i32, i32),
    pub(super) create_acct: (i32, i32, i32, i32),
    pub(super) ops_btn: (i32, i32, i32, i32),
    pub(super) buy_btn: (i32, i32, i32, i32),
    pub(super) sign_out: (i32, i32, i32, i32),
    pub(super) update_btn: (i32, i32, i32, i32),
    pub(super) support_btn: (i32, i32, i32, i32),
    pub(super) updates_btn: (i32, i32, i32, i32),
    pub(super) refer_btn: (i32, i32, i32, i32),
    pub(super) quit_btn: (i32, i32, i32, i32),
    pub(super) disclosure_sheet: (i32, i32, i32, i32),
    pub(super) disclosure_accept: (i32, i32, i32, i32),
    pub(super) disclosure_decline: (i32, i32, i32, i32),
}

/// Inputs for one background tunnel bring-up (owned, `Send`).
pub(super) struct TunnelParams {
    pub(super) pass: Option<String>,
    pub(super) relay_url: String,
    pub(super) udp_endpoint: Option<String>,
    pub(super) socks_addr: String,
    pub(super) kill_switch_mode: KillSwitchMode,
    pub(super) ops_vpn: bool,
}

/// Every resource owned by one live tunnel session, movable across threads.
pub(super) struct TunnelBundle {
    pub(super) ok: bool,
    pub(super) socks_addr: String,
    pub(super) ops_url: Option<String>,
    pub(super) tunnel_stop: Option<Arc<AtomicBool>>,
    pub(super) tunnel_thread: Option<JoinHandle<()>>,
    pub(super) l3_tun: Option<L3TunProcessHandle>,
    pub(super) sys_proxy: Option<SystemProxyGuard>,
    pub(super) ops_stop: Option<Arc<AtomicBool>>,
    pub(super) ops_threads: Vec<JoinHandle<()>>,
}

impl TunnelBundle {
    pub(super) fn failed(socks_addr: String) -> Self {
        Self {
            ok: false,
            socks_addr,
            ops_url: None,
            tunnel_stop: None,
            tunnel_thread: None,
            l3_tun: None,
            sys_proxy: None,
            ops_stop: None,
            ops_threads: Vec::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tunnel_stop.is_none()
            && self.tunnel_thread.is_none()
            && self.l3_tun.is_none()
            && self.sys_proxy.is_none()
            && self.ops_stop.is_none()
            && self.ops_threads.is_empty()
    }
}

pub struct NativeCockpitApp {
    pub width: u32,
    pub height: u32,
    pub(super) engine: StateAtomEngine,
    pub(super) next_action_seq: u32,
    pub(super) api_base: String,
    pub(super) relay_wss_default: String,
    pub(super) socks_addr: String,
    pub(super) zones: Vec<NativeZone>,
    pub(super) zone_idx: usize,
    pub(super) location_picker_open: bool,
    pub(super) disclosure_modal_open: bool,
    pub(super) layout_rects: Vec<LayoutRect>,
    pub kill_switch_mode: KillSwitchMode,
    pub(super) settings_path: Option<PathBuf>,
    pub(super) blindpass: Option<String>,
    pub(super) account_number: Option<String>,
    pub(super) account_masked: String,
    pub(super) account_active: bool,
    pub(super) days_remaining: u64,
    pub(super) ops_vpn: bool,
    pub(super) ops_url: String,
    pub(super) input_text: String,
    pub(super) input_focused: bool,
    pub(super) status_notice: String,
    pub(super) status_is_err: bool,
    pub(super) update_available: bool,
    pub(super) boot_network: bool,
    pub(super) last_update_check: Instant,
    pub(super) busy_signin: bool,
    pub(super) pending_poll_token: Option<String>,
    pub(super) last_email_poll: Instant,
    pub(super) mouse_x: i32,
    pub(super) mouse_y: i32,
    pub(super) started_at: Instant,
    pub(super) last_cursor_tick: Instant,
    pub(super) cursor_visible: bool,
    pub(super) last_pulse_tick: Instant,
    pub(super) pulse_step: u32,
    pub(super) tun_verified: bool,
    pub(super) test_tun_override: Option<bool>,
    pub(super) proxy_active: bool,
    pub(super) tunnel_state: &'static str,
    pub(super) tunnel_fault_banner: Option<String>,
    pub(super) l3_unexpected_exit_count: u64,
    pub(super) should_quit: bool,
    pub(super) dirty: bool,
    pub(super) hits: HitRects,
    pub(super) pending_window_action: WindowAction,
    pub(super) bg_tx: Sender<BgReply>,
    pub(super) bg_rx: Receiver<BgReply>,
    pub(super) tunnel_stop: Option<Arc<AtomicBool>>,
    pub(super) tunnel_thread: Option<JoinHandle<()>>,
    pub(super) l3_tun: Option<L3TunProcessHandle>,
    pub(super) sys_proxy: Option<SystemProxyGuard>,
    pub(super) ops_stop: Option<Arc<AtomicBool>>,
    pub(super) ops_threads: Vec<JoinHandle<()>>,
    pub(super) disable_tunnels_for_test: bool,
    pub(super) last_opened_url: Option<String>,
    pub(super) opened_urls: Vec<String>,
    pub(super) test_async_connect_delay_ms: Option<u64>,
    pub(super) connect_rx: Option<Receiver<TunnelBundle>>,
    pub(super) teardown_thread: Option<JoinHandle<()>>,
}

impl Drop for NativeCockpitApp {
    fn drop(&mut self) {
        self.stop_tunnels();
    }
}

impl NativeCockpitApp {
    pub fn new(api_base: Option<String>, relay_wss: Option<String>, boot_network: bool) -> Self {
        cleanup_stale_old_binary();
        let (bg_tx, bg_rx) = mpsc::channel();
        let mut cap_key = [0u8; 32];
        if csprng_fill(&mut cap_key).is_err() {
            let t_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            cap_key = sha256(&t_ns.to_le_bytes());
        }
        let engine = StateAtomEngine::new(cap_key);
        let api = api_base
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(resolve_api_base);
        let relay = relay_wss
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(resolve_relay_wss_url);
        let default_zone = NativeZone {
            id: "us-east".to_owned(),
            label: "US East - Virginia (Live)".to_owned(),
            relay_wss_url: relay.clone(),
            udp_endpoint: None,
            ewma_ms: None,
            healthy: true,
        };
        let settings_path = if boot_network {
            Some(desktop_settings_file_path())
        } else {
            None
        };
        let kill_switch_mode = settings_path
            .as_deref()
            .map(read_desktop_kill_switch_setting)
            .unwrap_or(KillSwitchMode::Off);
        let persisted_disclosure = settings_path
            .as_deref()
            .map(Self::read_persisted_disclosure_setting)
            .unwrap_or(false);
        let mut app = Self {
            width: u32::from(DEFAULT_NATIVE_W),
            height: u32::from(DEFAULT_NATIVE_H),
            engine,
            next_action_seq: 1,
            api_base: api,
            relay_wss_default: relay,
            socks_addr: "127.0.0.1:1080".to_owned(),
            zones: vec![default_zone],
            zone_idx: 0,
            location_picker_open: false,
            disclosure_modal_open: false,
            layout_rects: Vec::new(),
            kill_switch_mode,
            settings_path,
            blindpass: None,
            account_number: None,
            account_masked: String::new(),
            account_active: false,
            days_remaining: 0,
            ops_vpn: false,
            ops_url: format!("http://{OPS_LOCAL_HOSTNAME}:18100/"),
            input_text: String::new(),
            input_focused: true,
            status_notice: "Zero-Chromium native client ready.".to_owned(),
            status_is_err: false,
            update_available: false,
            boot_network,
            last_update_check: Instant::now(),
            busy_signin: false,
            pending_poll_token: None,
            last_email_poll: Instant::now(),
            mouse_x: -1,
            mouse_y: -1,
            started_at: Instant::now(),
            last_cursor_tick: Instant::now(),
            cursor_visible: true,
            last_pulse_tick: Instant::now(),
            pulse_step: 0,
            tun_verified: false,
            test_tun_override: None,
            proxy_active: false,
            tunnel_state: "disconnected",
            tunnel_fault_banner: None,
            l3_unexpected_exit_count: 0,
            should_quit: false,
            dirty: true,
            hits: HitRects::default(),
            pending_window_action: WindowAction::None,
            bg_tx,
            bg_rx,
            tunnel_stop: None,
            tunnel_thread: None,
            l3_tun: None,
            sys_proxy: None,
            ops_stop: None,
            ops_threads: Vec::new(),
            connect_rx: None,
            teardown_thread: None,
            test_async_connect_delay_ms: None,
            last_opened_url: None,
            opened_urls: Vec::new(),
            disable_tunnels_for_test: std::env::var("BLINDVPN_DESKTOP_NO_TUNNEL")
                .ok()
                .as_deref()
                == Some("1"),
        };
        if persisted_disclosure {
            let _ = app.accept_disclosure();
        }
        if boot_network {
            app.load_persisted_account_session();
            clear_stale_system_proxy();
            app.spawn_fetch_zones();
            app.spawn_check_update();
        }
        app
    }

    fn read_persisted_disclosure_setting(path: &Path) -> bool {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return false;
        };
        let trimmed = raw.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return false;
        }
        extract_json_bool(trimmed, "disclosure_accepted").unwrap_or(false)
    }

    pub(super) fn persist_desktop_settings(&self) {
        let Some(ref path) = self.settings_path else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        static SETTINGS_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SETTINGS_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".settings.{}.{}.tmp", std::process::id(), seq));
        let body = format!(
            "{{\"kill_switch\":\"{}\",\"disclosure_accepted\":{}}}\n",
            self.kill_switch_mode.as_str(),
            self.is_disclosure_accepted()
        );
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let Ok(mut f) = opts.open(&tmp_path) else {
            return;
        };
        if f.write_all(body.as_bytes()).is_err() || f.sync_all().is_err() {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return;
        }
        drop(f);
        if std::fs::rename(&tmp_path, path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }

    pub fn state_atom(&self) -> StateAtom64 {
        *self.engine.atom()
    }

    pub fn is_disclosure_accepted(&self) -> bool {
        (self.engine.atom().flags & FLAG_DISCLOSURE_ACCEPTED) != 0
    }

    pub fn is_disclosure_modal_open(&self) -> bool {
        self.disclosure_modal_open
    }

    /// Returns `(accept_rect, decline_rect)` for the blocking VPN Privacy Disclosure modal.
    pub fn disclosure_button_rects(&self) -> ((i32, i32, i32, i32), (i32, i32, i32, i32)) {
        (self.hits.disclosure_accept, self.hits.disclosure_decline)
    }

    /// Records explicit user acceptance of the VPN data-handling disclosure
    /// (Apple Guideline 5.4; never forged automatically on startup) and persists consent.
    pub fn accept_disclosure(&mut self) -> bool {
        if !self.is_disclosure_accepted() {
            self.apply_op(OP_ACCEPT_DISCLOSURE, 1, 1);
        }
        self.disclosure_modal_open = false;
        self.persist_desktop_settings();
        self.dirty = true;
        self.is_disclosure_accepted()
    }

    pub fn is_connected(&self) -> bool {
        self.engine.atom().tun_state == TUN_PROTECTED && self.tun_verified
    }

    pub fn is_tun_verified(&self) -> bool {
        self.tun_verified
    }

    pub fn is_proxy_only(&self) -> bool {
        self.proxy_active && !self.is_connected()
    }

    pub fn status_badge_text(&self) -> &'static str {
        if self.is_connected() {
            "PROTECTED (TUN)"
        } else if self.proxy_active {
            if self.sys_proxy.as_ref().is_some_and(|g| g.is_active()) {
                "SYSTEM PROXY"
            } else {
                "PROXY ONLY"
            }
        } else if self.engine.atom().tun_state == TUN_CONNECTING {
            "CONNECTING"
        } else if self.tunnel_state == "faulted" {
            "FAULTED"
        } else {
            "DISCONNECTED"
        }
    }

    pub fn tunnel_state(&self) -> &'static str {
        self.tunnel_state
    }

    pub fn tunnel_fault_banner(&self) -> Option<&str> {
        self.tunnel_fault_banner.as_deref()
    }

    pub fn l3_unexpected_exit_count(&self) -> u64 {
        self.l3_unexpected_exit_count
    }

    pub fn raw_egress_exposed(&self) -> bool {
        self.tunnel_state == "faulted" && self.kill_switch_mode == KillSwitchMode::Off
    }

    pub fn should_quit(&self) -> bool {
        self.should_quit
    }

    pub fn set_test_account(&mut self, blindpass: &str, masked: &str, days: u64, ops_vpn: bool) {
        let _ = self.accept_disclosure();
        self.blindpass = Some(blindpass.to_owned());
        self.account_number = None;
        self.account_masked = masked.to_owned();
        self.account_active = true;
        self.days_remaining = days;
        self.ops_vpn = ops_vpn;
        self.disable_tunnels_for_test = true;
        self.dirty = true;
    }

    pub fn set_test_account_number(&mut self, account_number: &str, masked: &str) {
        self.blindpass = None;
        self.account_number = Some(account_number.to_owned());
        self.account_masked = masked.to_owned();
        self.account_active = false;
        self.days_remaining = 0;
        self.ops_vpn = false;
        self.disable_tunnels_for_test = true;
        self.dirty = true;
    }

    pub fn set_test_tun_verified(&mut self, verified: bool) {
        self.test_tun_override = Some(verified);
        self.tun_verified = verified;
        if self.proxy_active
            || self.is_connected()
            || self.engine.atom().tun_state == TUN_CONNECTING
        {
            if verified {
                if self.engine.atom().tun_state != TUN_CONNECTING
                    && self.engine.atom().tun_state != TUN_PROTECTED
                {
                    self.apply_op(OP_CONNECT, 2, (self.zone_idx as u16).saturating_add(1));
                }
                let _ = self.engine.kernel_confirm_tun(true);
                self.status_notice = format!(
                    "Protected (TUN) via {} ({})",
                    self.current_zone_label(),
                    self.socks_addr
                );
            } else {
                if self.engine.atom().tun_state == TUN_PROTECTED {
                    let _ = self.engine.kernel_confirm_tun(false);
                }
                if self.proxy_active && self.engine.atom().tun_state != TUN_CONNECTING {
                    self.apply_op(OP_CONNECT, 2, (self.zone_idx as u16).saturating_add(1));
                }
                self.status_notice = format!(
                    "SOCKS5 proxy active on {} (manual app proxy -- not device-wide TUN)",
                    self.socks_addr
                );
            }
            self.status_is_err = false;
        }
        self.dirty = true;
    }

    pub fn input_value(&self) -> &str {
        &self.input_text
    }

    pub fn status_text(&self) -> &str {
        &self.status_notice
    }

    pub fn kill_switch_mode(&self) -> KillSwitchMode {
        self.kill_switch_mode
    }

    pub fn kill_switch_label(&self) -> &'static str {
        match self.kill_switch_mode {
            KillSwitchMode::Off => "Kill-Switch: Off (Default)",
            KillSwitchMode::Standard => "Kill-Switch: LAN-Safe",
            KillSwitchMode::StrictLockdown => "Kill-Switch: Strict",
        }
    }

    pub fn kill_switch_help_text(&self) -> &'static str {
        match self.kill_switch_mode {
            KillSwitchMode::Off => "Full dual-stack VPN; local apps & LAN stay open",
            KillSwitchMode::Standard => "Blocks public leaks; keeps LAN & Tailscale",
            KillSwitchMode::StrictLockdown => "Blocks LAN too (public Wi-Fi lockdown)",
        }
    }

    pub fn kill_switch_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.kill_switch
    }

    pub fn orb_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.orb
    }

    pub fn sign_out_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.sign_out
    }

    pub fn support_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.support_btn
    }

    pub fn updates_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.updates_btn
    }

    pub fn refer_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.refer_btn
    }

    pub fn quit_button_rect(&self) -> (i32, i32, i32, i32) {
        self.hits.quit_btn
    }

    pub fn last_opened_url(&self) -> Option<&str> {
        self.last_opened_url.as_deref()
    }

    pub fn opened_urls(&self) -> &[String] {
        &self.opened_urls
    }

    pub fn set_disable_tunnels_for_test(&mut self, disable: bool) {
        self.disable_tunnels_for_test = disable;
    }

    /// Enables the real background `mpsc` async connect path in tests with a synthetic worker
    /// delay (avoiding real OS TUN/proxy side effects while exercising `connecting_in_flight`).
    pub fn set_test_async_connect_delay_ms(&mut self, delay_ms: Option<u64>) {
        self.test_async_connect_delay_ms = delay_ms;
    }

    pub fn set_settings_path_for_test(&mut self, path: &Path) {
        self.settings_path = Some(path.to_path_buf());
        self.kill_switch_mode = read_desktop_kill_switch_setting(path);
        if Self::read_persisted_disclosure_setting(path) {
            let _ = self.accept_disclosure();
        }
        self.load_persisted_account_session();
        self.dirty = true;
    }

    fn account_session_path(&self) -> Option<PathBuf> {
        self.settings_path
            .as_deref()
            .and_then(Path::parent)
            .map(|dir| dir.join("account_session.json"))
    }

    pub(super) fn persist_account_session(&self) {
        let Some(path) = self.account_session_path() else {
            return;
        };
        if self.blindpass.is_none() && self.account_number.is_none() {
            self.clear_persisted_account_session();
            return;
        }
        let Some(parent) = path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".account_session.{}.{}.tmp", std::process::id(), seq));
        let bp_json = match self.blindpass.as_deref() {
            Some(p) => format!("\"{}\"", json_escape(p)),
            None => "null".to_owned(),
        };
        let acct_json = match self.account_number.as_deref() {
            Some(a) => format!("\"{}\"", json_escape(a)),
            None => "null".to_owned(),
        };
        let body = format!(
            "{{\"account_number\":{acct_json},\"blindpass\":{bp_json},\"account_masked\":\"{}\",\"days_remaining\":{},\"ops_vpn\":{},\"active\":{}}}\n",
            json_escape(&self.account_masked),
            self.days_remaining,
            self.ops_vpn,
            self.account_active,
        );
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let Ok(mut f) = opts.open(&tmp_path) else {
            return;
        };
        if f.write_all(body.as_bytes()).is_err() || f.sync_all().is_err() {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return;
        }
        drop(f);
        if std::fs::rename(&tmp_path, &path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }

    pub(super) fn load_persisted_account_session(&mut self) {
        let Some(path) = self.account_session_path() else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        let trimmed = raw.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return;
        }
        let bp = extract_json_str(trimmed, "blindpass").filter(|s| !s.trim().is_empty());
        let acct = extract_json_str(trimmed, "account_number").filter(|s| !s.trim().is_empty());
        if bp.is_none() && acct.is_none() {
            return;
        }
        let masked = extract_json_str(trimmed, "account_masked")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if let Some(ref a) = acct {
                    let digits: String = a.chars().filter(|c| c.is_ascii_digit()).collect();
                    let last4 = digits.get(digits.len().saturating_sub(4)..).unwrap_or("0000");
                    format!("****-****-****-{last4}")
                } else {
                    "BlindPass Linked".to_owned()
                }
            });
        let days = extract_json_u64(trimmed, "days_remaining").unwrap_or(0);
        let ops = extract_json_bool(trimmed, "ops_vpn").unwrap_or(false);
        let active = extract_json_bool(trimmed, "active").unwrap_or(bp.is_some());
        self.blindpass = bp;
        self.account_number = acct;
        self.account_masked = masked;
        self.days_remaining = days;
        self.ops_vpn = ops;
        self.account_active = active;
    }

    pub(super) fn clear_persisted_account_session(&self) {
        if let Some(path) = self.account_session_path() {
            let _ = std::fs::remove_file(path);
        }
    }

    pub fn set_kill_switch_mode(&mut self, mode: KillSwitchMode) {
        self.kill_switch_mode = mode;
        self.persist_desktop_settings();
        self.status_notice = if self.is_connected() || self.proxy_active {
            format!("{} (saved; reconnect to apply)", self.kill_switch_label())
        } else {
            format!("{} (saved)", self.kill_switch_label())
        };
        self.status_is_err = false;
        self.dirty = true;
    }

    pub fn cycle_kill_switch_mode(&mut self) -> KillSwitchMode {
        let next = match self.kill_switch_mode {
            KillSwitchMode::Off => KillSwitchMode::Standard,
            KillSwitchMode::Standard => KillSwitchMode::StrictLockdown,
            KillSwitchMode::StrictLockdown => KillSwitchMode::Off,
        };
        self.set_kill_switch_mode(next);
        next
    }

    pub fn current_zone_label(&self) -> &str {
        self.zones
            .get(self.zone_idx)
            .map(|z| z.label.as_str())
            .unwrap_or("US East - Virginia (Live)")
    }

    pub fn current_zone_udp_endpoint(&self) -> Option<String> {
        self.zones
            .get(self.zone_idx)
            .and_then(|z| z.udp_endpoint.clone())
    }

    pub fn current_zone_ewma_ms(&self) -> Option<u32> {
        self.zones.get(self.zone_idx).and_then(|z| z.ewma_ms)
    }

    pub fn current_zone_healthy(&self) -> bool {
        self.zones
            .get(self.zone_idx)
            .map(|z| z.healthy)
            .unwrap_or(true)
    }

    pub fn is_location_picker_open(&self) -> bool {
        self.location_picker_open
    }

    pub fn zones(&self) -> &[NativeZone] {
        &self.zones
    }

    /// Replaces the live zone list from a `/vpn/api/zones` JSON payload while preserving the
    /// active zone selection by `id` if still present.
    pub fn set_zones_from_json(&mut self, body: &str) -> usize {
        let parsed = super::tunnels::parse_zones_json(body, &self.relay_wss_default);
        if !parsed.is_empty() {
            let prev_id = self.zones.get(self.zone_idx).map(|z| z.id.clone());
            self.zones = parsed;
            if let Some(pid) = prev_id {
                self.zone_idx = self.zones.iter().position(|z| z.id == pid).unwrap_or(0);
            } else if self.zone_idx >= self.zones.len() {
                self.zone_idx = 0;
            }
            self.dirty = true;
        }
        self.zones.len()
    }

    /// `true` whenever foreground animation (power-ring pulse) should run continuously at 60 FPS
    /// regardless of mouse hover or input activity.
    pub fn wants_continuous_animation(&self) -> bool {
        self.is_connected()
            || self.is_proxy_only()
            || self.engine.atom().tun_state == TUN_CONNECTING
            || self.connecting_in_flight()
    }

    /// Recorded layout AABBs from the most recent `render()` call.
    pub fn last_layout_rects(&self) -> &[LayoutRect] {
        &self.layout_rects
    }

    /// Verifies static/runtime Maat layout invariants on the most recent frame:
    /// 1. Every recorded rect is strictly inside `[0, width] x [0, height]`.
    /// 2. Sibling rects within the same layout group (`"root"`, `"account_controls"`, `"ks_seg"`, `"zone_rows"`)
    ///    never overlap (`!rects_overlap(a, b)`).
    pub fn validate_layout_invariants(&self) -> Result<(), String> {
        let vw = self.width as i32;
        let vh = self.height as i32;
        for item in &self.layout_rects {
            let (x, y, w, h) = item.rect;
            if w <= 0 || h <= 0 {
                continue;
            }
            if x < 0 || y < 0 || x + w > vw || y + h > vh {
                return Err(format!(
                    "layout out of bounds: {} ({},{},{}x{}) outside {}x{}",
                    item.name, x, y, w, h, vw, vh
                ));
            }
        }
        for i in 0..self.layout_rects.len() {
            for j in (i + 1)..self.layout_rects.len() {
                let a = self.layout_rects[i];
                let b = self.layout_rects[j];
                if a.group == b.group && rects_overlap(a.rect, b.rect) {
                    return Err(format!(
                        "layout overlap in group '{}': {} {:?} overlaps {} {:?}",
                        a.group, a.name, a.rect, b.name, b.rect
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn current_relay_wss(&self) -> String {
        self.zones
            .get(self.zone_idx)
            .map(|z| z.relay_wss_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| self.relay_wss_default.clone())
    }

    pub(super) fn apply_op(&mut self, op: u8, arg0: u8, arg1: u16) {
        let seq = self.next_action_seq;
        self.next_action_seq = self.next_action_seq.saturating_add(1);
        let slot = self.engine.sign_action(seq, op, arg0, arg1);
        let _ = self.engine.submit_action(&slot);
        self.dirty = true;
    }

    /// Pure custom-chrome hit-test: which window action a primary press at `(x, y)` maps to.
    pub fn window_action_at(&self, x: i32, y: i32) -> WindowAction {
        let (min_btn, close_btn) = self.chrome_button_rects();
        if rect_contains(close_btn, x, y) {
            WindowAction::Close
        } else if rect_contains(min_btn, x, y) {
            WindowAction::Minimize
        } else if y >= 0 && y < TITLEBAR_H && x >= 0 && x < self.width as i32 {
            WindowAction::Drag
        } else {
            WindowAction::None
        }
    }

    /// `(minimize, close)` custom titlebar button rects, flush with the top-right corner.
    pub fn chrome_button_rects(&self) -> ((i32, i32, i32, i32), (i32, i32, i32, i32)) {
        let w = self.width as i32;
        let bw = 46;
        (
            (w - bw * 2, 0, bw, TITLEBAR_H - 1),
            (w - bw, 0, bw, TITLEBAR_H - 1),
        )
    }

    /// Takes (and clears) the pending window-chrome action raised by the last pointer press.
    pub fn take_window_action(&mut self) -> WindowAction {
        std::mem::replace(&mut self.pending_window_action, WindowAction::None)
    }
}
