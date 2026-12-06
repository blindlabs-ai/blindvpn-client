#![forbid(unsafe_code)]

//! Maat Native Zero-Chromium BlindVPN Cockpit (`StateAtom64` + Live Tunnel + Async API).
//!
//! Drives the native OS window directly without Chromium, Electron, or WebView.
//! All network calls run on background threads via `std::sync::mpsc` so frame
//! rendering stays responsive at 60 FPS and closing the window exits cleanly.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::client_support::{
    desktop_settings_file_path, extract_json_bool, extract_json_str, extract_json_u64, json_escape,
    l3_fault_banner_for_mode, mask_from_response, proxy_gateway_get, proxy_gateway_post,
    read_desktop_kill_switch_setting, resolve_api_base, resolve_relay_wss_url,
    write_desktop_kill_switch_setting,
};
use crate::live_relay::{parse_relay_url, serve_socks5_wss_listener};
use crate::maat_native_canvas::{
    rect_contains, NativeFrameBuffer, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR,
};
use crate::self_update::{
    apply_verified_update_to_path, check_for_update_at, cleanup_stale_old_binary,
    downloads_base_from_api_base, platform_artifact_name,
};
use crate::state_atom::{
    StateAtom64, StateAtomEngine, OP_ACCEPT_DISCLOSURE, OP_CONNECT, OP_DISCONNECT, OP_SET_ROUTE,
    TUN_CONNECTING, TUN_PROTECTED,
};
use crate::vpn_l3_client::{clear_stale_system_proxy, L3TunProcessHandle, SystemProxyGuard};
use crate::vpn_l3_proto::KillSwitchMode;

pub const DEFAULT_NATIVE_W: u16 = 460;
pub const DEFAULT_NATIVE_H: u16 = 720;

/// Height (px) of the integrated custom titlebar (drag handle + minimize/close).
pub const TITLEBAR_H: i32 = 44;

/// Sign-in field placeholder (generic; never suggests any internal account).
pub const INPUT_PLACEHOLDER: &str = "16-digit account, share code, or email";

const C_TEXT: u32 = 0x00E8_EDF4;
const C_TEXT_2: u32 = 0x0094_A3B8;
const C_MUTED: u32 = 0x0064_748B;
const C_CARD_TOP: u32 = 0x0011_1924;
const C_CARD_BOT: u32 = 0x000E_151F;
const C_HAIRLINE: u32 = 0x001C_2736;
const C_HAIRLINE_HOT: u32 = 0x002E_4A52;
const C_EMERALD: u32 = 0x0010_B981;
const C_EMERALD_LT: u32 = 0x0034_D399;
const C_CYAN: u32 = 0x0022_D3EE;
const C_AMBER: u32 = 0x00F5_9E0B;
const C_AMBER_LT: u32 = 0x00FC_D34D;
const C_RED: u32 = 0x00EF_4444;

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
    Paste(String),
    Resize { w: u16, h: u16 },
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeZone {
    pub id: String,
    pub label: String,
    pub relay_wss_url: String,
    pub healthy: bool,
}

enum BgReply {
    Zones(Vec<NativeZone>),
    UpdateAvailable(bool),
    SignedIn {
        blindpass: Option<String>,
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
}

#[derive(Clone, Copy, Default)]
struct HitRects {
    orb: (i32, i32, i32, i32),
    zone: (i32, i32, i32, i32),
    kill_switch: (i32, i32, i32, i32),
    ks_seg: [(i32, i32, i32, i32); 3],
    input: (i32, i32, i32, i32),
    sign_in: (i32, i32, i32, i32),
    create_acct: (i32, i32, i32, i32),
    ops_btn: (i32, i32, i32, i32),
    buy_btn: (i32, i32, i32, i32),
    sign_out: (i32, i32, i32, i32),
    update_btn: (i32, i32, i32, i32),
    quit_btn: (i32, i32, i32, i32),
}

pub struct NativeCockpitApp {
    pub width: u32,
    pub height: u32,
    engine: StateAtomEngine,
    next_action_seq: u32,
    api_base: String,
    relay_wss_default: String,
    socks_addr: String,
    zones: Vec<NativeZone>,
    zone_idx: usize,
    pub kill_switch_mode: KillSwitchMode,
    settings_path: Option<PathBuf>,
    blindpass: Option<String>,
    account_masked: String,
    account_active: bool,
    days_remaining: u64,
    ops_vpn: bool,
    ops_url: String,
    input_text: String,
    input_focused: bool,
    status_notice: String,
    status_is_err: bool,
    update_available: bool,
    busy_signin: bool,
    pending_poll_token: Option<String>,
    last_email_poll: Instant,
    mouse_x: i32,
    mouse_y: i32,
    started_at: Instant,
    last_cursor_tick: Instant,
    cursor_visible: bool,
    last_pulse_tick: Instant,
    pulse_step: u32,
    tun_verified: bool,
    test_tun_override: Option<bool>,
    proxy_active: bool,
    tunnel_state: &'static str,
    tunnel_fault_banner: Option<String>,
    l3_unexpected_exit_count: u64,
    should_quit: bool,
    dirty: bool,
    hits: HitRects,
    pending_window_action: WindowAction,
    bg_tx: Sender<BgReply>,
    bg_rx: Receiver<BgReply>,
    tunnel_stop: Option<Arc<AtomicBool>>,
    tunnel_thread: Option<JoinHandle<()>>,
    l3_tun: Option<L3TunProcessHandle>,
    sys_proxy: Option<SystemProxyGuard>,
    ops_stop: Option<Arc<AtomicBool>>,
    ops_threads: Vec<JoinHandle<()>>,
    disable_tunnels_for_test: bool,
    test_async_connect_delay_ms: Option<u64>,
    connect_rx: Option<Receiver<TunnelBundle>>,
    teardown_thread: Option<JoinHandle<()>>,
}

fn probe_kernel_tun_interface() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(state) = std::fs::read_to_string("/sys/class/net/bvpn0/operstate") {
            let s = state.trim();
            return s == "up" || s == "unknown";
        }
    }
    false
}

impl NativeCockpitApp {
    pub fn new(api_base: Option<String>, relay_wss: Option<String>, boot_network: bool) -> Self {
        cleanup_stale_old_binary();
        let (bg_tx, bg_rx) = mpsc::channel();
        let mut engine = StateAtomEngine::new([0x42u8; 32]);
        let consent = engine.sign_action(1, OP_ACCEPT_DISCLOSURE, 1, 1);
        let _ = engine.submit_action(&consent);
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
        let app = Self {
            width: u32::from(DEFAULT_NATIVE_W),
            height: u32::from(DEFAULT_NATIVE_H),
            engine,
            next_action_seq: 2,
            api_base: api,
            relay_wss_default: relay,
            socks_addr: "127.0.0.1:1080".to_owned(),
            zones: vec![default_zone],
            zone_idx: 0,
            kill_switch_mode,
            settings_path,
            blindpass: None,
            account_masked: String::new(),
            account_active: false,
            days_remaining: 0,
            ops_vpn: false,
            ops_url: String::new(),
            input_text: String::new(),
            input_focused: true,
            status_notice: "Zero-Chromium native client ready.".to_owned(),
            status_is_err: false,
            update_available: false,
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
            disable_tunnels_for_test: std::env::var("BLINDVPN_DESKTOP_NO_TUNNEL").ok().as_deref()
                == Some("1"),
        };
        if boot_network {
            clear_stale_system_proxy();
            app.spawn_fetch_zones();
            app.spawn_check_update();
        }
        app
    }

    pub fn state_atom(&self) -> StateAtom64 {
        *self.engine.atom()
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

    pub fn poll_l3_tun(&mut self) {
        let exited = if let Some(ref mut h) = self.l3_tun {
            !h.poll_alive()
        } else {
            false
        };
        if exited {
            let was_active = self.is_connected() || self.proxy_active || self.tun_verified;
            self.l3_tun = None;
            self.tun_verified = false;
            if was_active {
                self.stop_tunnels_nonblocking();
                self.proxy_active = false;
                self.test_tun_override = None;
                self.apply_op(OP_DISCONNECT, 0, 0);
                self.tunnel_state = "faulted";
                self.l3_unexpected_exit_count = self.l3_unexpected_exit_count.saturating_add(1);
                let msg = l3_fault_banner_for_mode(self.kill_switch_mode);
                self.tunnel_fault_banner = Some(msg.to_owned());
                self.status_notice = msg.to_owned();
                self.status_is_err = true;
                self.dirty = true;
            }
        }
    }

    pub fn attach_l3_tun_for_test(&mut self, handle: L3TunProcessHandle) {
        self.account_active = true;
        self.proxy_active = true;
        self.tun_verified = handle.is_active();
        self.apply_op(OP_CONNECT, 2, (self.zone_idx as u16).saturating_add(1));
        let _ = self.engine.kernel_confirm_tun(true);
        self.tunnel_state = "live";
        self.tunnel_fault_banner = None;
        self.l3_tun = Some(handle);
        self.dirty = true;
    }

    pub fn should_quit(&self) -> bool {
        self.should_quit
    }

    pub fn set_test_account(&mut self, blindpass: &str, masked: &str, days: u64, ops_vpn: bool) {
        self.blindpass = Some(blindpass.to_owned());
        self.account_masked = masked.to_owned();
        self.account_active = true;
        self.days_remaining = days;
        self.ops_vpn = ops_vpn;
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

    /// Enables the real background `mpsc` async connect path in tests with a synthetic worker
    /// delay (avoiding real OS TUN/proxy side effects while exercising `connecting_in_flight`).
    pub fn set_test_async_connect_delay_ms(&mut self, delay_ms: Option<u64>) {
        self.test_async_connect_delay_ms = delay_ms;
    }

    /// Immediately disconnects (including canceling an in-flight async connect without blocking).
    pub fn disconnect(&mut self) {
        self.stop_tunnels_nonblocking();
        self.mark_disconnected();
        self.status_notice = "Disconnected.".to_owned();
        self.status_is_err = false;
        self.dirty = true;
    }

    pub fn set_settings_path_for_test(&mut self, path: &Path) {
        self.settings_path = Some(path.to_path_buf());
        self.kill_switch_mode = read_desktop_kill_switch_setting(path);
        self.dirty = true;
    }

    pub fn set_kill_switch_mode(&mut self, mode: KillSwitchMode) {
        self.kill_switch_mode = mode;
        if let Some(ref p) = self.settings_path {
            let _ = write_desktop_kill_switch_setting(p, mode);
        }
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

    fn current_relay_wss(&self) -> String {
        self.zones
            .get(self.zone_idx)
            .map(|z| z.relay_wss_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| self.relay_wss_default.clone())
    }

    fn apply_op(&mut self, op: u8, arg0: u8, arg1: u16) {
        let seq = self.next_action_seq;
        self.next_action_seq = self.next_action_seq.saturating_add(1);
        let slot = self.engine.sign_action(seq, op, arg0, arg1);
        let _ = self.engine.submit_action(&slot);
        self.dirty = true;
    }

    /// Moves every live tunnel resource out of `self` into a detached `TunnelBundle`.
    fn take_tunnel_bundle(&mut self) -> TunnelBundle {
        let mut b = TunnelBundle::failed(self.socks_addr.clone());
        b.tunnel_stop = self.tunnel_stop.take();
        b.tunnel_thread = self.tunnel_thread.take();
        b.l3_tun = self.l3_tun.take();
        b.sys_proxy = self.sys_proxy.take();
        b.ops_stop = self.ops_stop.take();
        b.ops_threads = std::mem::take(&mut self.ops_threads);
        b
    }

    /// Installs a finished `TunnelBundle` produced by `launch_tunnels`.
    fn install_tunnel_bundle(&mut self, b: TunnelBundle) -> bool {
        self.socks_addr = b.socks_addr;
        if let Some(u) = b.ops_url {
            self.ops_url = u;
        }
        self.tunnel_stop = b.tunnel_stop;
        self.tunnel_thread = b.tunnel_thread;
        self.l3_tun = b.l3_tun;
        self.sys_proxy = b.sys_proxy;
        self.ops_stop = b.ops_stop;
        self.ops_threads = b.ops_threads;
        b.ok
    }

    fn tunnel_params(&self) -> TunnelParams {
        TunnelParams {
            pass: self.blindpass.as_deref().filter(|p| p.starts_with("bp1_")).map(str::to_owned),
            relay_url: self.current_relay_wss(),
            socks_addr: self.socks_addr.clone(),
            kill_switch_mode: self.kill_switch_mode,
            ops_vpn: self.ops_vpn,
        }
    }

    /// Deterministic synchronous path for tests and `BLINDVPN_DESKTOP_NO_TUNNEL`.
    fn sync_tunnel_mode(&self) -> bool {
        self.test_async_connect_delay_ms.is_none()
            && (self.test_tun_override.is_some() || self.disable_tunnels_for_test)
    }

    /// `true` while a background Connect (L3 handshake / route setup) is still running.
    pub fn connecting_in_flight(&self) -> bool {
        self.connect_rx.is_some()
    }

    /// Blocking teardown (quit / drop): drains any in-flight connect and pending teardown first.
    fn stop_tunnels(&mut self) {
        if let Some(rx) = self.connect_rx.take() {
            if let Ok(b) = rx.recv() {
                teardown_tunnel_bundle(b);
            }
        }
        if let Some(h) = self.teardown_thread.take() {
            let _ = h.join();
        }
        teardown_tunnel_bundle(self.take_tunnel_bundle());
    }

    /// Non-blocking teardown for the UI thread: route/proxy restore and thread joins run on a
    /// background thread, chained after any previous teardown and any in-flight connect.
    fn stop_tunnels_nonblocking(&mut self) {
        if self.sync_tunnel_mode() {
            self.stop_tunnels();
            return;
        }
        let bundle = self.take_tunnel_bundle();
        let pending = self.connect_rx.take();
        if bundle.is_empty() && pending.is_none() {
            return;
        }
        let prev = self.teardown_thread.take();
        self.teardown_thread = Some(std::thread::spawn(move || {
            if let Some(rx) = pending {
                if let Ok(b) = rx.recv() {
                    teardown_tunnel_bundle(b);
                }
            }
            if let Some(h) = prev {
                let _ = h.join();
            }
            teardown_tunnel_bundle(bundle);
        }));
    }

    fn start_tunnels(&mut self) -> bool {
        self.stop_tunnels();
        if self.disable_tunnels_for_test {
            return true;
        }
        let bundle = launch_tunnels(self.tunnel_params());
        self.install_tunnel_bundle(bundle)
    }

    /// Clears connection state after an intentional disconnect.
    fn mark_disconnected(&mut self) {
        self.proxy_active = false;
        self.tun_verified = false;
        self.tunnel_state = "disconnected";
        self.tunnel_fault_banner = None;
        self.apply_op(OP_DISCONNECT, 0, 0);
    }

    pub fn toggle_connect(&mut self) {
        if self.connecting_in_flight() {
            // Ignore duplicate clicks while the background handshake is running.
            return;
        }
        if self.is_connected()
            || self.proxy_active
            || self.engine.atom().tun_state == TUN_CONNECTING
        {
            self.stop_tunnels_nonblocking();
            self.mark_disconnected();
            self.status_notice = "Disconnected.".to_owned();
            self.status_is_err = false;
            self.dirty = true;
            return;
        }
        if !self.account_active || self.blindpass.is_none() {
            self.status_notice = "Sign in or activate your account below first.".to_owned();
            self.status_is_err = true;
            self.dirty = true;
            return;
        }
        self.tunnel_fault_banner = None;
        self.apply_op(OP_CONNECT, 2, (self.zone_idx as u16).saturating_add(1));
        if self.sync_tunnel_mode() {
            let ok = self.start_tunnels();
            self.finish_connect(ok);
            return;
        }
        // Live runtime: run the blocking L3 handshake / privileged route setup off the UI
        // thread so the event loop keeps painting "Connecting..." (no macOS beachball).
        let params = self.tunnel_params();
        let prev = self.teardown_thread.take();
        let test_delay = if self.disable_tunnels_for_test {
            self.test_async_connect_delay_ms
        } else {
            None
        };
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::spawn(move || {
            if let Some(h) = prev {
                let _ = h.join();
            }
            let bundle = if let Some(ms) = test_delay {
                if ms > 0 {
                    std::thread::sleep(Duration::from_millis(ms));
                }
                let mut b = TunnelBundle::failed(params.socks_addr);
                b.ok = params.pass.is_some();
                b
            } else {
                launch_tunnels(params)
            };
            let _ = tx.send(bundle);
        });
        self.connect_rx = Some(rx);
        self.tunnel_state = "connecting";
        self.status_notice = "Connecting...".to_owned();
        self.status_is_err = false;
        self.dirty = true;
    }

    /// Polls the background Connect worker; installs tunnel handles once it reports back.
    fn poll_connect_result(&mut self) {
        let res = match self.connect_rx.as_ref() {
            Some(rx) => rx.try_recv(),
            None => return,
        };
        match res {
            Ok(bundle) => {
                self.connect_rx = None;
                let ok = self.install_tunnel_bundle(bundle);
                self.finish_connect(ok);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.connect_rx = None;
                self.finish_connect(false);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn finish_connect(&mut self, started: bool) {
        if started {
            self.proxy_active = true;
            self.tunnel_state = "live";
            let tun_live = self.test_tun_override.unwrap_or_else(|| {
                self.l3_tun.as_ref().is_some_and(|h| h.is_active())
                    || probe_kernel_tun_interface()
            });
            self.tun_verified = tun_live;
            if tun_live {
                let _ = self.engine.kernel_confirm_tun(true);
                let ks_note = match self.kill_switch_mode {
                    KillSwitchMode::Off => "TUN",
                    KillSwitchMode::Standard => "TUN + LAN-Safe Kill-Switch",
                    KillSwitchMode::StrictLockdown => "TUN + Strict Kill-Switch",
                };
                self.status_notice = format!(
                    "Protected ({}) via {}",
                    ks_note,
                    self.current_zone_label()
                );
            } else if self.sys_proxy.as_ref().is_some_and(|g| g.is_active()) {
                self.status_notice = format!(
                    "System proxy active on {} (browsers & apps routed)",
                    self.socks_addr
                );
            } else {
                self.status_notice = format!(
                    "SOCKS5 proxy active on {} (manual app proxy -- not device-wide TUN)",
                    self.socks_addr
                );
            }
            self.status_is_err = false;
        } else {
            self.stop_tunnels_nonblocking();
            self.proxy_active = false;
            self.tun_verified = false;
            self.tunnel_state = "disconnected";
            self.apply_op(OP_DISCONNECT, 0, 0);
            self.status_notice = "Could not start local tunnel socket.".to_owned();
            self.status_is_err = true;
        }
        self.dirty = true;
    }

    fn spawn_fetch_zones(&self) {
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

    fn spawn_check_update(&self) {
        let tx = self.bg_tx.clone();
        let api = self.api_base.clone();
        let _ = std::thread::spawn(move || {
            let Some(art) = platform_artifact_name() else { return };
            let Ok(dl) = downloads_base_from_api_base(&api) else { return };
            let Ok(exe) = std::env::current_exe() else { return };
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
                    let _ = Command::new(&exe)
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
                        notice: "Magic link sent! Click it in your email to auto-sign in.".to_owned(),
                    });
                } else {
                    let msg = extract_json_str(&body, "message")
                        .or_else(|| extract_json_str(&body, "error"))
                        .unwrap_or_else(|| "Could not send magic link.".to_owned());
                    let _ = tx.send(BgReply::Notice { text: msg, is_err: true });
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
                let masked = mask_from_response(&body).unwrap_or_else(|| "Account Linked".to_owned());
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
                let _ = tx.send(BgReply::Notice { text: msg, is_err: true });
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
            let (st, body) = proxy_gateway_post(&api, "/vpn/api/account/poll-email-link", &payload);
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
                    self.zones = z;
                    if self.zone_idx >= self.zones.len() {
                        self.zone_idx = 0;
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
        let active_anim = self.is_connected()
            || self.is_proxy_only()
            || self.engine.atom().tun_state == TUN_CONNECTING
            || self.connecting_in_flight();
        let cursor_active = self.account_masked.is_empty() && self.input_focused;

        let mut pulse_ticked = false;
        if active_anim {
            if now.duration_since(self.last_pulse_tick) >= Duration::from_millis(33) {
                self.last_pulse_tick = now;
                self.pulse_step = self.pulse_step.wrapping_add(1);
                self.engine.tick_frame(1.0 / 30.0);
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
                if self.input_focused && ch.is_ascii() && !ch.is_ascii_control() && self.input_text.len() < 128 {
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
                if self.account_masked.is_empty() && !self.input_text.trim().is_empty() {
                    self.submit_sign_in();
                } else {
                    self.toggle_connect();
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
        if rect_contains(self.hits.zone, x, y) && !self.zones.is_empty() {
            self.zone_idx = (self.zone_idx + 1) % self.zones.len();
            self.apply_op(OP_SET_ROUTE, 0, (self.zone_idx as u16).saturating_add(1));
            return;
        }
        for (i, mode) in [KillSwitchMode::Off, KillSwitchMode::Standard, KillSwitchMode::StrictLockdown]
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
        } else {
            if self.ops_vpn && (self.is_connected() || self.proxy_active) && rect_contains(self.hits.ops_btn, x, y) {
                if !self.disable_tunnels_for_test {
                    open_os_url(&self.ops_url);
                }
            } else if rect_contains(self.hits.buy_btn, x, y) {
                if !self.disable_tunnels_for_test {
                    open_os_url(&format!("{}/#checkout", self.api_base));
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
        ((w - bw * 2, 0, bw, TITLEBAR_H - 1), (w - bw, 0, bw, TITLEBAR_H - 1))
    }

    /// Takes (and clears) the pending window-chrome action raised by the last pointer press.
    pub fn take_window_action(&mut self) -> WindowAction {
        std::mem::replace(&mut self.pending_window_action, WindowAction::None)
    }

    fn render_titlebar(&mut self, fb: &mut NativeFrameBuffer, connected: bool, proxy_only: bool, faulted: bool) {
        let w = self.width as i32;
        fb.fill_rect((0, 0, w, TITLEBAR_H), 0x0006_0A10, 120);
        fb.fill_rect((0, TITLEBAR_H - 1, w, 1), C_HAIRLINE, 255);
        fb.draw_shield_mark(24, TITLEBAR_H / 2, 10, C_EMERALD, 0x0008_1410);
        fb.draw_text_ex(42, vcenter(0, TITLEBAR_H, 15.0), 15.0, WEIGHT_BOLD, 0.2, 140, "BlindVPN", C_TEXT);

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
        fb.draw_line_aa(mcx - 5.0, mcy + 0.5, mcx + 5.0, mcy + 0.5, 1.4, if min_h { C_TEXT } else { C_TEXT_2 });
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
            (0x0012_1A26, 0x0024_3042, 0x0064_748B, C_TEXT_2)
        };
        let tw = NativeFrameBuffer::measure_text(badge_txt, 10.5, 0.7);
        let pw = tw + 30;
        let pr = (min_btn.0 - 8 - pw, (TITLEBAR_H - 22) / 2, pw, 22);
        if pr.0 > 150 {
            fb.fill_round_rect(pr, 11.0, pill_bg, pill_bg, Some(pill_border));
            fb.fill_circle((pr.0 + 12) as f32, (pr.1 + 11) as f32, 3.0, dot, 255);
            fb.draw_text_ex(pr.0 + 20, vcenter(pr.1, pr.3, 10.5) + 1, 10.5, WEIGHT_MEDIUM, 0.7, i32::MAX, badge_txt, fg);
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

        self.render_titlebar(fb, connected, proxy_only, faulted);

        let mut y = TITLEBAR_H + 14;
        // Loud Danger-Model Fault Banner
        let mut banners = 0;
        if let Some(fault_msg) = self.tunnel_fault_banner.clone() {
            let (d_bg, d_border, d_tag_col, d_fg, d_tag) = if raw_exposed {
                (0x0030_0D12, 0x00B9_2C2C, 0x00FC_A5A5, 0x00FE_CACA, "DANGER: RAW EGRESS EXPOSED")
            } else {
                (0x0029_1D08, 0x00A1_6207, C_AMBER_LT, 0x00FD_E68A, "TUNNEL FAULT - KILL-SWITCH HELD")
            };
            let lines = wrap_text(&fault_msg, 12.0, inner_w - 28, 2);
            let bh = 34 + 16 * (lines.len() as i32);
            let db = (inner_x, y, inner_w, bh);
            fb.fill_round_rect(db, 12.0, d_bg, d_bg, Some(d_border));
            fb.draw_text_ex(db.0 + 14, db.1 + 10, 10.5, WEIGHT_BOLD, 0.8, db.2 - 28, d_tag, d_tag_col);
            for (i, ln) in lines.iter().enumerate() {
                fb.draw_text(db.0 + 14, db.1 + 28 + 16 * (i as i32), 12.0, WEIGHT_REGULAR, db.2 - 28, ln, d_fg);
            }
            y += bh + 10;
            banners += 1;
        }
        // Optional Update Banner
        self.hits.update_btn = (0, 0, 0, 0);
        if self.update_available {
            let ub = (inner_x, y, inner_w, 44);
            fb.fill_round_rect(ub, 12.0, 0x000B_2328, 0x000B_2328, Some(0x0016_5A66));
            fb.fill_circle((ub.0 + 18) as f32, (ub.1 + 22) as f32, 3.5, C_CYAN, 255);
            fb.draw_text(ub.0 + 30, vcenter(ub.1, ub.3, 13.0), 13.0, WEIGHT_MEDIUM, ub.2 - 150, "Verified update ready", 0x00CC_FBF1);
            let btn = (ub.0 + ub.2 - 112, ub.1 + 8, 104, 28);
            let bh = rect_contains(btn, self.mouse_x, self.mouse_y);
            fb.fill_round_rect(btn, 8.0, if bh { 0x0016_C3D8 } else { 0x0012_A7BB }, 0x000E_8A9C, None);
            fb.draw_text_center(btn.0 + btn.2 / 2, vcenter(btn.1, btn.3, 12.5), 12.5, WEIGHT_MEDIUM, "Update Now", 0x0004_1A20);
            self.hits.update_btn = btn;
            y += 54;
            banners += 1;
        }

        // Hero Power Ring
        let orb_r: i32 = if banners > 0 { 56 } else { 66 };
        let orb_cy = y + orb_r + 22;
        self.hits.orb = (cx - orb_r, orb_cy - orb_r, orb_r * 2, orb_r * 2);
        let orb_hover = rect_contains(self.hits.orb, self.mouse_x, self.mouse_y);
        fb.draw_connect_orb(cx, orb_cy, orb_r as f32, connected, proxy_only || connecting, orb_hover, phase);
        let glyph_col = if connected {
            0x006E_E7B7
        } else if proxy_only {
            C_AMBER_LT
        } else if connecting {
            0x0067_E8F9
        } else if faulted {
            if raw_exposed { 0x00F8_7171 } else { C_AMBER_LT }
        } else if orb_hover {
            C_TEXT
        } else {
            0x0094_A3B8
        };
        fb.draw_power_glyph(cx as f32, orb_cy as f32 + 2.0, (orb_r as f32) * 0.30, 3.4, glyph_col);

        let (orb_title, orb_sub, sub_col) = if connected {
            ("Protected", "Device-wide TUN active - tap to disconnect", 0x00A7_F3D0)
        } else if proxy_only {
            ("Proxy Only", "Manual SOCKS5 - not device-wide TUN", C_AMBER_LT)
        } else if connecting {
            ("Connecting...", "Establishing encrypted tunnel", 0x00A5_F3FC)
        } else if faulted {
            ("Connection Dropped", "Tunnel lost - tap the ring to reconnect", if raw_exposed { 0x00FC_A5A5 } else { C_AMBER_LT })
        } else if !self.account_active {
            ("Not Connected", "Sign in below to protect this device", C_TEXT_2)
        } else {
            ("Not Protected", "Tap the ring to connect", C_TEXT_2)
        };
        let title_y = orb_cy + orb_r + 24;
        fb.draw_text_center(cx, title_y, 21.0, WEIGHT_BOLD, orb_title, C_TEXT);
        fb.draw_text_center(cx, title_y + 30, 13.0, WEIGHT_REGULAR, orb_sub, sub_col);

        y = title_y + 62;
        // Location card
        let zone_rect = (inner_x, y, inner_w, 58);
        self.hits.zone = zone_rect;
        let z_hover = rect_contains(zone_rect, self.mouse_x, self.mouse_y);
        fb.fill_round_rect(zone_rect, 12.0, C_CARD_TOP, C_CARD_BOT, Some(if z_hover { C_HAIRLINE_HOT } else { C_HAIRLINE }));
        fb.draw_text_ex(zone_rect.0 + 16, zone_rect.1 + 11, 10.5, WEIGHT_MEDIUM, 1.0, 200, "LOCATION", C_MUTED);
        let z_label = self.current_zone_label().trim_end_matches(" (Live)").to_owned();
        fb.draw_text(zone_rect.0 + 16, zone_rect.1 + 28, 14.5, WEIGHT_MEDIUM, zone_rect.2 - 110, &z_label, C_TEXT);
        let live_x = zone_rect.0 + zone_rect.2 - 72;
        fb.fill_circle((live_x + 4) as f32, (zone_rect.1 + 29) as f32, 3.5, C_EMERALD_LT, 255);
        fb.draw_text(live_x + 13, vcenter(zone_rect.1, zone_rect.3, 12.5), 12.5, WEIGHT_MEDIUM, 44, "Live", C_EMERALD_LT);
        let chx = (zone_rect.0 + zone_rect.2 - 18) as f32;
        let chy = (zone_rect.1 + 29) as f32;
        fb.draw_line_aa(chx - 3.0, chy - 4.5, chx + 1.5, chy, 1.5, C_MUTED);
        fb.draw_line_aa(chx + 1.5, chy, chx - 3.0, chy + 4.5, 1.5, C_MUTED);

        y += 58 + 10;
        // Kill-Switch card: header cycles modes; segmented pills select directly
        let ks_card = (inner_x, y, inner_w, 98);
        let ks_head = (inner_x, y, inner_w, 46);
        self.hits.kill_switch = ks_head;
        let ks_hover = rect_contains(ks_head, self.mouse_x, self.mouse_y);
        fb.fill_round_rect(ks_card, 12.0, C_CARD_TOP, C_CARD_BOT, Some(if ks_hover { C_HAIRLINE_HOT } else { C_HAIRLINE }));
        fb.draw_text_ex(ks_card.0 + 16, ks_card.1 + 11, 10.5, WEIGHT_MEDIUM, 1.0, 200, "KILL-SWITCH", C_MUTED);
        fb.draw_text(ks_card.0 + 16, ks_card.1 + 27, 12.5, WEIGHT_REGULAR, ks_card.2 - 32, self.kill_switch_help_text(), C_TEXT_2);
        let seg_box = (ks_card.0 + 12, ks_card.1 + 54, ks_card.2 - 24, 32);
        fb.fill_round_rect(seg_box, 9.0, 0x0009_0E15, 0x0009_0E15, Some(0x001A_2433));
        let seg_w = (seg_box.2 - 6) / 3;
        let modes = [
            (KillSwitchMode::Off, "Off", 0x0026_3244, 0x003A_4A60, C_TEXT),
            (KillSwitchMode::Standard, "LAN-Safe", 0x000F_3A2F, C_EMERALD, 0x006E_E7B7),
            (KillSwitchMode::StrictLockdown, "Strict", 0x0035_270A, C_AMBER, C_AMBER_LT),
        ];
        for (i, (mode, label, sel_bg, sel_border, sel_fg)) in modes.iter().enumerate() {
            let sx = seg_box.0 + 3 + seg_w * (i as i32);
            let sw = if i == 2 { seg_box.2 - 6 - seg_w * 2 } else { seg_w };
            let sr = (sx, seg_box.1 + 3, sw, seg_box.3 - 6);
            self.hits.ks_seg[i] = sr;
            let selected = self.kill_switch_mode == *mode;
            let hov = rect_contains(sr, self.mouse_x, self.mouse_y);
            if selected {
                fb.fill_round_rect(sr, 7.0, *sel_bg, *sel_bg, Some(*sel_border));
            } else if hov {
                fb.fill_round_rect(sr, 7.0, 0x0014_1C28, 0x0014_1C28, None);
            }
            let fg = if selected { *sel_fg } else if hov { C_TEXT } else { C_MUTED };
            let wt = if selected { WEIGHT_MEDIUM } else { WEIGHT_REGULAR };
            fb.draw_text_center(sr.0 + sr.2 / 2, vcenter(sr.1, sr.3, 12.5), 12.5, wt, label, fg);
        }

        y += 98 + 10;
        // Account / Auth Card (sized to content: no dead void)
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
        let notice_h = if notice_lines.is_empty() { 0 } else { 6 + 17 * (notice_lines.len() as i32) };
        let signed_out = self.account_masked.is_empty();
        let show_ops = !signed_out && self.ops_vpn && (connected || proxy_only);
        // Exact content heights (top pad + rows): no dead void below the controls.
        let body_h = if signed_out { 12 + 20 + 42 + 12 + 40 } else { 12 + 24 + 22 + 26 + 40 + if show_ops { 48 } else { 0 } };
        let panel = (inner_x, y, inner_w, body_h + notice_h + 14);
        fb.fill_round_rect(panel, 12.0, C_CARD_TOP, C_CARD_BOT, Some(C_HAIRLINE));
        let mut py = panel.1 + 12;

        if signed_out {
            fb.draw_text_ex(px, py, 10.5, WEIGHT_MEDIUM, 1.0, pw, "SIGN IN", C_MUTED);
            py += 20;
            let inp = (px, py, pw, 42);
            self.hits.input = inp;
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
                fb.draw_text(tx + 4, ty, 14.0, WEIGHT_REGULAR, avail - 4, INPUT_PLACEHOLDER, 0x0055_6378);
                tx
            } else {
                let mut shown: &str = &self.input_text;
                while !shown.is_empty() && NativeFrameBuffer::measure_text(shown, 14.0, 0.0) > avail - 4 {
                    shown = &shown[1..];
                }
                tx + fb.draw_text(tx, ty, 14.0, WEIGHT_REGULAR, i32::MAX, shown, C_TEXT) + 1
            };
            if show_cursor {
                fb.fill_rect((caret_x, inp.1 + 12, 2, inp.3 - 24), C_EMERALD_LT, 230);
            }

            py += 42 + 12;
            let half_w = (pw - 10) / 2;
            let btn_si = (px, py, half_w, 40);
            let btn_cr = (px + half_w + 10, py, pw - half_w - 10, 40);
            self.hits.sign_in = btn_si;
            self.hits.create_acct = btn_cr;
            let si_h = rect_contains(btn_si, self.mouse_x, self.mouse_y);
            let cr_h = rect_contains(btn_cr, self.mouse_x, self.mouse_y);
            draw_primary_button(fb, btn_si, si_h, if self.busy_signin { "Signing In..." } else { "Sign In" });
            draw_secondary_button(fb, btn_cr, cr_h, "Create Account");
            py += 40;
        } else {
            let right_tag = if self.ops_vpn {
                "Ops - Unlimited".to_owned()
            } else {
                format!("{} days left", self.days_remaining)
            };
            let tag_w = NativeFrameBuffer::measure_text(&right_tag, 11.5, 0.0) + 20;
            let tag_r = (px + pw - tag_w, py, tag_w, 22);
            fb.fill_round_rect(tag_r, 11.0, 0x000B_2A22, 0x000B_2A22, Some(0x0016_5E4A));
            fb.draw_text_center(tag_r.0 + tag_r.2 / 2, vcenter(tag_r.1, tag_r.3, 11.5), 11.5, WEIGHT_MEDIUM, &right_tag, 0x006E_E7B7);
            fb.draw_text_ex(px, py + 1, 10.5, WEIGHT_MEDIUM, 1.0, pw - tag_w - 8, "ACCOUNT", C_MUTED);
            py += 24;
            let acct = self.account_masked.clone();
            fb.draw_text(px, py, 15.0, WEIGHT_MEDIUM, pw, &acct, C_TEXT);
            py += 22;
            let line2 = format!("Local SOCKS5  {}", self.socks_addr);
            fb.draw_text(px, py, 12.0, WEIGHT_REGULAR, pw, &line2, C_MUTED);
            py += 26;

            if show_ops {
                let ob = (px, py, pw, 40);
                self.hits.ops_btn = ob;
                let oh = rect_contains(ob, self.mouse_x, self.mouse_y);
                fb.fill_round_rect(ob, 10.0, if oh { 0x0010_3A48 } else { 0x000C_2C38 }, 0x000B_2530, Some(0x0016_6A7A));
                fb.draw_text_center(ob.0 + ob.2 / 2, vcenter(ob.1, ob.3, 13.5), 13.5, WEIGHT_MEDIUM, "Open Console", 0x00BA_E6FD);
                py += 48;
            }

            if self.ops_vpn {
                let btn_out = (px, py, pw, 40);
                self.hits.sign_out = btn_out;
                draw_secondary_button(fb, btn_out, rect_contains(btn_out, self.mouse_x, self.mouse_y), "Sign Out");
            } else {
                let half_w = (pw - 10) / 2;
                let btn_buy = (px, py, half_w, 40);
                let btn_out = (px + half_w + 10, py, pw - half_w - 10, 40);
                self.hits.buy_btn = btn_buy;
                self.hits.sign_out = btn_out;
                draw_primary_button(fb, btn_buy, rect_contains(btn_buy, self.mouse_x, self.mouse_y), "Buy / Extend");
                draw_secondary_button(fb, btn_out, rect_contains(btn_out, self.mouse_x, self.mouse_y), "Sign Out");
            }
            py += 40;
        }

        // Status / Feedback Notice (wraps cleanly onto 2 lines)
        if !notice_lines.is_empty() {
            py += 8;
            for (i, ln) in notice_lines.iter().enumerate() {
                fb.draw_text(px, py + 17 * (i as i32), 12.0, WEIGHT_REGULAR, pw, ln, notice_col);
            }
        }

        // Footer: Maat Native meta + explicit Quit button
        let foot_y = h - 46;
        let meta = format!("Maat Native  |  {}/{}", std::env::consts::OS, std::env::consts::ARCH);
        fb.draw_text(inner_x + 2, vcenter(foot_y, 32, 11.5), 11.5, WEIGHT_REGULAR, inner_w - 90, &meta, C_MUTED);
        let qbtn = (inner_x + inner_w - 68, foot_y + 2, 68, 28);
        self.hits.quit_btn = qbtn;
        let qh = rect_contains(qbtn, self.mouse_x, self.mouse_y);
        fb.fill_round_rect(
            qbtn,
            8.0,
            if qh { 0x0033_1219 } else { 0x0010_1722 },
            if qh { 0x0033_1219 } else { 0x0010_1722 },
            Some(if qh { 0x00B9_2C2C } else { 0x0022_2E3F }),
        );
        fb.draw_text_center(qbtn.0 + qbtn.2 / 2, vcenter(qbtn.1, qbtn.3, 12.5), 12.5, WEIGHT_MEDIUM, "Quit", if qh { 0x00FE_CACA } else { C_TEXT_2 });
        self.dirty = false;
    }
}

impl Drop for NativeCockpitApp {
    fn drop(&mut self) {
        self.stop_tunnels();
    }
}

/// Inputs for one background tunnel bring-up (owned, `Send`).
struct TunnelParams {
    pass: Option<String>,
    relay_url: String,
    socks_addr: String,
    kill_switch_mode: KillSwitchMode,
    ops_vpn: bool,
}

/// Every resource owned by one live tunnel session, movable across threads.
struct TunnelBundle {
    ok: bool,
    socks_addr: String,
    ops_url: Option<String>,
    tunnel_stop: Option<Arc<AtomicBool>>,
    tunnel_thread: Option<JoinHandle<()>>,
    l3_tun: Option<L3TunProcessHandle>,
    sys_proxy: Option<SystemProxyGuard>,
    ops_stop: Option<Arc<AtomicBool>>,
    ops_threads: Vec<JoinHandle<()>>,
}

impl TunnelBundle {
    fn failed(socks_addr: String) -> Self {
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
    fn is_empty(&self) -> bool {
        self.tunnel_stop.is_none()
            && self.tunnel_thread.is_none()
            && self.l3_tun.is_none()
            && self.sys_proxy.is_none()
            && self.ops_stop.is_none()
            && self.ops_threads.is_empty()
    }
}

/// Restores OS proxy/routes and joins every tunnel thread (may block; never call on the UI thread
/// in live mode except at quit).
fn teardown_tunnel_bundle(mut b: TunnelBundle) {
    if let Some(mut g) = b.sys_proxy.take() {
        g.disable();
    }
    if let Some(mut h) = b.l3_tun.take() {
        h.stop();
    }
    if let Some(f) = b.tunnel_stop.take() {
        f.store(true, Ordering::Relaxed);
    }
    if let Some(h) = b.tunnel_thread.take() {
        let _ = h.join();
    }
    if let Some(f) = b.ops_stop.take() {
        f.store(true, Ordering::Relaxed);
    }
    for h in b.ops_threads.drain(..) {
        let _ = h.join();
    }
}

/// Brings up SOCKS5 loopback and OS L3 TUN (or system proxy fallback).
/// Blocking: runs on a worker thread in live mode.
fn launch_tunnels(p: TunnelParams) -> TunnelBundle {
    let mut out = TunnelBundle::failed(p.socks_addr.clone());
    let Some(pass) = p.pass else {
        return out;
    };
    if parse_relay_url(&p.relay_url).is_err() {
        return out;
    }
    let listener = TcpListener::bind(&p.socks_addr).or_else(|_| TcpListener::bind("127.0.0.1:0"));
    let Ok(socks_l) = listener else {
        return out;
    };
    if let Ok(bound) = socks_l.local_addr() {
        out.socks_addr = bound.to_string();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let r_clone = p.relay_url.clone();
    let p_clone = pass.clone();
    let h = std::thread::spawn(move || {
        let _ = serve_socks5_wss_listener(&socks_l, &r_clone, &p_clone, Some(stop_bg));
    });
    out.tunnel_stop = Some(stop);
    out.tunnel_thread = Some(h);

    // Automatically bring up real OS L3 TUN + atomic kill-switch on Linux/macOS/Windows
    // when privileged (zero flags, zero prompts), falling back cleanly to hardened
    // OS system SOCKS5 proxy (with localhost bypass) when unprivileged or unavailable.
    if let Some(l3) = L3TunProcessHandle::try_spawn_with_mode(&pass, p.kill_switch_mode) {
        out.l3_tun = Some(l3);
    } else {
        out.sys_proxy = SystemProxyGuard::enable(&out.socks_addr);
    }
    let _ = p.ops_vpn;
    out.ok = true;
    out
}

pub fn parse_zones_json(body: &str, fallback_wss: &str) -> Vec<NativeZone> {
    let mut out = Vec::new();
    let Some(pos) = body.find("\"zones\"") else {
        return out;
    };
    let rest = &body[pos..];
    let Some(arr_start) = rest.find('[') else {
        return out;
    };
    let mut slice = &rest[arr_start + 1..];
    while let Some(obj_start) = slice.find('{') {
        let rem = &slice[obj_start..];
        let Some(obj_end) = rem.find('}') else {
            break;
        };
        let obj = &rem[..=obj_end];
        if let Some(id) = extract_json_str(obj, "id") {
            let label = extract_json_str(obj, "label").unwrap_or_else(|| id.clone());
            let wss = extract_json_str(obj, "relay_wss_url")
                .filter(|s| s.starts_with("wss://") || s.starts_with("ws://"))
                .unwrap_or_else(|| fallback_wss.to_owned());
            let healthy = extract_json_bool(obj, "healthy").unwrap_or(true);
            out.push(NativeZone {
                id,
                label,
                relay_wss_url: wss,
                healthy,
            });
        }
        slice = &rem[obj_end + 1..];
        if out.len() >= 16 {
            break;
        }
    }
    out
}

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
    if !(url.starts_with("https://") || url.starts_with("http://127.0.0.1")) {
        return;
    }
    #[cfg(target_os = "windows")]
    let cmd = {
        let mut c = Command::new("cmd");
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
        let cand = if cur.is_empty() { word.to_owned() } else { format!("{cur} {word}") };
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

fn draw_primary_button(fb: &mut NativeFrameBuffer, r: (i32, i32, i32, i32), hover: bool, label: &str) {
    let (top, bot) = if hover { (0x0020_D39D, 0x0012_B184) } else { (0x0013_C08C, 0x000E_A274) };
    fb.fill_round_rect(r, 10.0, top, bot, None);
    fb.draw_text_center(r.0 + r.2 / 2, vcenter(r.1, r.3, 14.0), 14.0, WEIGHT_BOLD, label, 0x0003_2419);
}

fn draw_secondary_button(fb: &mut NativeFrameBuffer, r: (i32, i32, i32, i32), hover: bool, label: &str) {
    let bg = if hover { 0x001C_2736 } else { 0x0015_1E2B };
    fb.fill_round_rect(r, 10.0, bg, bg, Some(if hover { 0x0034_455C } else { 0x0026_3345 }));
    fb.draw_text_center(r.0 + r.2 / 2, vcenter(r.1, r.3, 14.0), 14.0, WEIGHT_MEDIUM, label, C_TEXT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_atom::TUN_DISCONNECTED;

    #[cfg(unix)]
    fn spawn_exited_tun_handle_for_test() -> L3TunProcessHandle {
        let child = Command::new("false")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn false");
        L3TunProcessHandle::from_child(child, None, "bvpn0".to_owned())
    }

    #[cfg(unix)]
    fn tick_until_faulted(app: &mut NativeCockpitApp) {
        for _ in 0..80 {
            app.tick();
            if app.tunnel_state() == "faulted" {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(unix)]
    #[test]
    fn danger_model_maat_unexpected_l3_exit_faults_loudly_and_renders_exposure() {
        let mut app_off = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app_off.set_test_account("bp1_test_native_pass", "****-****-****-9999", 365, false);
        assert_eq!(app_off.tunnel_state(), "disconnected");
        assert_eq!(app_off.tunnel_fault_banner(), None);
        assert!(!app_off.raw_egress_exposed());

        app_off.attach_l3_tun_for_test(spawn_exited_tun_handle_for_test());
        assert!(app_off.is_connected());
        assert_eq!(app_off.tunnel_state(), "live");
        let mut fb_live = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app_off.render(&mut fb_live);

        tick_until_faulted(&mut app_off);
        assert!(!app_off.is_connected(), "unexpected L3 exit must drop connected to false");
        assert_eq!(app_off.state_atom().tun_state, TUN_DISCONNECTED);
        assert_eq!(app_off.tunnel_state(), "faulted");
        assert_eq!(app_off.status_badge_text(), "FAULTED");
        assert_eq!(app_off.l3_unexpected_exit_count(), 1);
        assert!(app_off.raw_egress_exposed());
        let banner_off = app_off.tunnel_fault_banner().expect("fault banner off").to_owned();
        assert!(banner_off.contains("Kill-Switch Off"));
        assert!(banner_off.contains("raw ISP traffic is exposed"));

        let mut fb_fault_off = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app_off.render(&mut fb_fault_off);
        assert_ne!(fb_live.pixels, fb_fault_off.pixels, "faulted Danger-Model canvas must differ from live canvas");

        // Counterfactual: KillSwitchMode::Standard holds non-tunnel egress closed
        let mut app_std = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app_std.set_test_account("bp1_test_native_pass", "****-****-****-9999", 365, false);
        app_std.set_kill_switch_mode(KillSwitchMode::Standard);
        app_std.attach_l3_tun_for_test(spawn_exited_tun_handle_for_test());
        tick_until_faulted(&mut app_std);
        assert!(!app_std.is_connected());
        assert_eq!(app_std.tunnel_state(), "faulted");
        assert_eq!(app_std.l3_unexpected_exit_count(), 1);
        assert!(!app_std.raw_egress_exposed());
        let banner_std = app_std.tunnel_fault_banner().expect("fault banner std").to_owned();
        assert!(banner_std.contains("Kill-Switch held non-tunnel egress closed"));

        assert_ne!(app_off.raw_egress_exposed(), app_std.raw_egress_exposed());
        assert_ne!(banner_off, banner_std);

        // Fresh connect / intentional close clears fault banner
        app_off.toggle_connect();
        assert_eq!(app_off.tunnel_fault_banner(), None);
        assert_eq!(app_off.tunnel_state(), "live");
        app_off.toggle_connect();
        assert_eq!(app_off.tunnel_fault_banner(), None);
        assert_eq!(app_off.tunnel_state(), "disconnected");
    }

    #[test]
    fn connected_and_connecting_animate_smoothly_without_mouse_while_disconnected_idles() {
        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app.set_test_account("bp1_test_native_pass", "****-****-****-9999", 365, false);

        // Disconnected idle must NOT trigger redundant repaints.
        assert!(app.tick(), "initial mount must flush dirty repaint");
        app.last_pulse_tick = Instant::now() - Duration::from_millis(100);
        let idle_disconnected_tick = app.tick();
        assert!(
            !idle_disconnected_tick,
            "disconnected idle desktop must not repaint without input"
        );

        // Connected idle MUST tick smooth 30 FPS pulse without mouse movement.
        app.toggle_connect();
        app.set_test_tun_verified(true);
        assert!(app.is_connected());
        assert!(app.tick(), "connect transition must flush dirty repaint");
        app.last_pulse_tick = Instant::now() - Duration::from_millis(40);
        let idle_connected_tick = app.tick();
        assert!(
            idle_connected_tick,
            "connected desktop must animate power-orb pulse even when mouse is idle"
        );
        assert_ne!(idle_disconnected_tick, idle_connected_tick);

        // Counterfactual pixel proof: two idle connected renders at distinct phases differ.
        let mut fb_a = NativeFrameBuffer::new(460, 720);
        let mut fb_b = NativeFrameBuffer::new(460, 720);
        app.started_at = Instant::now() - Duration::from_millis(100);
        app.render(&mut fb_a);
        app.started_at = Instant::now() - Duration::from_millis(750);
        app.render(&mut fb_b);
        assert_ne!(
            fb_a.pixels, fb_b.pixels,
            "connected idle pulse must produce distinct frames across time"
        );

        // Connecting state also ticks smoothly at 30 FPS.
        app.toggle_connect();
        assert!(app.tick(), "disconnect transition must flush dirty repaint");
        app.apply_op(OP_CONNECT, 2, 1);
        assert_eq!(app.state_atom().tun_state, TUN_CONNECTING);
        assert!(app.tick(), "transient TUN_CONNECTING entry must flush dirty repaint");
        app.last_pulse_tick = Instant::now() - Duration::from_millis(40);
        assert!(
            app.tick(),
            "transient TUN_CONNECTING must tick smooth 30 FPS pulse"
        );
    }
}
