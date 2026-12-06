use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use crate::client_support::{
    extract_json_bool, extract_json_str, l3_fault_banner_for_mode,
};
use crate::live_relay::{parse_relay_url, serve_socks5_wss_listener};
use crate::state_atom::{OP_CONNECT, OP_DISCONNECT, TUN_CONNECTING};
use crate::vpn_l3_client::{L3TunProcessHandle, SystemProxyGuard};
use crate::vpn_l3_proto::KillSwitchMode;

use super::types::{NativeCockpitApp, NativeZone, TunnelBundle, TunnelParams};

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

/// Brings up SOCKS5 loopback, OS L3 TUN (or system proxy fallback) and BlindOps forwarders.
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
    if let Some(l3) = L3TunProcessHandle::try_spawn_with_mode_and_endpoint(
        &pass,
        p.kill_switch_mode,
        p.udp_endpoint.as_deref(),
    ) {
        out.l3_tun = Some(l3);
    } else {
        out.sys_proxy = SystemProxyGuard::enable(&out.socks_addr);
    }

    out.ok = true;
    out
}

fn extract_json_u32(obj: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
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
    let bytes = rest.as_bytes();
    let mut i = arr_start + 1;
    let mut in_str = false;
    let mut escaped = false;
    let mut depth: i32 = 0;
    let mut obj_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b']' if depth == 0 => break,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(start) = obj_start.take() {
                        let obj = &rest[start..=i];
                        if let Some(id) = extract_json_str(obj, "id") {
                            let label =
                                extract_json_str(obj, "label").unwrap_or_else(|| id.clone());
                            let wss = extract_json_str(obj, "relay_wss_url")
                                .filter(|s| s.starts_with("wss://") || s.starts_with("ws://"))
                                .unwrap_or_else(|| fallback_wss.to_owned());
                            let udp_endpoint = extract_json_str(obj, "udp_endpoint")
                                .filter(|s| !s.trim().is_empty());
                            let ewma_ms = extract_json_u32(obj, "ewma_ms");
                            let healthy = extract_json_bool(obj, "healthy").unwrap_or(true);
                            out.push(NativeZone {
                                id,
                                label,
                                relay_wss_url: wss,
                                udp_endpoint,
                                ewma_ms,
                                healthy,
                            });
                            if out.len() >= 16 {
                                break;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

impl NativeCockpitApp {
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

    /// Immediately disconnects (including canceling an in-flight async connect without blocking).
    pub fn disconnect(&mut self) {
        self.stop_tunnels_nonblocking();
        self.mark_disconnected();
        self.status_notice = "Disconnected.".to_owned();
        self.status_is_err = false;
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
            pass: self
                .blindpass
                .as_deref()
                .filter(|p| p.starts_with("bp1_"))
                .map(str::to_owned),
            relay_url: self.current_relay_wss(),
            udp_endpoint: self.current_zone_udp_endpoint(),
            socks_addr: self.socks_addr.clone(),
            kill_switch_mode: self.kill_switch_mode,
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
    pub(super) fn stop_tunnels(&mut self) {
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
    pub(super) fn stop_tunnels_nonblocking(&mut self) {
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

    pub(super) fn start_tunnels(&mut self) -> bool {
        self.stop_tunnels();
        if self.disable_tunnels_for_test {
            return true;
        }
        let bundle = launch_tunnels(self.tunnel_params());
        self.install_tunnel_bundle(bundle)
    }

    /// Clears connection state after an intentional disconnect.
    pub(super) fn mark_disconnected(&mut self) {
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
    pub(super) fn poll_connect_result(&mut self) {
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
                self.status_notice =
                    format!("Protected ({}) via {}", ks_note, self.current_zone_label());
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
}
