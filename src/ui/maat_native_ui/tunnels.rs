use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::udp_batch::csprng_fill;
use crate::client_support::{
    extract_json_bool, extract_json_str, l3_fault_banner_for_mode, DEFAULT_OPS_LOCAL_ADDR,
    OPS_LOCAL_HOSTNAME,
};
use crate::live_relay::{
    parse_relay_url, serve_socks5_wss_listener, serve_tcp_wss_forward_listener,
};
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
    let Ok(relay_ep) = parse_relay_url(&p.relay_url) else {
        return out;
    };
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

    // Start BlindOps loopback forwarder on 127.0.0.1:18100 + [::1]:18100
    // ONLY when the signed-in account has ops_vpn capability (least privilege).
    if p.ops_vpn {
        let ops_v4 =
            TcpListener::bind(DEFAULT_OPS_LOCAL_ADDR).or_else(|_| TcpListener::bind("127.0.0.1:0"));
        if let Ok(l4) = ops_v4 {
            if let Ok(b4) = l4.local_addr() {
                let port = b4.port();
                let stop_ops = Arc::new(AtomicBool::new(false));
                let s4 = Arc::clone(&stop_ops);
                let ep4 = relay_ep.clone();
                let p4 = pass.clone();
                let h4 = std::thread::spawn(move || {
                    let _ = serve_tcp_wss_forward_listener(
                        l4,
                        ep4,
                        p4,
                        "ops.blind.internal".to_owned(),
                        8100,
                        s4,
                    );
                });
                let mut handles = vec![h4];
                if let Ok(l6) = TcpListener::bind(format!("[::1]:{port}")) {
                    let s6 = Arc::clone(&stop_ops);
                    let h6 = std::thread::spawn(move || {
                        let _ = serve_tcp_wss_forward_listener(
                            l6,
                            relay_ep,
                            pass,
                            "ops.blind.internal".to_owned(),
                            8100,
                            s6,
                        );
                    });
                    handles.push(h6);
                }
                out.ops_url = Some(format!("http://{OPS_LOCAL_HOSTNAME}:{port}/"));
                out.ops_stop = Some(stop_ops);
                out.ops_threads = handles;
            }
        }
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

pub const BVPP_PING_MAGIC: [u8; 4] = *b"BVPP";
pub const BVPR_PONG_MAGIC: [u8; 4] = *b"BVPR";
pub const BVPP_PING_LEN: usize = 12;
pub const LOCAL_PROBE_TIMEOUT_MS: u64 = 350;

fn generate_probe_seed() -> u64 {
    let mut raw = [0u8; 8];
    if csprng_fill(&mut raw).is_ok() {
        return u64::from_le_bytes(raw);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x517c_c1b7_2722_0a95);
    nanos ^ (Instant::now().elapsed().as_nanos() as u64).wrapping_add(0x9e37_79b9_7f4a_7c15)
}

fn splitmix64_step(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn resolve_udp_endpoints(ep: &str) -> Vec<SocketAddr> {
    if let Ok(addr) = ep.parse::<SocketAddr>() {
        return vec![addr];
    }
    let Ok(iter) = ep.to_socket_addrs() else {
        return Vec::new();
    };
    let mut v6_out = Vec::new();
    let mut v4_out = Vec::new();
    for addr in iter {
        if addr.port() == 0 {
            continue;
        }
        if addr.is_ipv6() {
            if !v6_out.contains(&addr) && v6_out.len() < 2 {
                v6_out.push(addr);
            }
        } else if !v4_out.contains(&addr) && v4_out.len() < 2 {
            v4_out.push(addr);
        }
    }
    let mut out = Vec::with_capacity(v6_out.len() + v4_out.len());
    out.extend(v6_out);
    out.extend(v4_out);
    out
}

fn rtt_ms_from_elapsed(sent_at: Instant, recv_at: Instant) -> u32 {
    let us = recv_at.saturating_duration_since(sent_at).as_micros();
    let ms = ((us + 500) / 1000).max(1);
    u32::try_from(ms).unwrap_or(u32::MAX)
}

fn record_bvpr_reply(
    zones: &mut [NativeZone],
    targets: &mut [ProbeTarget],
    remaining: &mut usize,
    buf: &[u8],
    recv_at: Instant,
) {
    if buf.len() != BVPP_PING_LEN || buf[0..4] != BVPR_PONG_MAGIC {
        return;
    }
    let mut matched_zone: Option<(usize, Instant)> = None;
    for t in targets.iter_mut() {
        if !t.done && buf[4..12] == t.nonce {
            matched_zone = Some((t.zone_idx, t.sent_at));
            break;
        }
    }
    if let Some((zone_idx, sent_at)) = matched_zone {
        zones[zone_idx].ewma_ms = Some(rtt_ms_from_elapsed(sent_at, recv_at));
        for t in targets.iter_mut() {
            if !t.done && t.zone_idx == zone_idx {
                t.done = true;
                *remaining = remaining.saturating_sub(1);
            }
        }
    }
}

struct ProbeTarget {
    zone_idx: usize,
    addr: SocketAddr,
    nonce: [u8; 8],
    sent_at: Instant,
    done: bool,
}

/// Measures true client-side RTT in parallel across all healthy zones with a `udp_endpoint`
/// using the 12-byte stateless `BVPP`/`BVPR` UDP echo protocol, bounded by `timeout`.
/// Resolves FQDNs across both IPv6 (NAT64/DNS64) and IPv4 address families.
/// Zones that do not reply retain their server-reported `ewma_ms`.
pub(super) fn probe_zones_local_rtts(zones: &mut [NativeZone], timeout: Duration) {
    let seed = generate_probe_seed();
    let now = Instant::now();
    let mut targets = Vec::new();
    let mut need_v4 = false;
    let mut need_v6 = false;
    let mut target_seq = 0u64;

    for (zone_idx, z) in zones.iter().enumerate() {
        if !z.healthy {
            continue;
        }
        let Some(ep) = z.udp_endpoint.as_deref() else {
            continue;
        };
        let addrs = resolve_udp_endpoints(ep);
        if addrs.is_empty() {
            continue;
        }
        for addr in addrs {
            need_v4 |= addr.is_ipv4();
            need_v6 |= addr.is_ipv6();
            target_seq = target_seq.wrapping_add(1);
            let nonce = splitmix64_step(seed ^ target_seq).to_le_bytes();
            targets.push(ProbeTarget {
                zone_idx,
                addr,
                nonce,
                sent_at: now,
                done: false,
            });
        }
    }
    if targets.is_empty() {
        return;
    }

    let v4_sock = if need_v4 {
        UdpSocket::bind("0.0.0.0:0").ok()
    } else {
        None
    };
    let v6_sock = if need_v6 {
        UdpSocket::bind("[::]:0").ok()
    } else {
        None
    };

    let mut remaining = 0usize;
    let mut pkt = [0u8; BVPP_PING_LEN];
    pkt[0..4].copy_from_slice(&BVPP_PING_MAGIC);
    for t in &mut targets {
        let sock = if t.addr.is_ipv4() {
            v4_sock.as_ref()
        } else {
            v6_sock.as_ref()
        };
        let Some(s) = sock else {
            t.done = true;
            continue;
        };
        pkt[4..12].copy_from_slice(&t.nonce);
        t.sent_at = Instant::now();
        if s.send_to(&pkt, t.addr).is_ok() {
            remaining += 1;
        } else {
            t.done = true;
        }
    }
    if remaining == 0 {
        return;
    }

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 64];
    match (v4_sock, v6_sock) {
        (Some(sock), None) | (None, Some(sock)) => {
            while remaining > 0 {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                if sock
                    .set_read_timeout(Some(deadline.saturating_duration_since(now)))
                    .is_err()
                {
                    break;
                }
                match sock.recv_from(&mut buf) {
                    Ok((n, _)) => record_bvpr_reply(
                        zones,
                        &mut targets,
                        &mut remaining,
                        &buf[..n],
                        Instant::now(),
                    ),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        (Some(s4), Some(s6)) => {
            if s4.set_nonblocking(true).is_err() || s6.set_nonblocking(true).is_err() {
                return;
            }
            while remaining > 0 {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let mut got_any = false;
                for sock in [&s4, &s6] {
                    loop {
                        match sock.recv_from(&mut buf) {
                            Ok((n, _)) => {
                                got_any = true;
                                record_bvpr_reply(
                                    zones,
                                    &mut targets,
                                    &mut remaining,
                                    &buf[..n],
                                    Instant::now(),
                                );
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
                if remaining > 0 && !got_any {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    std::thread::sleep(rem.min(Duration::from_millis(2)));
                }
            }
        }
        (None, None) => {}
    }
}

impl NativeCockpitApp {
    /// Installs refreshed zones and auto-selects the lowest-RTT healthy PoP when
    /// disconnected and the user has not manually chosen a zone (`route_id == 0`).
    pub(super) fn apply_zones_update(&mut self, zones: Vec<NativeZone>) {
        if zones.is_empty() {
            return;
        }
        let prev_id = self.zones.get(self.zone_idx).map(|x| x.id.clone());
        let manual_picked = self.engine.atom().route_id != 0;
        let tunnel_busy =
            self.is_connected() || self.proxy_active || self.connecting_in_flight();
        self.zones = zones;
        if !manual_picked && !tunnel_busy {
            if let Some((best_idx, _)) = self
                .zones
                .iter()
                .enumerate()
                .filter(|(_, z)| z.healthy)
                .min_by_key(|(_, z)| z.ewma_ms.unwrap_or(u32::MAX))
            {
                self.zone_idx = best_idx;
                self.dirty = true;
                return;
            }
        }
        if let Some(pid) = prev_id {
            self.zone_idx = self
                .zones
                .iter()
                .position(|x| x.id == pid)
                .unwrap_or(0);
        } else if self.zone_idx >= self.zones.len() {
            self.zone_idx = 0;
        }
        self.dirty = true;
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

    pub(super) fn begin_connect_nonblocking(&mut self, notice: String) {
        self.tunnel_fault_banner = None;
        self.apply_op(OP_CONNECT, 2, (self.zone_idx as u16).saturating_add(1));
        if self.sync_tunnel_mode() {
            let ok = self.start_tunnels();
            self.finish_connect(ok);
            return;
        }
        // Live runtime: run the blocking L3 handshake / privileged route setup off the UI
        // thread so the event loop keeps painting smoothly (zero UI lag or beachball).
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
        self.proxy_active = false;
        self.tun_verified = false;
        self.tunnel_state = "connecting";
        self.status_notice = notice;
        self.status_is_err = false;
        self.dirty = true;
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
        if !self.is_disclosure_accepted() {
            self.disclosure_modal_open = true;
            self.location_picker_open = false;
            self.status_notice = "Review and accept VPN Privacy Disclosure to connect.".to_owned();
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
        self.begin_connect_nonblocking("Connecting...".to_owned());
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
