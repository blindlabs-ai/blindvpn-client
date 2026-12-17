#![forbid(unsafe_code)]

//! Maat Native Zero-Chromium BlindVPN Cockpit (`StateAtom64` + Live Tunnel + Async API).
//!
//! Drives the native OS window directly without Chromium, Electron, or WebView.
//! All network calls run on background threads via `std::sync::mpsc` so frame
//! rendering stays responsive at 60 FPS and closing the window exits cleanly.

mod actions;
mod consts;
mod render;
mod tunnels;
mod types;

pub use actions::{open_os_url, spawn_and_reap};
pub use consts::{
    DEFAULT_NATIVE_H, DEFAULT_NATIVE_W, INPUT_PLACEHOLDER, MAAT_FRAME_INTERVAL_MS,
    MAAT_IDLE_SLEEP_MS, MAAT_STATIC_OVERLAP_PROVEN_STATES, TITLEBAR_H,
};
pub use tunnels::parse_zones_json;
pub use types::{
    rects_overlap, LayoutRect, NativeCockpitApp, NativeEvent, NativeZone, WindowAction,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maat_native_canvas::NativeFrameBuffer;
    use crate::state_atom::{OP_CONNECT, TUN_CONNECTING};
    #[cfg(unix)]
    use crate::state_atom::TUN_DISCONNECTED;
    #[cfg(unix)]
    use crate::vpn_l3_client::L3TunProcessHandle;
    #[cfg(unix)]
    use crate::vpn_l3_proto::KillSwitchMode;
    #[cfg(unix)]
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn spawn_mock_bvpr_echo(
        sock: std::net::UdpSocket,
        delay_ms: u64,
    ) -> std::thread::JoinHandle<()> {
        use tunnels::{BVPP_PING_LEN, BVPP_PING_MAGIC, BVPR_PONG_MAGIC};
        std::thread::spawn(move || {
            let mut req = [0u8; 32];
            if let Ok((n, src)) = sock.recv_from(&mut req) {
                if n == BVPP_PING_LEN && req[0..4] == BVPP_PING_MAGIC {
                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    let mut rep = [0u8; BVPP_PING_LEN];
                    rep[0..4].copy_from_slice(&BVPR_PONG_MAGIC);
                    rep[4..12].copy_from_slice(&req[4..12]);
                    let _ = sock.send_to(&rep, src);
                }
            }
        })
    }

    fn mk_zone(id: &str, label: &str, udp: &str, ewma: u32, healthy: bool) -> NativeZone {
        NativeZone {
            id: id.to_owned(),
            label: label.to_owned(),
            relay_wss_url: "wss://blindvpn.io/vpn/api/relay".to_owned(),
            udp_endpoint: Some(udp.to_owned()),
            ewma_ms: Some(ewma),
            healthy,
        }
    }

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
        let mut fb_live =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app_off.render(&mut fb_live);

        tick_until_faulted(&mut app_off);
        assert!(
            !app_off.is_connected(),
            "unexpected L3 exit must drop connected to false"
        );
        assert_eq!(app_off.state_atom().tun_state, TUN_DISCONNECTED);
        assert_eq!(app_off.tunnel_state(), "faulted");
        assert_eq!(app_off.status_badge_text(), "FAULTED");
        assert_eq!(app_off.l3_unexpected_exit_count(), 1);
        assert!(app_off.raw_egress_exposed());
        let banner_off = app_off
            .tunnel_fault_banner()
            .expect("fault banner off")
            .to_owned();
        assert!(banner_off.contains("Kill-Switch Off"));
        assert!(banner_off.contains("raw ISP traffic is exposed"));

        let mut fb_fault_off =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app_off.render(&mut fb_fault_off);
        assert_ne!(
            fb_live.pixels, fb_fault_off.pixels,
            "faulted Danger-Model canvas must differ from live canvas"
        );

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
        let banner_std = app_std
            .tunnel_fault_banner()
            .expect("fault banner std")
            .to_owned();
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
        assert!(
            app.tick(),
            "transient TUN_CONNECTING entry must flush dirty repaint"
        );
        app.last_pulse_tick = Instant::now() - Duration::from_millis(40);
        assert!(
            app.tick(),
            "transient TUN_CONNECTING must tick smooth 60 FPS pulse"
        );
    }

    #[test]
    fn maat_layout_zero_overlap_all_states_and_location_picker_live_zones() {
        let live_json = r#"{"ok":true,"lb_source":"blindvpn-pop-lb","lb_strategy":"p2c_ewma","zones":[{"id":"us-east","label":"US East - Virginia (Live)","region":"US","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"203.0.113.10:443","l3_udp_ready":true,"egress_capabilities":{"tcp_ipv4":true,"tcp_ipv6":true,"udp_external":"verified"},"healthy":true,"backends_healthy":1,"backends_total":1,"inflight":0,"ewma_ms":5,"active_tunnels":0},{"id":"us-central","label":"US Central - Chicago (Live)","region":"US","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"198.51.100.10:443","l3_udp_ready":true,"egress_capabilities":{"tcp_ipv4":true,"tcp_ipv6":true,"udp_external":"verified"},"healthy":true,"backends_healthy":1,"backends_total":1,"inflight":0,"ewma_ms":24,"active_tunnels":0}]}"#;
        let parsed = parse_zones_json(live_json, "wss://blindvpn.lol/vpn/api/relay");
        assert_eq!(parsed.len(), 2, "nested egress_capabilities must not truncate zones");
        assert_eq!(parsed[0].id, "us-east");
        assert_eq!(parsed[0].udp_endpoint.as_deref(), Some("203.0.113.10:443"));
        assert_eq!(parsed[0].ewma_ms, Some(5));
        assert!(parsed[0].healthy);
        assert_eq!(parsed[1].id, "us-central");
        assert_eq!(parsed[1].udp_endpoint.as_deref(), Some("198.51.100.10:443"));
        assert_eq!(parsed[1].ewma_ms, Some(24));
        assert!(parsed[1].healthy);

        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));

        // 1. Signed-out state: zero overlaps
        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app.zones = parsed.clone();
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("signed-out layout must have zero overlaps");

        // 2. Signed-in Ops user + Connected + Update Banner (worst-case height): zero overlaps!
        app.set_test_account("bp1_test_native_pass", "****-****-****-OPS0", 365, true);
        app.toggle_connect();
        app.set_test_tun_verified(true);
        app.update_available = true;
        app.status_notice = "Protected (TUN) via US East - Virginia (Live)".to_owned();
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("connected Ops + update banner must have zero overlaps with Quit footer");
        assert!(app.wants_continuous_animation());

        // 3. Click LOCATION card -> opens tasteful Location Picker sheet
        app.accept_disclosure();
        let zc = app.hits.zone;
        app.handle_event(NativeEvent::MouseDown {
            x: zc.0 + zc.2 / 2,
            y: zc.1 + zc.3 / 2,
        });
        assert!(app.is_location_picker_open());
        let mut fb_modal =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app.render(&mut fb_modal);
        app.validate_layout_invariants()
            .expect("open location picker sheet must have zero overlaps");
        assert_ne!(fb.pixels, fb_modal.pixels);
        assert_eq!(app.hits.zone_rows.len(), 2);

        // 4. Click Chicago row -> selects us-central (162.212.156.93:443) and closes sheet
        let chi = app.hits.zone_rows[1];
        app.handle_event(NativeEvent::MouseDown {
            x: chi.0 + chi.2 / 2,
            y: chi.1 + chi.3 / 2,
        });
        assert!(!app.is_location_picker_open());
        assert_eq!(app.current_zone_label(), "US Central - Chicago (Live)");
        assert_eq!(
            app.current_zone_udp_endpoint().as_deref(),
            Some("198.51.100.10:443")
        );
    }

    #[test]
    fn probe_zones_local_rtts_measures_bvpr_echo_rejects_bad_nonce_and_falls_back_bounded() {
        use std::net::UdpSocket;
        use tunnels::{probe_zones_local_rtts, BVPP_PING_LEN, BVPP_PING_MAGIC, BVPR_PONG_MAGIC};

        let s_slow = UdpSocket::bind("127.0.0.1:0").expect("bind slow mock pop");
        let slow_addr = s_slow.local_addr().expect("slow addr");
        let s_fast = UdpSocket::bind("127.0.0.1:0").expect("bind fast mock pop");
        let fast_addr = s_fast.local_addr().expect("fast addr");
        let s_bad = UdpSocket::bind("127.0.0.1:0").expect("bind bad mock pop");
        let bad_addr = s_bad.local_addr().expect("bad addr");

        let _ = s_slow.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = s_fast.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = s_bad.set_read_timeout(Some(Duration::from_millis(500)));

        let h_slow = spawn_mock_bvpr_echo(s_slow, 55);
        let h_fast = spawn_mock_bvpr_echo(s_fast, 0);
        let h_bad = std::thread::spawn(move || {
            let mut req = [0u8; 32];
            if let Ok((n, src)) = s_bad.recv_from(&mut req) {
                if n == BVPP_PING_LEN && req[0..4] == BVPP_PING_MAGIC {
                    let mut bad_magic = [0u8; BVPP_PING_LEN];
                    bad_magic[0..4].copy_from_slice(b"BVXX");
                    bad_magic[4..12].copy_from_slice(&req[4..12]);
                    let _ = s_bad.send_to(&bad_magic, src);

                    let mut bad_nonce = [0u8; BVPP_PING_LEN];
                    bad_nonce[0..4].copy_from_slice(&BVPR_PONG_MAGIC);
                    bad_nonce[4..12].copy_from_slice(&req[4..12]);
                    bad_nonce[4] ^= 0xFF;
                    let _ = s_bad.send_to(&bad_nonce, src);
                }
            }
        });

        let mut zones = vec![
            mk_zone("us-east", "US East - Virginia (Live)", &slow_addr.to_string(), 4, true),
            mk_zone("eu-central", "EU Central - Frankfurt (Live)", &fast_addr.to_string(), 135, true),
            mk_zone("ap-south", "AP South - Singapore (Live)", &bad_addr.to_string(), 210, true),
            mk_zone("sa-east", "SA East - Sao Paulo", "127.0.0.1:1", 2, false),
        ];

        let t0 = Instant::now();
        probe_zones_local_rtts(&mut zones, Duration::from_millis(220));
        let elapsed = t0.elapsed();

        let _ = h_slow.join();
        let _ = h_fast.join();
        let _ = h_bad.join();

        assert!(
            elapsed <= Duration::from_millis(400),
            "parallel probe wall time {elapsed:?} exceeded 400 ms bound"
        );
        assert!(
            zones[0].ewma_ms.unwrap_or(0) >= 40,
            "slow responder must override Virginia LB bias (got {:?})",
            zones[0].ewma_ms
        );
        assert!(
            zones[1].ewma_ms.unwrap_or(999) <= 30,
            "fast local responder must measure low RTT (got {:?})",
            zones[1].ewma_ms
        );
        assert_eq!(
            zones[2].ewma_ms,
            Some(210),
            "spoofed magic/nonce must be rejected with server ewma_ms fallback"
        );
        assert_eq!(
            zones[3].ewma_ms,
            Some(2),
            "unhealthy zone must not be probed"
        );
    }

    #[test]
    fn auto_selects_lowest_rtt_healthy_pop_unless_manual_or_connected() {
        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        let probed = vec![
            mk_zone("us-east", "US East - Virginia (Live)", "203.0.113.10:443", 62, true),
            mk_zone("sa-east", "SA East - Sao Paulo", "203.0.113.20:443", 2, false),
            mk_zone("eu-central", "EU Central - Frankfurt (Live)", "198.51.100.30:443", 9, true),
        ];

        app.apply_zones_update(probed.clone());
        assert_eq!(
            app.current_zone_label(),
            "EU Central - Frankfurt (Live)",
            "disconnected app without manual pick must auto-select lowest-RTT healthy PoP"
        );
        assert_eq!(app.current_zone_ewma_ms(), Some(9));

        // Counterfactual 1: manual pick via location picker sets route_id != 0 and locks choice.
        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app.render(&mut fb);
        app.accept_disclosure();
        let zc = app.hits.zone;
        app.handle_event(NativeEvent::MouseDown {
            x: zc.0 + zc.2 / 2,
            y: zc.1 + zc.3 / 2,
        });
        app.render(&mut fb);
        let us_row = app.hits.zone_rows[0];
        app.handle_event(NativeEvent::MouseDown {
            x: us_row.0 + us_row.2 / 2,
            y: us_row.1 + us_row.3 / 2,
        });
        assert_eq!(app.current_zone_label(), "US East - Virginia (Live)");
        assert_ne!(app.state_atom().route_id, 0);

        app.apply_zones_update(probed.clone());
        assert_eq!(
            app.current_zone_label(),
            "US East - Virginia (Live)",
            "manual PoP choice must never be overridden by auto-nearest selection"
        );

        // Counterfactual 2: active tunnel (even without manual route_id) must not switch mid-tunnel.
        let mut connected_app =
            NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        connected_app.set_test_account("bp1_test_native_pass", "****-****-****-9999", 365, false);
        connected_app.toggle_connect();
        connected_app.set_test_tun_verified(true);
        assert!(connected_app.is_connected());
        connected_app.apply_zones_update(probed);
        assert_eq!(
            connected_app.current_zone_label(),
            "US East - Virginia (Live)",
            "connected tunnel must preserve active zone"
        );
    }

    #[test]
    fn spawn_fetch_zones_e2e_probes_local_rtt_and_auto_selects_nearest_off_ui_thread() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, UdpSocket};

        let s_us = UdpSocket::bind("127.0.0.1:0").expect("bind us mock");
        let us_addr = s_us.local_addr().expect("us addr");
        let s_eu = UdpSocket::bind("127.0.0.1:0").expect("bind eu mock");
        let eu_addr = s_eu.local_addr().expect("eu addr");
        let _ = s_us.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = s_eu.set_read_timeout(Some(Duration::from_secs(2)));

        let h_us = spawn_mock_bvpr_echo(s_us, 60);
        let h_eu = spawn_mock_bvpr_echo(s_eu, 0);

        let body = format!(
            r#"{{"ok":true,"zones":[{{"id":"us-east","label":"US East - Virginia (Live)","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"{us_addr}","healthy":true,"ewma_ms":4}},{{"id":"eu-central","label":"EU Central - Frankfurt (Live)","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"{eu_addr}","healthy":true,"ewma_ms":140}}]}}"#
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind http mock");
        let http_addr = listener.local_addr().expect("http addr");
        let h_http = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let mut app = NativeCockpitApp::new(Some(format!("http://{http_addr}")), None, false);
        app.spawn_fetch_zones();
        for _ in 0..200 {
            app.tick();
            if app.zones().len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let _ = h_http.join();
        let _ = h_us.join();
        let _ = h_eu.join();

        assert_eq!(app.zones().len(), 2);
        assert_eq!(app.current_zone_label(), "EU Central - Frankfurt (Live)");
        assert!(
            app.current_zone_ewma_ms().unwrap_or(999) <= 30,
            "expected local Frankfurt RTT <= 30 ms, got {:?}",
            app.current_zone_ewma_ms()
        );
        assert!(
            app.zones()[0].ewma_ms.unwrap_or(0) >= 45,
            "expected local Virginia RTT >= 45 ms, got {:?}",
            app.zones()[0].ewma_ms
        );
    }

    fn assert_footer_buttons_clean(app: &NativeCockpitApp) {
        let rects = [
            ("support", app.support_button_rect()),
            ("updates", app.updates_button_rect()),
            ("refer", app.refer_button_rect()),
            ("quit", app.quit_button_rect()),
        ];
        let footer_bar = app
            .last_layout_rects()
            .iter()
            .find(|r| r.name == "footer_bar")
            .expect("footer_bar layout rect must exist")
            .rect;
        for (name, r) in rects {
            assert!(r.2 > 0 && r.3 > 0, "{name} rect must be non-empty: {r:?}");
            assert!(
                r.0 >= footer_bar.0
                    && r.1 >= footer_bar.1
                    && r.0 + r.2 <= footer_bar.0 + footer_bar.2
                    && r.1 + r.3 <= footer_bar.1 + footer_bar.3,
                "{name} rect {r:?} escapes footer_bar {footer_bar:?}"
            );
        }
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                assert!(
                    !rects_overlap(rects[i].1, rects[j].1),
                    "{} {:?} overlaps {} {:?}",
                    rects[i].0,
                    rects[i].1,
                    rects[j].0,
                    rects[j].1
                );
            }
        }
    }

    fn click_rect_center(app: &mut NativeCockpitApp, rect: (i32, i32, i32, i32)) {
        app.handle_event(NativeEvent::MouseDown {
            x: rect.0 + rect.2 / 2,
            y: rect.1 + rect.3 / 2,
        });
    }

    fn wait_for_opened_url_count(app: &mut NativeCockpitApp, want: usize) -> String {
        for _ in 0..250 {
            app.tick();
            if app.opened_urls().len() >= want {
                return app.last_opened_url().unwrap_or_default().to_owned();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "timed out waiting for opened_urls len >= {want}, got {:?}",
            app.opened_urls()
        );
    }

    #[test]
    fn maat_footer_growth_buttons_zero_overlap_including_faulted_and_min_resize() {
        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app.set_disable_tunnels_for_test(true);

        // 1. Signed-out default 460x760
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("signed-out 460x760 layout valid");
        assert_footer_buttons_clean(&app);

        // 2. Signed-in Ops + Connected + Update Banner
        app.set_test_account("bp1_test_native_pass", "****-****-****-OPS0", 365, true);
        app.toggle_connect();
        app.set_test_tun_verified(true);
        app.update_available = true;
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("ops + update banner layout valid");
        assert_footer_buttons_clean(&app);

        // 3. Faulted + Update Banner (worst-case top banners)
        #[cfg(unix)]
        {
            app.attach_l3_tun_for_test(spawn_exited_tun_handle_for_test());
            tick_until_faulted(&mut app);
            app.render(&mut fb);
            app.validate_layout_invariants()
                .expect("faulted + update banner layout valid");
            assert_footer_buttons_clean(&app);
        }

        // 4. Narrow viewport 360x760 (verifies 320px inner footer buttons never overlap/clip)
        app.handle_event(NativeEvent::Resize { w: 360, h: 760 });
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("narrow resize 360x760 layout valid");
        assert_footer_buttons_clean(&app);
    }

    #[test]
    fn footer_growth_signed_out_public_and_signed_in_nonblocking_sso_handoff() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock api");
        let addr = listener.local_addr().expect("mock api addr");
        let api_base = format!("http://{addr}");
        let captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = raw.lines().next().unwrap_or("").to_owned();
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
                captured_srv
                    .lock()
                    .expect("lock")
                    .push((first_line.clone(), body_part.clone()));
                std::thread::sleep(Duration::from_millis(150));

                let json = if first_line.contains("/vpn/api/sso/handoff")
                    && body_part.contains("chat_support")
                {
                    r#"{"ok":true,"url":"https://blindlabs.ai/chat/?sso=v1.9999999999.0123456789abcdef.chat_support.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#
                } else if first_line.contains("/vpn/api/sso/handoff")
                    && body_part.contains("social_vpn")
                {
                    r#"{"ok":true,"url":"https://blindlabs.ai/social/?sso=v1.9999999999.0123456789abcdef.social_vpn.abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}"#
                } else if first_line.contains("/vpn/api/sso/handoff")
                    && body_part.contains("earn_partner")
                {
                    r#"{"ok":true,"url":"https://blindvpn.io/earn?sso=v1.9999999999.0123456789abcdef.earn_partner.fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}"#
                } else {
                    r#"{"ok":false}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        let mut app = NativeCockpitApp::new(Some(api_base.clone()), None, false);
        app.set_disable_tunnels_for_test(true);
        app.render(&mut fb);

        // Signed-out: opens public URLs immediately with zero network wait.
        let r_sup = app.support_button_rect();
        click_rect_center(&mut app, r_sup);
        let signed_out_support = app.last_opened_url().expect("signed-out support").to_owned();
        assert_eq!(signed_out_support, "https://blindlabs.ai/chat/");

        let r_upd = app.updates_button_rect();
        click_rect_center(&mut app, r_upd);
        let signed_out_updates = app.last_opened_url().expect("signed-out updates").to_owned();
        assert_eq!(signed_out_updates, "https://blindlabs.ai/social/");

        let t_out = Instant::now();
        let r_ref = app.refer_button_rect();
        click_rect_center(&mut app, r_ref);
        assert!(t_out.elapsed() < Duration::from_millis(5));
        let signed_out_earn = app.last_opened_url().expect("signed-out earn").to_owned();
        assert_eq!(signed_out_earn, "https://blindvpn.io/earn");

        // Signed-in: must return immediately (< 35ms despite 150ms server delay) and hand off SSO URL.
        app.set_test_account("bp1_test_native_pass", "****-****-****-1234", 30, false);
        app.render(&mut fb);

        let t0 = Instant::now();
        let r_sup = app.support_button_rect();
        click_rect_center(&mut app, r_sup);
        assert!(
            t0.elapsed() < Duration::from_millis(35),
            "Support click blocked UI thread for {:?}",
            t0.elapsed()
        );
        let sso_support = wait_for_opened_url_count(&mut app, 4);
        assert!(sso_support.starts_with("https://blindlabs.ai/chat/?sso=v1."));
        assert!(!sso_support.contains("bp1_"));
        assert_ne!(sso_support, signed_out_support);

        let t1 = Instant::now();
        let r_upd = app.updates_button_rect();
        click_rect_center(&mut app, r_upd);
        assert!(
            t1.elapsed() < Duration::from_millis(35),
            "Updates click blocked UI thread for {:?}",
            t1.elapsed()
        );
        let sso_updates = wait_for_opened_url_count(&mut app, 5);
        assert!(sso_updates.starts_with("https://blindlabs.ai/social/?sso=v1."));
        assert!(!sso_updates.contains("bp1_"));
        assert_ne!(sso_updates, signed_out_updates);

        let t2 = Instant::now();
        let r_ref = app.refer_button_rect();
        click_rect_center(&mut app, r_ref);
        assert!(
            t2.elapsed() < Duration::from_millis(35),
            "Earn 30% click blocked UI thread for {:?}",
            t2.elapsed()
        );
        let sso_earn = wait_for_opened_url_count(&mut app, 6);
        assert!(sso_earn.starts_with("https://blindvpn.io/earn?sso=v1."));
        assert!(sso_earn.contains(".earn_partner."));
        assert!(!sso_earn.contains("bp1_"));
        assert_ne!(sso_earn, signed_out_earn);

        let _ = srv.join();
        let reqs = captured.lock().expect("reqs");
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].0.starts_with("POST /vpn/api/sso/handoff"));
        assert!(reqs[0].1.contains("\"target\":\"chat_support\""));
        assert!(reqs[0].1.contains("\"pass\":\"bp1_test_native_pass\""));
        assert!(reqs[1].0.starts_with("POST /vpn/api/sso/handoff"));
        assert!(reqs[1].1.contains("\"target\":\"social_vpn\""));
        assert!(reqs[2].0.starts_with("POST /vpn/api/sso/handoff"));
        assert!(reqs[2].1.contains("\"target\":\"earn_partner\""));
        assert!(reqs[2].1.contains("\"pass\":\"bp1_test_native_pass\""));
    }

    #[test]
    fn footer_growth_sso_error_and_open_redirect_fall_back_closed() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fail-closed mock");
        let addr = listener.local_addr().expect("addr");
        let srv = std::thread::spawn(move || {
            let responses = [
                ("500 Internal Server Error", r#"{"ok":false,"error":"down"}"#),
                (
                    "200 OK",
                    r#"{"ok":true,"url":"https://evil.com/phish?sso=v1.1.2.3.4"}"#,
                ),
                (
                    "200 OK",
                    r#"{"ok":true,"url":"https://blindlabs.ai/chat/?sso=bp1_leaked_token"}"#,
                ),
                (
                    "200 OK",
                    r#"{"ok":true,"url":"https://evil.com/earn?sso=v1.1.2.3.4"}"#,
                ),
                (
                    "200 OK",
                    r#"{"ok":true,"url":"https://blindvpn.lol/earn-phish?sso=v1.1.2.3.4"}"#,
                ),
                (
                    "200 OK",
                    r#"{"ok":true,"url":"https://blindvpn.lol/earn?sso=bp1_leaked_token"}"#,
                ),
            ];
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        let mut app = NativeCockpitApp::new(Some(format!("http://{addr}")), None, false);
        app.set_disable_tunnels_for_test(true);
        app.set_test_account("bp1_test_native_pass", "****-****-****-1234", 30, false);
        app.render(&mut fb);

        // 1. 500 error -> public Support fallback
        let r_sup = app.support_button_rect();
        click_rect_center(&mut app, r_sup);
        let u1 = wait_for_opened_url_count(&mut app, 1);
        assert_eq!(u1, "https://blindlabs.ai/chat/");

        // 2. Open redirect evil.com -> rejected, public Updates fallback
        let r_upd = app.updates_button_rect();
        click_rect_center(&mut app, r_upd);
        let u2 = wait_for_opened_url_count(&mut app, 2);
        assert_eq!(u2, "https://blindlabs.ai/social/");
        assert_ne!(u2, "https://evil.com/phish?sso=v1.1.2.3.4");

        // 3. URL containing raw bp1_ -> rejected, public Support fallback
        click_rect_center(&mut app, r_sup);
        let u3 = wait_for_opened_url_count(&mut app, 3);
        assert_eq!(u3, "https://blindlabs.ai/chat/");
        assert!(!u3.contains("bp1_"));

        // 4..6. Earn 30%: evil.com redirect, path-prefix spoof, and raw bp1_ -> fall back closed
        let r_ref = app.refer_button_rect();
        for (i, bad) in [
            "https://evil.com/earn?sso=v1.1.2.3.4",
            "https://blindvpn.lol/earn-phish?sso=v1.1.2.3.4",
            "https://blindvpn.lol/earn?sso=bp1_leaked_token",
        ]
        .into_iter()
        .enumerate()
        {
            click_rect_center(&mut app, r_ref);
            let got = wait_for_opened_url_count(&mut app, 4 + i);
            assert_eq!(got, "https://blindvpn.io/earn");
            assert_ne!(got, bad);
            assert!(!got.contains("bp1_"));
        }

        assert!(actions::is_valid_sso_handoff_url("https://blindvpn.io/earn"));
        assert!(actions::is_valid_sso_handoff_url("https://blindvpn.io/earn?sso=v1.9.a.earn_partner.sig"));
        assert!(actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn"));
        assert!(actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn?sso=v1.9.a.earn_partner.sig"));
        assert!(actions::is_valid_sso_handoff_url("https://blindlabs.ai/vpn/earn"));
        assert!(actions::is_valid_sso_handoff_url("https://blindlabs.ai/vpn/earn?sso=v1.9.a.earn_partner.sig"));
        assert!(!actions::is_valid_sso_handoff_url("https://blindlabs.ai/vpn/earn-phish"));
        assert!(!actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn.evil?sso=1"));
        assert!(!actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn?sso=v1 bad"));
        assert!(!actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn?sso=v1\n"));
        assert!(!actions::is_valid_sso_handoff_url("https://evil.com/earn?sso=v1.1.2.3.4"));
        assert!(!actions::is_valid_sso_handoff_url("https://blindvpn.lol/earn?sso=bp1_leak"));

        let _ = srv.join();
    }

    #[test]
    fn periodic_update_poll_fires_after_interval_without_restart() {
        let ready = NativeCockpitApp::should_poll_update_check(
            true,
            false,
            std::time::Duration::from_secs(120),
        );
        let too_soon = NativeCockpitApp::should_poll_update_check(
            true,
            false,
            std::time::Duration::from_secs(119),
        );
        let already_flagged = NativeCockpitApp::should_poll_update_check(
            true,
            true,
            std::time::Duration::from_secs(300),
        );
        let offline_test = NativeCockpitApp::should_poll_update_check(
            false,
            false,
            std::time::Duration::from_secs(300),
        );
        assert!(ready);
        assert_ne!(ready, too_soon);
        assert!(!already_flagged);
        assert!(!offline_test);
    }

    #[test]
    fn blindlabs_four_color_signal_grammar_separates_update_amber_ops_cyan_from_protected_emerald()
    {
        use render::{C_AMBER, C_BG, C_CARD, C_CYAN, C_ELEV, C_EMERALD, C_MUTED, C_RED, C_TEXT};

        // 1. Exact BlindLabs Obsidian Canvas + 4-Color Signal constants
        assert_eq!(C_BG, 0x000B_1018);
        assert_eq!(C_CARD, 0x0011_1824);
        assert_eq!(C_ELEV, 0x0016_1F2E);
        assert_eq!(C_MUTED, 0x008B_97A8);
        assert_eq!(C_TEXT, 0x00E8_EDF4);
        assert_eq!(C_EMERALD, 0x0010_B981);
        assert_eq!(C_AMBER, 0x00F5_9E0B);
        assert_eq!(C_RED, 0x00EF_4444);
        assert_eq!(C_CYAN, 0x0038_BDF8);

        // 2. Pairwise distinct semantic signals
        let signals = [C_EMERALD, C_AMBER, C_RED, C_CYAN];
        for i in 0..signals.len() {
            for j in (i + 1)..signals.len() {
                assert_ne!(signals[i], signals[j]);
            }
        }

        // 3. Render Connected Ops + Update Ready frame at 460x760 and sample pixels
        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app.set_disable_tunnels_for_test(true);
        app.set_test_account("bp1_test_native_pass", "****-****-****-OPS0", 365, true);
        app.toggle_connect();
        app.set_test_tun_verified(true);
        app.update_available = true;
        app.render(&mut fb);
        app.validate_layout_invariants()
            .expect("connected ops + update banner layout valid");

        let find_rect = |name: &str| {
            app.last_layout_rects()
                .iter()
                .find(|r| r.name == name)
                .unwrap_or_else(|| panic!("missing layout rect {name}"))
                .rect
        };
        let sample_px = |x: i32, y: i32| -> u32 {
            let s = fb.scale as i32;
            let px = (x * s) as usize;
            let py = (y * s) as usize;
            fb.pixels[py * (fb.width as usize) + px]
        };
        let rgb = |c: u32| -> (u32, u32, u32) { ((c >> 16) & 0xFF, (c >> 8) & 0xFF, c & 0xFF) };

        let ub = find_rect("update_banner");
        let orb = find_rect("orb");
        let ops = find_rect("ops_btn");

        let update_banner_pixel = sample_px(ub.0 + 18, ub.1 + 21);
        let update_btn_pixel = sample_px(ub.0 + ub.2 - 14, ub.1 + 14);
        let orb_pixel = sample_px(orb.0 + orb.2 / 2, orb.1 + 2);
        let ops_pixel = sample_px(ops.0 + 14, ops.1 + 10);

        assert_ne!(update_banner_pixel, orb_pixel);
        assert_ne!(update_btn_pixel, orb_pixel);
        assert_ne!(ops_pixel, orb_pixel);
        assert_ne!(ops_pixel, update_banner_pixel);

        let (ur, ug, ub_ch) = rgb(update_banner_pixel);
        assert!(ur > ug && ug > ub_ch, "update dot must be amber: {update_banner_pixel:#08x}");
        let (or, og, ob_ch) = rgb(orb_pixel);
        assert!(og > or && og > ob_ch, "protected orb ring must be emerald: {orb_pixel:#08x}");
        let (cr, cg, cb) = rgb(ops_pixel);
        assert!(cb > cg && cg > cr, "ops console button must be calm cyan-tinted: {ops_pixel:#08x}");
    }

    #[test]
    fn account_number_only_earn_partner_sso_and_0600_session_persistence() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind acct sso mock");
        let addr = listener.local_addr().expect("addr");
        let captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_srv = Arc::clone(&captured);
        let srv = std::thread::spawn(move || {
            for idx in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or("").to_owned();
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
                cap_srv.lock().expect("cap").push((first_line.clone(), body));
                let resp_body = match idx {
                    0 => r#"{"ok":true,"account_number":"1234-5678-9012-3456","masked_last4":"3456","masked_account":"****-****-****-3456","active":false}"#,
                    _ => r#"{"ok":true,"url":"https://blindvpn.io/earn?sso=v1.1890000120.aabbccddeeff0011.earn_partner.deadbeefcafebabe","target":"earn_partner"}"#,
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = std::env::temp_dir().join(format!("bvpn-maat-acct-sso-{nonce}"));
        let settings_path = tmp_dir.join("settings.json");

        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        let mut app = NativeCockpitApp::new(Some(format!("http://{addr}")), None, false);
        app.set_disable_tunnels_for_test(true);
        app.set_settings_path_for_test(&settings_path);
        app.render(&mut fb);

        // 1. Create unpaid 16-digit account -> persisted in 0o600 account_session.json
        let r_create = app.hits.create_acct;
        click_rect_center(&mut app, r_create);
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.account_masked.is_empty() && Instant::now() < deadline {
            app.tick();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(app.account_masked, "****-****-****-3456");
        assert_eq!(app.account_number.as_deref(), Some("1234-5678-9012-3456"));
        assert!(app.blindpass.is_none());

        let sess_path = tmp_dir.join("account_session.json");
        assert!(sess_path.exists(), "account_session.json must be persisted");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sess_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Unpaid account clicking Support / Updates stays on public URL (does NOT hit SSO with account_number)
        app.render(&mut fb);
        let r_sup = app.support_button_rect();
        click_rect_center(&mut app, r_sup);
        assert_eq!(wait_for_opened_url_count(&mut app, 1), "https://blindlabs.ai/chat/");
        let r_upd = app.updates_button_rect();
        click_rect_center(&mut app, r_upd);
        assert_eq!(wait_for_opened_url_count(&mut app, 2), "https://blindlabs.ai/social/");

        // 3. Clicking Earn 30% sends account_number + earn_partner and opens signed ?sso= URL
        let r_ref = app.refer_button_rect();
        click_rect_center(&mut app, r_ref);
        let sso_url = wait_for_opened_url_count(&mut app, 3);
        assert!(sso_url.starts_with("https://blindvpn.io/earn?sso=v1."));
        assert!(sso_url.contains(".earn_partner."));
        assert!(!sso_url.contains("1234-5678"));
        assert!(!sso_url.contains("1234567890123456"));
        assert!(!sso_url.contains("bp1_"));

        // 4. Reload fresh app from disk -> restores account_number and still opens Earn 30% SSO
        drop(app);
        let mut reloaded = NativeCockpitApp::new(Some(format!("http://{addr}")), None, false);
        reloaded.set_disable_tunnels_for_test(true);
        reloaded.set_settings_path_for_test(&settings_path);
        assert_eq!(
            reloaded.account_number.as_deref(),
            Some("1234-5678-9012-3456")
        );
        assert_eq!(reloaded.account_masked, "****-****-****-3456");
        reloaded.render(&mut fb);
        let r_ref2 = reloaded.refer_button_rect();
        click_rect_center(&mut reloaded, r_ref2);
        let sso_url2 = wait_for_opened_url_count(&mut reloaded, 1);
        assert!(sso_url2.starts_with("https://blindvpn.io/earn?sso=v1."));

        // 5. Sign out clears account_number and deletes account_session.json
        reloaded.render(&mut fb);
        let r_out = reloaded.hits.sign_out;
        click_rect_center(&mut reloaded, r_out);
        assert!(reloaded.account_number.is_none());
        assert!(reloaded.account_masked.is_empty());
        assert!(!sess_path.exists(), "sign-out must delete account_session.json");

        let _ = srv.join();
        let reqs = captured.lock().expect("reqs");
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].0.starts_with("POST /vpn/api/account/create"));
        assert!(reqs[1].0.starts_with("POST /vpn/api/sso/handoff"));
        assert!(reqs[1].1.contains("\"account_number\":\"1234-5678-9012-3456\""));
        assert!(reqs[1].1.contains("\"target\":\"earn_partner\""));
        assert!(reqs[2].0.starts_with("POST /vpn/api/sso/handoff"));
        assert!(reqs[2].1.contains("\"account_number\":\"1234-5678-9012-3456\""));
        assert!(reqs[2].1.contains("\"target\":\"earn_partner\""));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn disclosure_modal_blocks_connect_until_accept_and_persists_consent_across_restart() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "bvpn_disclosure_modal_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let settings_path = tmp_dir.join("settings.json");

        let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        app.set_disable_tunnels_for_test(true);
        app.set_settings_path_for_test(&settings_path);
        // Simulate a signed-in user who has NOT yet consented to VPN Privacy Disclosure.
        app.blindpass = Some("bp1_disclosure_test_pass".to_owned());
        app.account_masked = "****-****-****-5454".to_owned();
        app.account_active = true;
        app.days_remaining = 365;

        let mut fb =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app.render(&mut fb);
        assert!(!app.is_disclosure_accepted());
        assert!(!app.is_disclosure_modal_open());

        // 1. Clicking Connect orb opens the blocking VPN Privacy Disclosure modal (does not connect).
        let orb = app.orb_button_rect();
        click_rect_center(&mut app, orb);
        assert!(app.is_disclosure_modal_open());
        assert!(!app.is_disclosure_accepted());
        assert!(!app.is_connected());
        assert!(!app.is_proxy_only());

        let mut fb_modal =
            NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
        app.render(&mut fb_modal);
        app.validate_layout_invariants()
            .expect("disclosure modal layout must have zero overlap");
        assert_ne!(
            fb.pixels, fb_modal.pixels,
            "disclosure modal frame must visually differ from base cockpit"
        );
        let (accept_r, decline_r) = app.disclosure_button_rects();
        assert!(accept_r.2 > 0 && accept_r.3 > 0);
        assert!(decline_r.2 > 0 && decline_r.3 > 0);

        // 2. Clicking Decline closes modal, keeps consent false, stays disconnected.
        click_rect_center(&mut app, decline_r);
        assert!(!app.is_disclosure_modal_open());
        assert!(!app.is_disclosure_accepted());
        assert!(!app.is_connected());
        assert!(!app.is_proxy_only());

        // 3. Clicking Connect again opens modal; clicking Accept & Continue consents, persists, and connects!
        app.render(&mut fb);
        let orb2 = app.orb_button_rect();
        click_rect_center(&mut app, orb2);
        assert!(app.is_disclosure_modal_open());
        app.render(&mut fb_modal);
        let (accept_r2, _) = app.disclosure_button_rects();
        click_rect_center(&mut app, accept_r2);
        assert!(!app.is_disclosure_modal_open());
        assert!(app.is_disclosure_accepted());
        assert_eq!(app.state_atom().tun_state, TUN_CONNECTING);
        assert!(app.is_proxy_only());

        // 4. Restarting NativeCockpitApp from persisted settings remembers disclosure consent.
        let mut reloaded =
            NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
        assert!(!reloaded.is_disclosure_accepted());
        reloaded.set_settings_path_for_test(&settings_path);
        assert!(reloaded.is_disclosure_accepted());
        assert_ne!(reloaded.state_atom().flags, 0);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
