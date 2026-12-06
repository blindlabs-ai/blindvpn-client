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
    use crate::state_atom::{OP_CONNECT, TUN_CONNECTING, TUN_DISCONNECTED};
    use crate::vpn_l3_client::L3TunProcessHandle;
    use crate::vpn_l3_proto::KillSwitchMode;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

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
        let live_json = r#"{"ok":true,"lb_source":"blindvpn-pop-lb","lb_strategy":"p2c_ewma","zones":[{"id":"us-east","label":"US East - Virginia (Live)","region":"US","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"159.195.19.171:443","l3_udp_ready":true,"egress_capabilities":{"tcp_ipv4":true,"tcp_ipv6":true,"udp_external":"verified"},"healthy":true,"backends_healthy":1,"backends_total":1,"inflight":0,"ewma_ms":5,"active_tunnels":0},{"id":"us-central","label":"US Central - Chicago (Live)","region":"US","relay_wss_url":"wss://blindvpn.lol/vpn/api/relay","udp_endpoint":"162.212.156.93:443","l3_udp_ready":true,"egress_capabilities":{"tcp_ipv4":true,"tcp_ipv6":true,"udp_external":"verified"},"healthy":true,"backends_healthy":1,"backends_total":1,"inflight":0,"ewma_ms":24,"active_tunnels":0}]}"#;
        let parsed = parse_zones_json(live_json, "wss://blindvpn.lol/vpn/api/relay");
        assert_eq!(parsed.len(), 2, "nested egress_capabilities must not truncate zones");
        assert_eq!(parsed[0].id, "us-east");
        assert_eq!(parsed[0].udp_endpoint.as_deref(), Some("159.195.19.171:443"));
        assert_eq!(parsed[0].ewma_ms, Some(5));
        assert!(parsed[0].healthy);
        assert_eq!(parsed[1].id, "us-central");
        assert_eq!(parsed[1].udp_endpoint.as_deref(), Some("162.212.156.93:443"));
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
            Some("162.212.156.93:443")
        );
    }
}
