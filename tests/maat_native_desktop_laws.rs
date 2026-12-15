#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use blindvpn::dns_turbo::{is_tracker_domain, ALLOWLIST_DOMAIN_HASHES, TRACKER_DOMAIN_HASHES};
use blindvpn::maat_native_canvas::{render_app_icon_argb, NativeFrameBuffer, WEIGHT_REGULAR};
use blindvpn::maat_native_ui::{
    spawn_and_reap, NativeCockpitApp, NativeEvent, WindowAction,
    DEFAULT_NATIVE_H, DEFAULT_NATIVE_W, INPUT_PLACEHOLDER, TITLEBAR_H,
};
use blindvpn::state_atom::{TUN_CONNECTING, TUN_DISCONNECTED, TUN_PROTECTED};
use blindvpn::vpn_l3_proto::KillSwitchMode;

#[test]
fn maat_native_sdf_orb_and_state_atom_reflect_connect_counterfactual() {
    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    app.set_test_account("bp1_test_native_pass", "****-****-****-9999", 365, true);

    let mut fb_off = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_off);
    assert_eq!(app.state_atom().tun_state, TUN_DISCONNECTED);
    assert_eq!(app.status_badge_text(), "DISCONNECTED");

    // Connect without kernel TUN verification -> honest PROXY ONLY (never forges TUN_PROTECTED)
    app.toggle_connect();
    assert_eq!(app.state_atom().tun_state, TUN_CONNECTING);
    assert_ne!(app.state_atom().tun_state, TUN_PROTECTED);
    assert!(!app.is_connected());
    assert!(app.is_proxy_only());
    assert_eq!(app.status_badge_text(), "PROXY ONLY");
    assert!(app.status_text().contains("SOCKS5 proxy active on 127.0.0.1:1080"));
    assert!(app.status_text().contains("not device-wide TUN"));

    let mut fb_proxy = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_proxy);
    assert_ne!(
        fb_off.pixels, fb_proxy.pixels,
        "proxy-only orb frame must differ from disconnected frame"
    );

    // Verify kernel TUN truth lock transitions to PROTECTED (TUN)
    app.set_test_tun_verified(true);
    assert_eq!(app.state_atom().tun_state, TUN_PROTECTED);
    assert!(app.is_connected());
    assert!(!app.is_proxy_only());
    assert_eq!(app.status_badge_text(), "PROTECTED (TUN)");

    let mut fb_tun = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_tun);
    assert_ne!(
        fb_proxy.pixels, fb_tun.pixels,
        "protected TUN frame must differ from proxy-only frame"
    );
    assert_ne!(
        fb_off.pixels, fb_tun.pixels,
        "protected emerald orb frame must differ from disconnected slate orb frame"
    );

    // Revoking kernel TUN returns cleanly to PROXY ONLY
    app.set_test_tun_verified(false);
    assert!(!app.is_connected());
    assert!(app.is_proxy_only());
    assert_ne!(app.state_atom().tun_state, TUN_PROTECTED);
    assert_eq!(app.status_badge_text(), "PROXY ONLY");

    // Close event must immediately mark app for clean 0 ms exit
    assert!(!app.should_quit());
    app.handle_event(NativeEvent::Close);
    assert!(app.should_quit());
    assert!(!app.is_connected());
    assert!(!app.is_proxy_only());
}

#[test]
fn native_icon_rasterizer_and_x11_net_wm_icon_payload_are_valid() {
    let icon32 = render_app_icon_argb(32);
    assert_eq!(icon32.len(), 32 * 32);
    // Corner pixel (0,0) must be transparent due to rounded corners; center must be opaque
    assert_eq!(icon32[0] >> 24, 0, "rounded icon corner must be transparent");
    assert_eq!(icon32[16 * 32 + 16] >> 24, 255, "center shield pixel must be opaque");
    assert_ne!(icon32[0], icon32[16 * 32 + 16]);

    #[cfg(unix)]
    {
        let payload = blindvpn::maat_native_x11::build_net_wm_icon_payload();
        assert_eq!(payload.len(), (2 + 32 * 32 + 2 + 64 * 64) * 4);
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 32);
        assert_eq!(u32::from_le_bytes(payload[4..8].try_into().unwrap()), 32);
        let off64 = (2 + 32 * 32) * 4;
        assert_eq!(u32::from_le_bytes(payload[off64..off64 + 4].try_into().unwrap()), 64);
        assert_eq!(u32::from_le_bytes(payload[off64 + 4..off64 + 8].try_into().unwrap()), 64);
    }
}


#[test]
fn maat_native_idle_cpu_zero_spurious_redraws_and_bg_cache() {
    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    let mut fb = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    assert!(!fb.bg_cache_ready());
    app.render(&mut fb);
    assert!(fb.bg_cache_ready(), "render must populate static bg_cache");

    // Verify fill_obsidian_aurora reuses cached background pixels across phase changes
    let mut fb_bg_a = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    fb_bg_a.fill_obsidian_aurora(0.0);
    assert!(fb_bg_a.bg_cache_ready());
    let first_bg = fb_bg_a.pixels.clone();
    fb_bg_a.pixels.fill(0);
    fb_bg_a.fill_obsidian_aurora(4.2);
    assert_eq!(fb_bg_a.pixels, first_bg, "cached background copy_from_slice must restore exact pixels");

    // Resize invalidates cache dimensions and recomputes cleanly
    fb_bg_a.resize(500, 760);
    assert!(!fb_bg_a.bg_cache_ready());
    fb_bg_a.fill_obsidian_aurora(0.0);
    assert!(fb_bg_a.bg_cache_ready());
    assert_eq!(fb_bg_a.pixels.len(), 500 * 760);

    // Idle & disconnected over 150 ms must produce 0 spurious repaints
    // (unfocus text input so the intentional 500 ms caret blink does not race slow CI VMs)
    app.handle_event(NativeEvent::MouseDown { x: 2, y: 2 });
    app.render(&mut fb);
    let mut idle_redraws = 0usize;
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(15));
        if app.tick() {
            idle_redraws += 1;
        }
    }
    assert_eq!(idle_redraws, 0, "idle disconnected cockpit must emit 0 spurious redraws over 150 ms");

    // Counterfactual: active user input triggers redraw immediately
    let mut active_redraws = 0usize;
    app.handle_event(NativeEvent::PointerMove { x: 120, y: 120 });
    if app.tick() {
        active_redraws += 1;
    }
    app.handle_event(NativeEvent::Resize { w: 480, h: 740 });
    if app.tick() {
        active_redraws += 1;
    }
    assert_ne!(active_redraws, idle_redraws);
    assert_eq!(active_redraws, 2);
}

#[test]
fn maat_native_spawn_and_reap_leaves_zero_zombies() {
    #[cfg(unix)]
    {
        for _ in 0..4 {
            assert!(spawn_and_reap(Command::new("true")));
        }
        assert!(!spawn_and_reap(Command::new("/nonexistent_blindvpn_probe_bin")));
        std::thread::sleep(Duration::from_millis(100));

        #[cfg(target_os = "linux")]
        {
            let my_pid = std::process::id().to_string();
            let mut zombies = 0usize;
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for ent in entries.flatten() {
                    let name = ent.file_name();
                    let name_s = name.to_string_lossy();
                    if !name_s.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    if let Ok(status) = std::fs::read_to_string(ent.path().join("status")) {
                        let mut is_child = false;
                        let mut is_zombie = false;
                        for line in status.lines() {
                            if let Some(ppid) = line.strip_prefix("PPid:") {
                                if ppid.trim() == my_pid {
                                    is_child = true;
                                }
                            } else if let Some(st) = line.strip_prefix("State:") {
                                if st.trim_start().starts_with('Z') {
                                    is_zombie = true;
                                }
                            }
                        }
                        if is_child && is_zombie {
                            zombies += 1;
                        }
                    }
                }
            }
            assert_eq!(zombies, 0, "spawn_and_reap must never leave defunct child zombies");
        }
    }
}

#[test]
fn dns_turbo_expanded_real_world_blocklist_and_zero_false_positives() {
    assert!(!ALLOWLIST_DOMAIN_HASHES.is_empty());
    for w in ALLOWLIST_DOMAIN_HASHES.windows(2) {
        assert!(
            w[0] < w[1],
            "ALLOWLIST_DOMAIN_HASHES must be strictly ascending without duplicates"
        );
    }
    for h in ALLOWLIST_DOMAIN_HASHES {
        assert!(
            TRACKER_DOMAIN_HASHES.binary_search(h).is_err(),
            "ALLOWLIST_DOMAIN_HASHES must be disjoint from TRACKER_DOMAIN_HASHES"
        );
    }

    assert!(TRACKER_DOMAIN_HASHES.len() >= 500);
    for w in TRACKER_DOMAIN_HASHES.windows(2) {
        assert!(w[0] < w[1], "TRACKER_DOMAIN_HASHES must be strictly ascending without duplicates");
    }

    assert_ne!(is_tracker_domain(b"t.co"), is_tracker_domain(b"ads.twitter.com"));
    assert_ne!(
        is_tracker_domain(b"mozilla.org"),
        is_tracker_domain(b"telemetry.mozilla.org")
    );
    assert_ne!(
        is_tracker_domain(b"twitter.com"),
        is_tracker_domain(b"ads.twitter.com")
    );
    assert!(is_tracker_domain(b"incoming.telemetry.mozilla.org"));
    assert!(!is_tracker_domain(b"bit.ly"));
    assert!(!is_tracker_domain(b"youtu.be"));

    let must_block: [&[u8]; 101] = [
        b"graph.facebook.com",
        b"events.data.microsoft.com",
        b"umwatsonc.events.data.microsoft.com",
        b"securepubads.g.doubleclick.net",
        b"googlesyndication.com",
        b"googletagmanager.com",
        b"googletagservices.com",
        b"imasdk.googleapis.com",
        b"tpc.googlesyndication.com",
        b"adsystem.com",
        b"aax.adsystem.com",
        b"rubiconproject.com",
        b"openx.net",
        b"criteo.com",
        b"a.b.criteo.com",
        b"criteo.net",
        b"casalemedia.com",
        b"taboola.com",
        b"outbrain.com",
        b"scorecardresearch.com",
        b"quantserve.com",
        b"demdex.net",
        b"krxd.net",
        b"bluekai.com",
        b"chartbeat.com",
        b"chartbeat.net",
        b"newrelic.com",
        b"nr-data.net",
        b"hotjar.com",
        b"segment.io",
        b"segment.com",
        b"mixpanel.com",
        b"amplitude.com",
        b"sentry.io",
        b"moatads.com",
        b"adsafeprotected.com",
        b"doubleverify.com",
        b"2mdn.net",
        b"adnxs.com",
        b"pubmatic.com",
        b"smartadserver.com",
        b"indexww.com",
        b"bidswitch.net",
        b"sharethrough.com",
        b"33across.com",
        b"rlcdn.com",
        b"tapad.com",
        b"liveramp.com",
        b"branch.io",
        b"appsflyer.com",
        b"adjust.com",
        b"vortex.data.microsoft.com",
        b"telemetry.microsoft.com",
        b"pixel.facebook.com",
        b"connect.facebook.net",
        b"bat.bing.com",
        b"ads.linkedin.com",
        b"px.ads.linkedin.com",
        b"ads.reddit.com",
        b"events.redditmedia.com",
        b"analytics.twitter.com",
        b"static.ads-twitter.com",
        b"ads.pinterest.com",
        b"ct.pinterest.com",
        b"browser-intake-datadoghq.com",
        b"fullstory.com",
        b"optimizely.com",
        b"cdn.cookielaw.org",
        b"tlx.3lift.com",
        b"zdbb.net",
        b"live.primis.tech",
        b"ep1.adtrafficquality.google",
        b"ads.twitter.com",
        b"telemetry.mozilla.org",
        b"incoming.telemetry.mozilla.org",
        b"glean.mozilla.org",
        b"ads.tiktok.com",
        b"ads.snapchat.com",
        b"ads.instagram.com",
        b"ads.facebook.com",
        b"analytics.facebook.com",
        b"telemetry.nvidia.com",
        b"events.gfe.nvidia.com",
        b"samsungads.com",
        b"metrics.samsung.com",
        b"ads.roku.com",
        b"scribe.logs.roku.com",
        b"cooper.logs.roku.com",
        b"adeventtracker.spotify.com",
        b"analytics.spotify.com",
        b"pixel.spotify.com",
        b"firebaselogging.googleapis.com",
        b"crashlyticsreports-pa.googleapis.com",
        b"log.byteoversea.com",
        b"mon.byteoversea.com",
        b"ads.youtube.com",
        b"adclick.g.doubleclick.net",
        b"stats.g.doubleclick.net",
        b"telemetry.dropbox.com",
        b"data.mistat.xiaomi.com",
        b"tracking.miui.com",
    ];
    for host in must_block {
        assert!(
            is_tracker_domain(host),
            "expected tracker domain {} to be blocked",
            String::from_utf8_lossy(host)
        );
    }

    let must_allow: [&[u8]; 38] = [
        b"t.co",
        b"bit.ly",
        b"youtu.be",
        b"lnkd.in",
        b"tinyurl.com",
        b"ow.ly",
        b"buff.ly",
        b"x.com",
        b"twitter.com",
        b"mozilla.org",
        b"www.mozilla.org",
        b"cloudflare.com",
        b"google.com",
        b"apple.com",
        b"ign.com",
        b"www.ign.com",
        b"assets1.ignimgs.com",
        b"ziffstatic.com",
        b"pcgamer.com",
        b"www.pcgamer.com",
        b"futurecdn.net",
        b"cdn.mos.cms.futurecdn.net",
        b"tomshardware.com",
        b"www.tomshardware.com",
        b"youtube.com",
        b"www.youtube.com",
        b"i.ytimg.com",
        b"googlevideo.com",
        b"github.com",
        b"api.github.com",
        b"blindvpn.io",
        b"blindvpn.lol",
        b"blindlabs.ai",
        b"wikipedia.org",
        b"reddit.com",
        b"facebook.com",
        b"microsoft.com",
        b"googleapis.com",
    ];
    for host in must_allow {
        assert!(
            !is_tracker_domain(host),
            "false positive on clean domain {}",
            String::from_utf8_lossy(host)
        );
    }
    assert!(!is_tracker_domain(b"fonts.googleapis.com"));
}

#[test]
fn maat_native_kill_switch_defaults_off_cycles_all_modes_and_persists() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("bvpn-maat-ks-{nonce}"));
    let settings_path = tmp_dir.join("settings.json");

    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    app.set_settings_path_for_test(&settings_path);
    assert_eq!(app.kill_switch_mode(), KillSwitchMode::Off);
    assert_eq!(app.kill_switch_label(), "Kill-Switch: Off (Default)");

    let mut fb_off = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_off);
    let ks_rect = app.kill_switch_button_rect();
    assert!(ks_rect.2 > 40 && ks_rect.3 > 20, "kill-switch control must have valid hit rect");

    // Click #1: Off -> Standard (LAN-Safe)
    app.handle_event(NativeEvent::MouseDown {
        x: ks_rect.0 + ks_rect.2 / 2,
        y: ks_rect.1 + ks_rect.3 / 2,
    });
    assert_eq!(app.kill_switch_mode(), KillSwitchMode::Standard);
    assert_eq!(app.kill_switch_label(), "Kill-Switch: LAN-Safe");
    let mut fb_std = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_std);
    assert_ne!(fb_off.pixels, fb_std.pixels);

    // Click #2: Standard -> StrictLockdown
    app.handle_event(NativeEvent::MouseDown {
        x: ks_rect.0 + ks_rect.2 / 2,
        y: ks_rect.1 + ks_rect.3 / 2,
    });
    assert_eq!(app.kill_switch_mode(), KillSwitchMode::StrictLockdown);
    assert_eq!(app.kill_switch_label(), "Kill-Switch: Strict");
    let mut fb_strict = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_strict);
    assert_ne!(fb_std.pixels, fb_strict.pixels);

    // Persisted across a fresh NativeCockpitApp reload
    drop(app);
    let mut reloaded = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    reloaded.set_settings_path_for_test(&settings_path);
    assert_eq!(reloaded.kill_switch_mode(), KillSwitchMode::StrictLockdown);
    assert_ne!(reloaded.kill_switch_mode(), KillSwitchMode::Off);

    // Click #3: StrictLockdown -> Off
    let mut fb_reload = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    reloaded.render(&mut fb_reload);
    let r2 = reloaded.kill_switch_button_rect();
    reloaded.handle_event(NativeEvent::MouseDown {
        x: r2.0 + r2.2 / 2,
        y: r2.1 + r2.3 / 2,
    });
    assert_eq!(reloaded.kill_switch_mode(), KillSwitchMode::Off);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn maat_native_zero_founder_placeholder_and_generic_sign_in_hint() {
    let forbidden = concat!("founder", "@", "blindlabs.ai");
    let ui_src = concat!(
        include_str!("../src/ui/maat_native_ui/consts.rs"),
        include_str!("../src/ui/maat_native_ui/render.rs"),
        include_str!("../src/ui/maat_native_ui/actions.rs"),
        include_str!("../src/ui/maat_native_ui/types.rs"),
        include_str!("../src/ui/maat_native_ui/tunnels.rs"),
    );
    assert!(!ui_src.contains(forbidden), "sign-in UI must never suggest an internal account");
    assert_eq!(INPUT_PLACEHOLDER, "16-digit account, share code, or email");
    assert!(!INPUT_PLACEHOLDER.to_ascii_lowercase().contains("founder"));

    // Counterfactual: the placeholder frame differs from a frame with typed input.
    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    let mut fb_empty = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_empty);
    app.handle_event(NativeEvent::Paste("1234567890123456".to_owned()));
    let mut fb_typed = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb_typed);
    assert_ne!(fb_empty.pixels, fb_typed.pixels);
}

#[test]
fn maat_native_custom_window_chrome_hitboxes_drag_minimize_close() {
    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    let mut fb = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb);
    let w = i32::from(DEFAULT_NATIVE_W);
    let (min_r, close_r) = app.chrome_button_rects();
    assert_eq!(close_r.0 + close_r.2, w, "close button must sit flush in the top-right corner");
    assert_eq!(close_r.1, 0);
    assert_eq!(min_r.0 + min_r.2, close_r.0, "minimize sits directly left of close");
    assert!(close_r.2 >= 40 && close_r.3 >= 32 && close_r.3 <= TITLEBAR_H);
    assert!((40..=48).contains(&TITLEBAR_H), "integrated titlebar must be ~44px");

    let center = |r: (i32, i32, i32, i32)| (r.0 + r.2 / 2, r.1 + r.3 / 2);
    let (cx, cy) = center(close_r);
    let (mx, my) = center(min_r);
    assert_eq!(app.window_action_at(cx, cy), WindowAction::Close);
    assert_eq!(app.window_action_at(mx, my), WindowAction::Minimize);
    assert_eq!(app.window_action_at(w / 2, TITLEBAR_H / 2), WindowAction::Drag);
    assert_eq!(app.window_action_at(6, 3), WindowAction::Drag);
    assert_eq!(app.window_action_at(w / 2, TITLEBAR_H + 40), WindowAction::None);
    assert_eq!(app.take_window_action(), WindowAction::None);

    // Edge-to-edge canvas: the titlebar hairline spans the full window width (no inset card frame).
    let row = ((TITLEBAR_H - 1) * w) as usize;
    assert_eq!(fb.pixels[row], fb.pixels[row + (w as usize) - 1]);
    assert_eq!(fb.pixels[row], fb.pixels[row + (w as usize) / 2]);

    // Drag press on empty titlebar space is raised exactly once.
    app.handle_event(NativeEvent::MouseDown { x: w / 2, y: TITLEBAR_H / 2 });
    assert_eq!(app.take_window_action(), WindowAction::Drag);
    assert_eq!(app.take_window_action(), WindowAction::None, "chrome action is consumed once");
    assert!(!app.should_quit());

    // Minimize never quits.
    app.handle_event(NativeEvent::MouseDown { x: mx, y: my });
    assert_eq!(app.take_window_action(), WindowAction::Minimize);
    assert!(!app.should_quit());

    // Body press raises no chrome action.
    app.handle_event(NativeEvent::MouseDown { x: 2, y: TITLEBAR_H + 4 });
    assert_eq!(app.take_window_action(), WindowAction::None);

    // Close tears down tunnels and quits.
    app.handle_event(NativeEvent::MouseDown { x: cx, y: cy });
    assert_eq!(app.take_window_action(), WindowAction::Close);
    assert!(app.should_quit());
    assert!(!app.is_connected() && !app.is_proxy_only());
}

#[test]
fn maat_native_sans_font_is_proportional_anti_aliased_and_ellipsizes() {
    let narrow = NativeFrameBuffer::measure_text("iiiiiiii", 15.0, 0.0);
    let wide = NativeFrameBuffer::measure_text("WWWWWWWW", 15.0, 0.0);
    assert!(narrow * 2 < wide, "font must be proportional: {narrow} vs {wide}");
    let bg = 0x000B_1018u32;
    for sz in [11.0f32, 13.0, 15.0, 18.0, 22.0] {
        let mut fb = NativeFrameBuffer::new(240, 48);
        fb.pixels.fill(bg);
        let adv = fb.draw_text(4, 6, sz, WEIGHT_REGULAR, i32::MAX, "OCSeag068", 0x00FF_FFFF);
        assert!((adv - NativeFrameBuffer::measure_text("OCSeag068", sz, 0.0)).abs() <= 1);
        let mut levels = std::collections::BTreeSet::new();
        for p in &fb.pixels {
            if *p != bg {
                levels.insert(*p & 0xFF);
            }
        }
        assert!(levels.len() >= 12, "{sz}px glyphs must be anti-aliased ({} levels)", levels.len());
        assert!(fb.pixels.iter().any(|p| (*p & 0xFF) >= 0xF0), "{sz}px strokes must reach full coverage");
        let mut fb2 = NativeFrameBuffer::new(240, 48);
        fb2.pixels.fill(bg);
        fb2.draw_text(4, 6, sz, WEIGHT_REGULAR, i32::MAX, "OCSeag086", 0x00FF_FFFF);
        assert_ne!(fb.pixels, fb2.pixels);
    }
    let fitted = NativeFrameBuffer::fit_text("US East - Virginia (Live) relay zone", 13.0, 0.0, 90);
    assert!(fitted.ends_with("..."));
    assert!(NativeFrameBuffer::measure_text(&fitted, 13.0, 0.0) <= 90);
}

#[test]
fn maat_native_hidpi_retina_2x_fills_full_920x1440_buffer_and_keeps_logical_layout() {
    // Scale bounds via max(1).min(3): 0 -> 1, 9 -> 3, 2 -> 2.
    assert_eq!(NativeFrameBuffer::new_hidpi(460, 720, 0).scale, 1);
    assert_eq!(NativeFrameBuffer::new_hidpi(460, 720, 9).scale, 3);
    assert_eq!(NativeFrameBuffer::new(460, 720).scale, 1);

    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    app.set_test_account("bp1_retina_test_pass", "****-****-****-2222", 365, true);
    app.set_test_tun_verified(true);

    let lw = u32::from(DEFAULT_NATIVE_W);
    let lh = u32::from(DEFAULT_NATIVE_H);
    let pw = lw * 2;
    let ph = lh * 2;
    let mut fb_bg = NativeFrameBuffer::new_hidpi(lw, lh, 2);
    fb_bg.fill_obsidian_aurora(0.0);

    let mut fb_off = NativeFrameBuffer::new_hidpi(lw, lh, 2);
    assert_eq!(fb_off.scale, 2);
    assert_eq!((fb_off.logical_width, fb_off.logical_height), (lw, lh));
    assert_eq!((fb_off.width, fb_off.height), (pw, ph));
    assert_eq!(fb_off.pixels.len(), (pw * ph) as usize);

    app.render(&mut fb_off);
    // `app.render()` calls `fb.resize(self.width, self.height)` in logical px; physical 2x must stay 2x.
    assert_eq!((fb_off.width, fb_off.height, fb_off.scale), (pw, ph, 2));
    assert_eq!((fb_off.logical_width, fb_off.logical_height), (lw, lh));

    // Prove the lower-right quadrant (`x > 500, y > 800`) is richly painted with UI elements
    // (cards, kill-switch pills, account buttons, text) rather than left blank at 1x top-left.
    let mut lr_fg_pixels = 0usize;
    let mut lr_bright_pixels = 0usize;
    for py in 801..(ph as usize) {
        let row = py * (pw as usize);
        for px in 501..(pw as usize) {
            let p = fb_off.pixels[row + px];
            if p != fb_bg.pixels[row + px] {
                lr_fg_pixels += 1;
            }
            let r = (p >> 16) & 0xFF;
            let g = (p >> 8) & 0xFF;
            let b = p & 0xFF;
            if r.max(g).max(b) >= 0x40 {
                lr_bright_pixels += 1;
            }
        }
    }
    assert!(
        lr_fg_pixels > 50_000,
        "2x Retina lower-right quadrant (x>500, y>800) must contain scaled UI surfaces (got {lr_fg_pixels} fg px)"
    );
    assert!(
        lr_bright_pixels > 4_000,
        "2x Retina lower-right quadrant must contain crisp text/borders (got {lr_bright_pixels} bright px)"
    );

    // Counterfactual: connecting must visibly change the 2x Retina framebuffer (including orb + lower-right Ops/status).
    app.toggle_connect();
    let mut fb_on = NativeFrameBuffer::new_hidpi(lw, lh, 2);
    app.render(&mut fb_on);
    assert_eq!((fb_on.width, fb_on.height), (pw, ph));
    assert_ne!(fb_off.pixels, fb_on.pixels);

    // Retina 128x128 Dock icon: transparent outer corners, opaque emerald interior.
    let icon128 = render_app_icon_argb(128);
    assert_eq!(icon128.len(), 128 * 128);
    assert_eq!(icon128[0] >> 24, 0, "128x128 Dock icon corner must stay transparent");
    assert_eq!(icon128[64 * 128 + 64] >> 24, 255, "128x128 Dock icon center must be opaque");
}

#[test]
fn maat_native_splitmix64_hidpi_async_connect_state_machine_fuzz() {
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn range_i32(&mut self, lo: i32, hi: i32) -> i32 {
            let span = (hi as i64 - lo as i64 + 1).max(1) as u64;
            lo + (self.next() % span) as i32
        }
    }

    // 1. Direct non-blocking async connect + duplicate-click guard + disconnect-while-connecting law.
    let mut app = NativeCockpitApp::new(Some("http://127.0.0.1:1".to_owned()), None, false);
    app.set_test_account("bp1_async_fuzz_pass", "****-****-****-4444", 180, true);
    app.set_test_tun_verified(true);
    app.set_test_async_connect_delay_ms(Some(25));

    let mut fb2 = NativeFrameBuffer::new_hidpi(460, 720, 2);
    app.render(&mut fb2);
    let orb = app.orb_button_rect();
    assert!(orb.2 > 40 && orb.3 > 40);
    let (ox, oy) = (orb.0 + orb.2 / 2, orb.1 + orb.3 / 2);

    let t0 = std::time::Instant::now();
    app.handle_event(NativeEvent::MouseDown { x: ox, y: oy });
    let click_ms = t0.elapsed().as_millis();
    assert!(click_ms < 20, "Power click must return immediately without blocking (took {click_ms}ms)");
    assert!(app.connecting_in_flight(), "live connect must run asynchronously on background worker");
    assert_eq!(app.tunnel_state(), "connecting");
    assert_eq!(app.status_text(), "Connecting...");
    assert!(app.tick(), "connecting_in_flight must keep frame loop animating");

    // Rapid double-click on Power while connecting_in_flight MUST be ignored (no double-spawn, no cancel).
    app.handle_event(NativeEvent::MouseDown { x: ox, y: oy });
    app.toggle_connect();
    assert!(app.connecting_in_flight());
    assert_eq!(app.tunnel_state(), "connecting");

    // Disconnect-while-connecting MUST immediately clear in-flight state without blocking or deadlocking.
    app.disconnect();
    assert!(!app.connecting_in_flight());
    assert_eq!(app.tunnel_state(), "disconnected");

    // Fresh async connect must complete cleanly once the background worker finishes.
    app.set_test_async_connect_delay_ms(Some(4));
    app.toggle_connect();
    assert!(app.connecting_in_flight());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while app.connecting_in_flight() && std::time::Instant::now() < deadline {
        let _ = app.tick();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(!app.connecting_in_flight(), "async connect worker must finish without deadlock");
    assert_eq!(app.tunnel_state(), "live");
    assert!(app.is_connected());

    // 2. 500-event SplitMix64 fuzz across scale = 1, 2, 3, rapid clicks, OOB/negative coords, keys, and cancels.
    let mut rng = SplitMix64(0xB11D_F00D_2026_1205);
    app.set_test_async_connect_delay_ms(Some(2));
    let mut fbs = [
        NativeFrameBuffer::new_hidpi(460, 720, 1),
        NativeFrameBuffer::new_hidpi(460, 720, 2),
        NativeFrameBuffer::new_hidpi(460, 720, 3),
    ];
    let valid_states = ["disconnected", "connecting", "live", "faulted"];
    let mut saw_connecting = false;
    let mut saw_cancel_while_connecting = false;
    let mut saw_double_click_guard = false;

    for step in 0..500usize {
        let scale_idx = (rng.next() % 3) as usize;
        let op = rng.next() % 12;
        match op {
            0 | 1 => {
                // Rapid double-click on Power orb
                let r = app.orb_button_rect();
                let (cx, cy) = (r.0 + r.2 / 2, r.1 + r.3 / 2);
                app.handle_event(NativeEvent::MouseDown { x: cx, y: cy });
                if app.connecting_in_flight() {
                    saw_connecting = true;
                    app.handle_event(NativeEvent::MouseDown { x: cx, y: cy });
                    assert!(app.connecting_in_flight(), "duplicate Power click must be ignored");
                    saw_double_click_guard = true;
                }
                app.handle_event(NativeEvent::MouseUp { x: cx, y: cy });
            }
            2 => {
                // Disconnect while connecting (or while live/idle)
                if app.connecting_in_flight() {
                    saw_cancel_while_connecting = true;
                }
                app.disconnect();
                assert!(!app.connecting_in_flight());
                assert_eq!(app.tunnel_state(), "disconnected");
            }
            3 | 4 => {
                // Random coordinates including negative, edge, and out-of-bounds
                let x = rng.range_i32(-120, 960);
                let y = rng.range_i32(-120, 1200);
                // Avoid hitting Quit/Close chrome buttons so the 500-event loop completes.
                let (_, close_r) = app.chrome_button_rects();
                let in_close = x >= close_r.0 && x < close_r.0 + close_r.2 && y >= close_r.1 && y < close_r.1 + close_r.3;
                if !in_close && y < 650 {
                    app.handle_event(NativeEvent::MouseDown { x, y });
                    app.handle_event(NativeEvent::MouseUp { x, y });
                } else {
                    app.handle_event(NativeEvent::PointerMove { x, y });
                }
            }
            5 => {
                let x = rng.range_i32(-64, 800);
                let y = rng.range_i32(-64, 900);
                app.handle_event(NativeEvent::PointerMove { x, y });
            }
            6 => {
                let ch = (0x20u8 + (rng.next() % 95) as u8) as char;
                app.handle_event(NativeEvent::Char(ch));
            }
            7 => app.handle_event(NativeEvent::Backspace),
            8 => app.handle_event(NativeEvent::Enter),
            9 => {
                let w = rng.range_i32(360, 620) as u16;
                let h = rng.range_i32(580, 820) as u16;
                app.handle_event(NativeEvent::Resize { w, h });
            }
            10 => {
                // Re-attach account if a random click hit Sign Out, then exercise async delay 0..3ms
                if app.status_text().contains("Signed out") || !app.is_connected() && rng.next() % 4 == 0 {
                    app.set_test_account("bp1_async_fuzz_pass", "****-****-****-4444", 180, true);
                    app.set_test_tun_verified(rng.next() % 2 == 0);
                }
                app.set_test_async_connect_delay_ms(Some(rng.next() % 4));
            }
            _ => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }

        let _ = app.tick();
        assert!(
            valid_states.contains(&app.tunnel_state()),
            "step {step}: unexpected tunnel_state {}",
            app.tunnel_state()
        );
        // Render periodically at scale 1, 2, or 3 (every 10th step to keep full 500-event fuzz fast).
        if step % 10 == 0 || step == 499 {
            let fb = &mut fbs[scale_idx];
            app.render(fb);
            let s = (scale_idx + 1) as u32;
            assert_eq!(fb.scale, s);
            assert_eq!(fb.logical_width, app.width);
            assert_eq!(fb.logical_height, app.height);
            assert_eq!(fb.width, app.width * s);
            assert_eq!(fb.height, app.height * s);
            assert_eq!(fb.pixels.len(), (fb.width as usize) * (fb.height as usize));
        }
    }

    assert!(saw_connecting, "fuzz must exercise async connecting_in_flight state");
    assert!(saw_double_click_guard, "fuzz must exercise duplicate Power click guard");
    assert!(saw_cancel_while_connecting, "fuzz must exercise disconnect-while-connecting");
    app.disconnect();
}
