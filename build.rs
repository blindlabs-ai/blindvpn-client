//! Compile-time Maat JS (`ui/cockpit.maat.js`) -> Rust codegen + static AABB overlap prover.
//!
//! Parses `ui/cockpit.maat.js` with zero external crates, proves every declared UI state
//! has zero overlapping cards/buttons and stays strictly inside the viewport (failing the
//! build at compile time on any overlap), and emits `$OUT_DIR/maat_cockpit_gen.rs`.

use std::env;
use std::fs;
use std::path::Path;

fn extract_num(src: &str, key: &str) -> String {
    let needle = format!("{key}:");
    let pos = src
        .find(&needle)
        .unwrap_or_else(|| panic!("maat-compile: missing key `{key}` in ui/cockpit.maat.js"));
    let rest = src[pos + needle.len()..].trim_start();
    let tok: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    if tok.is_empty() {
        panic!("maat-compile: non-numeric value for `{key}`");
    }
    tok
}

fn extract_nested_i32(src: &str, block: &str, key: &str) -> i32 {
    let b_needle = format!("{block}:");
    let b_pos = src
        .find(&b_needle)
        .unwrap_or_else(|| panic!("maat-compile: missing block `{block}`"));
    let sub = &src[b_pos..];
    let open = sub
        .find('{')
        .unwrap_or_else(|| panic!("maat-compile: missing `{{` for block `{block}`"));
    let mut depth = 0i32;
    let mut end = sub.len();
    for (idx, b) in sub[open..].bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = open + idx + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    extract_num(&sub[open..end], key)
        .parse::<i32>()
        .unwrap_or_else(|e| panic!("maat-compile: invalid i32 for `{block}.{key}`: {e}"))
}

fn rects_overlap(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
}

fn prove_zero_overlap_all_states(
    w: i32,
    h: i32,
    titlebar_h: i32,
    footer_h: i32,
    min_gap: i32,
    zone_h: i32,
    ks_h: i32,
    card_gap: i32,
    orb_def: i32,
    orb_ops: i32,
    orb_1b: i32,
    orb_1b_ops: i32,
    orb_2b: i32,
) {
    let inner_w = (w - 40).min(440);
    let inner_x = (w - inner_w) / 2;
    let foot_y = h - footer_h;
    let footer_rect = (inner_x, foot_y, inner_w, 32);

    let scenarios = [
        ("signed_out", 0i32, false, true, 1i32),
        ("signed_in_user", 0, false, false, 1),
        ("signed_in_ops_connected", 0, true, false, 1),
        ("ops_connected_update_banner", 1, true, false, 1),
        ("faulted_with_update_banner", 2, false, false, 2),
    ];

    for (name, banners, show_ops, signed_out, notice_lines) in scenarios {
        let mut rects: Vec<(&str, (i32, i32, i32, i32))> = vec![
            ("titlebar", (0, 0, w, titlebar_h)),
            ("footer_bar", footer_rect),
        ];
        let mut y = titlebar_h + 12;
        if banners >= 2 {
            let bh = 66;
            rects.push(("fault_banner", (inner_x, y, inner_w, bh)));
            y += bh + 8;
        }
        if banners >= 1 {
            let ub = 42;
            rects.push(("update_banner", (inner_x, y, inner_w, ub)));
            y += ub + 8;
        }
        let compact = banners > 0 || show_ops;
        let orb_r = if banners >= 2 {
            orb_2b
        } else if banners == 1 && show_ops {
            orb_1b_ops
        } else if banners > 0 {
            orb_1b
        } else if show_ops {
            orb_ops
        } else {
            orb_def
        };
        let orb_cy = y + orb_r + if compact { 12 } else { 18 };
        let cx = w / 2;
        rects.push(("orb", (cx - orb_r, orb_cy - orb_r, orb_r * 2, orb_r * 2)));
        let title_y = orb_cy + orb_r + if compact { 14 } else { 20 };
        y = title_y + if compact { 50 } else { 56 };
        rects.push(("zone_card", (inner_x, y, inner_w, zone_h)));
        y += zone_h + card_gap;
        rects.push(("ks_card", (inner_x, y, inner_w, ks_h)));
        y += ks_h + card_gap;

        let btn_h = if show_ops { 36 } else { 38 };
        let body_h = if signed_out {
            10 + 18 + 40 + 10 + btn_h
        } else {
            10 + 22 + 20 + 22 + btn_h + if show_ops { btn_h + 8 } else { 0 }
        };
        let notice_h = if notice_lines > 0 {
            6 + 16 * notice_lines
        } else {
            0
        };
        let needed_h = body_h + notice_h + 12;
        let max_panel_h = foot_y - min_gap - y;
        if max_panel_h < body_h + 8 {
            panic!(
                "maat-compile STATIC LAYOUT ERROR in state `{name}`: account_card needs >= {}px \
                 for interactive buttons, only {}px available above footer (y={y}, foot_y={foot_y})",
                body_h + 8,
                max_panel_h
            );
        }
        let panel_h = needed_h.min(max_panel_h);
        rects.push(("account_card", (inner_x, y, inner_w, panel_h)));

        for (rname, r) in &rects {
            if r.0 < 0 || r.1 < 0 || r.0 + r.2 > w || r.1 + r.3 > h {
                panic!(
                    "maat-compile STATIC BOUNDS ERROR in state `{name}`: `{rname}` {:?} exceeds {}x{}",
                    r, w, h
                );
            }
        }
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                if rects_overlap(rects[i].1, rects[j].1) {
                    panic!(
                        "maat-compile STATIC OVERLAP ERROR in state `{name}`: `{}` {:?} overlaps `{}` {:?}",
                        rects[i].0, rects[i].1, rects[j].0, rects[j].1
                    );
                }
            }
        }
    }
}

fn main() {
    let spec_path = Path::new("ui/cockpit.maat.js");
    println!("cargo:rerun-if-changed={}", spec_path.display());
    let src = fs::read_to_string(spec_path)
        .unwrap_or_else(|e| panic!("maat-compile: failed to read {}: {e}", spec_path.display()));

    let w = extract_nested_i32(&src, "viewport", "width");
    let h = extract_nested_i32(&src, "viewport", "height");
    let titlebar_h = extract_nested_i32(&src, "viewport", "titlebar_h");
    let footer_h = extract_nested_i32(&src, "viewport", "footer_h");
    let min_gap = extract_nested_i32(&src, "viewport", "min_gap");
    let frame_ms = extract_nested_i32(&src, "animation", "frame_interval_ms");
    let idle_ms = extract_nested_i32(&src, "animation", "idle_sleep_ms");
    let zone_h = extract_nested_i32(&src, "layout", "zone_card_h");
    let ks_h = extract_nested_i32(&src, "layout", "ks_card_h");
    let card_gap = extract_nested_i32(&src, "layout", "card_gap");
    let orb_def = extract_nested_i32(&src, "orb_radius", "default");
    let orb_ops = extract_nested_i32(&src, "orb_radius", "show_ops");
    let orb_1b = extract_nested_i32(&src, "orb_radius", "one_banner");
    let orb_1b_ops = extract_nested_i32(&src, "orb_radius", "one_banner_ops");
    let orb_2b = extract_nested_i32(&src, "orb_radius", "two_banners");

    prove_zero_overlap_all_states(
        w, h, titlebar_h, footer_h, min_gap, zone_h, ks_h, card_gap, orb_def, orb_ops, orb_1b,
        orb_1b_ops, orb_2b,
    );

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let gen_path = Path::new(&out_dir).join("maat_cockpit_gen.rs");
    let generated = format!(
        "// Auto-generated from ui/cockpit.maat.js by maat-compile (build.rs).\n\
         // Static AABB zero-overlap proof PASSED across all 5 cockpit states.\n\
         pub const DEFAULT_NATIVE_W: u16 = {w};\n\
         pub const DEFAULT_NATIVE_H: u16 = {h};\n\
         pub const TITLEBAR_H: i32 = {titlebar_h};\n\
         pub const MAAT_FRAME_INTERVAL_MS: u64 = {frame_ms};\n\
         pub const MAAT_IDLE_SLEEP_MS: u64 = {idle_ms};\n\
         pub const MAAT_STATIC_OVERLAP_PROVEN_STATES: usize = 5;\n"
    );
    fs::write(&gen_path, generated).expect("write maat_cockpit_gen.rs");
}
