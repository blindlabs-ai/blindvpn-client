#![forbid(unsafe_code)]

//! Maat Native Zero-Chromium analytic SDF & ARGB canvas rasterizer.
//!
//! Renders the obsidian BlindVPN cockpit, the power ring, rounded hairline
//! cards, the vector shield emblem, and a proportional anti-aliased geometric
//! sans-serif typeface (vector stroke glyphs rasterized with exact
//! signed-distance coverage and cached per `(char, size, weight, subpixel)`),
//! plus native OS window icons (`_NET_WM_ICON` / `WM_SETICON` / `NSImage`)
//! with zero external crates and zero unsafe code.

use std::collections::HashMap;

/// Regular text weight (body copy, captions).
pub const WEIGHT_REGULAR: u8 = 0;
/// Medium text weight (labels, buttons).
pub const WEIGHT_MEDIUM: u8 = 1;
/// Bold text weight (titles, wordmark).
pub const WEIGHT_BOLD: u8 = 2;

const FONT_UNITS_PER_EM: f32 = 20.0;
const FONT_X_HEIGHT: f32 = 10.0;
const STROKE_UNITS: [f32; 3] = [1.62, 1.98, 2.4];
const STROKE_MIN_PX: [f32; 3] = [1.22, 1.48, 1.78];
const GLYPH_CACHE_MAX: usize = 4096;

/// Vector stroke outlines for printable ASCII (`' '..='~'`, index = code - 32).
///
/// Font units: baseline `y = 0` (y up), x-height `10`, cap height `14`,
/// ascender `15`, descender `-4`; `20` units per em. Commands:
/// `M x y` move, `L x y` line, `E cx cy rx ry a0 a1` elliptical arc
/// (degrees, swept linearly from `a0` to `a1`), `O x y` round dot.
const GLYPHS: [(char, f32, &str); 95] = [
    (' ', 5.0, ""),
    ('!', 5.2, "M 2.6 14 L 2.6 4.6 O 2.6 0.4"),
    ('"', 7.8, "M 2.4 14.5 L 2.4 10.5 M 5.4 14.5 L 5.4 10.5"),
    ('#', 14.0, "M 4.6 1 L 5.6 13 M 8.6 1 L 9.6 13 M 2 4.6 L 12 4.6 M 2.4 9.4 L 12.4 9.4"),
    ('$', 11.6, "E 5.8 10.6 3.6 3.4 35 270 E 5.8 3.6 3.9 3.6 90 -145 M 5.8 15.6 L 5.8 -1.6"),
    ('%', 15.0, "E 4 11 2.3 3 0 360 E 11 3 2.3 3 0 360 M 11.6 14 L 3.4 0"),
    ('&', 14.0, "M 12.6 0 L 4.1 9.4 E 6 11.3 2.7 2.7 225 -45 L 2.8 4.6 E 6 3.6 3.6 3.6 165 290 L 12 6"),
    ('\'', 4.8, "M 2.4 14.5 L 2.4 10.5"),
    ('(', 7.0, "E 7.6 6 5.1 10 124 236"),
    (')', 7.0, "E -0.6 6 5.1 10 56 -56"),
    ('*', 11.0, "M 5.5 14 L 5.5 8 M 2.6 12.8 L 8.4 9.2 M 8.4 12.8 L 2.6 9.2"),
    ('+', 12.0, "M 2 6 L 10 6 M 6 2 L 6 10"),
    (',', 4.8, "O 2.6 0.6 M 2.6 0.6 L 1.7 -2.4"),
    ('-', 9.0, "M 2 6.2 L 7 6.2"),
    ('.', 4.8, "O 2.4 0.4"),
    ('/', 9.0, "M 1 -1 L 8 15"),
    ('0', 11.5, "E 5.75 7 4 7 0 360"),
    ('1', 11.5, "M 2.8 11.2 L 6.4 14 L 6.4 0"),
    ('2', 11.5, "E 5.75 10 3.9 4 155 -35 L 2 0 L 9.8 0"),
    ('3', 11.5, "E 5.6 10.5 3.6 3.5 150 -90 E 5.6 3.5 3.9 3.5 90 -150 M 4.2 7 L 5.6 7"),
    ('4', 11.5, "M 8 0 L 8 14 L 1.5 4 L 10.5 4"),
    ('5', 11.5, "M 9.3 14 L 3.4 14 L 3.07 7.85 E 5.9 4.6 4 4.6 135 -150"),
    ('6', 11.5, "E 5.75 4.5 4 4.5 0 360 M 8.4 14 L 2.5 6.6"),
    ('7', 11.5, "M 1.8 14 L 9.8 14 L 4 0"),
    ('8', 11.5, "E 5.75 10.6 3.4 3.4 0 360 E 5.75 3.6 3.9 3.6 0 360"),
    ('9', 11.5, "E 5.75 9.5 4 4.5 0 360 M 9.0 7.4 L 3.1 0"),
    (':', 4.8, "O 2.4 0.4 O 2.4 9"),
    (';', 4.8, "O 2.6 9 O 2.6 0.6 M 2.6 0.6 L 1.7 -2.4"),
    ('<', 12.0, "M 10 11 L 2 6 L 10 1"),
    ('=', 12.0, "M 2 4 L 10 4 M 2 8 L 10 8"),
    ('>', 12.0, "M 2 11 L 10 6 L 2 1"),
    ('?', 10.0, "E 5.3 10.5 3.5 3.5 160 -70 L 5.3 5.6 L 5.3 4.6 O 5.3 0.4"),
    ('@', 16.6, "E 8 6 2.6 3 0 360 M 10.6 9 L 10.6 4.5 E 12.4 4.5 1.8 2 180 360 E 8 6 6.2 7 -14 300"),
    ('A', 13.0, "M 1 0 L 6.5 14 L 12 0 M 3 4.6 L 10 4.6"),
    ('B', 12.6, "M 2 0 L 2 14 L 6.5 14 E 6.5 10.6 3.4 3.4 90 -90 L 2 7.2 M 6.5 7.2 L 7 7.2 E 7 3.6 3.6 3.6 90 -90 L 2 0"),
    ('C', 13.0, "E 7.5 7 5.5 7 40 320"),
    ('D', 13.6, "M 2 0 L 2 14 L 5.5 14 E 5.5 7 6 7 90 -90 L 2 0"),
    ('E', 11.4, "M 10 14 L 2 14 L 2 0 L 10 0 M 2 7.2 L 9 7.2"),
    ('F', 10.8, "M 10 14 L 2 14 L 2 0 M 2 7.2 L 9 7.2"),
    ('G', 14.6, "E 7.5 7 5.5 7 40 360 L 8.6 7"),
    ('H', 13.6, "M 2 0 L 2 14 M 11.6 0 L 11.6 14 M 2 7.2 L 11.6 7.2"),
    ('I', 5.0, "M 2.5 0 L 2.5 14"),
    ('J', 9.4, "M 7.2 14 L 7.2 4 E 4.2 4 3 4 0 -160"),
    ('K', 12.2, "M 2 0 L 2 14 M 11 14 L 2 5 M 5.2 8.2 L 11.6 0"),
    ('L', 10.0, "M 2 14 L 2 0 L 9.6 0"),
    ('M', 15.6, "M 2 0 L 2 14 L 7.8 3 L 13.6 14 L 13.6 0"),
    ('N', 13.6, "M 2 0 L 2 14 L 11.6 0 L 11.6 14"),
    ('O', 15.0, "E 7.5 7 5.6 7 0 360"),
    ('P', 12.2, "M 2 0 L 2 14 L 6.8 14 E 6.8 10.2 3.8 3.8 90 -90 L 2 6.4"),
    ('Q', 15.0, "E 7.5 7 5.6 7 0 360 M 9.4 3.6 L 13.6 -0.6"),
    ('R', 12.6, "M 2 0 L 2 14 L 6.8 14 E 6.8 10.2 3.8 3.8 90 -90 L 2 6.4 M 6.8 6.4 L 11.2 0"),
    ('S', 11.6, "E 5.8 10.6 3.6 3.4 35 270 E 5.8 3.6 3.9 3.6 90 -145"),
    ('T', 11.6, "M 1 14 L 10.6 14 M 5.8 14 L 5.8 0"),
    ('U', 13.4, "M 2 14 L 2 5 E 6.7 5 4.7 5 180 360 L 11.4 14"),
    ('V', 12.6, "M 1 14 L 6.3 0 L 11.6 14"),
    ('W', 17.6, "M 1 14 L 4.8 0 L 8.8 12 L 12.8 0 L 16.6 14"),
    ('X', 12.0, "M 1.5 14 L 10.5 0 M 10.5 14 L 1.5 0"),
    ('Y', 12.0, "M 1 14 L 6 7 L 11 14 M 6 7 L 6 0"),
    ('Z', 11.6, "M 2 14 L 10 14 L 2 0 L 10 0"),
    ('[', 7.0, "M 6 15 L 3 15 L 3 -3 L 6 -3"),
    ('\\', 9.0, "M 1 15 L 8 -1"),
    (']', 7.0, "M 1 15 L 4 15 L 4 -3 L 1 -3"),
    ('^', 11.0, "M 2 9 L 5.5 14 L 9 9"),
    ('_', 10.6, "M 0.6 -1.6 L 10 -1.6"),
    ('`', 6.0, "M 2 14.5 L 4 12"),
    ('a', 12.2, "E 5.8 5 4.3 5 0 360 M 10.1 10 L 10.1 0"),
    ('b', 12.4, "M 2 15 L 2 0 E 6.3 5 4.3 5 0 360"),
    ('c', 11.0, "E 6.2 5 4.4 5 40 320"),
    ('d', 12.2, "E 5.8 5 4.3 5 0 360 M 10.1 15 L 10.1 0"),
    ('e', 12.0, "M 1.8 5 L 10.4 5 E 6.1 5 4.3 5 0 318"),
    ('f', 8.0, "E 6.8 12 2.8 3 70 180 L 4 0 M 1.2 10 L 8 10"),
    ('g', 12.2, "E 5.8 5 4.3 5 0 360 M 10.1 10 L 10.1 -1 E 6 -1 4.1 3 0 -165"),
    ('h', 12.2, "M 2 15 L 2 0 M 2 6 E 6.1 6 4.1 4 180 0 L 10.2 0"),
    ('i', 5.2, "M 2.6 0 L 2.6 10 O 2.6 13.6"),
    ('j', 6.0, "M 3.4 10 L 3.4 -1.5 E 1.2 -1.5 2.2 2.5 0 -120 O 3.4 13.6"),
    ('k', 11.0, "M 2 15 L 2 0 M 9.5 10 L 2 3.8 M 4.8 6.1 L 10 0"),
    ('l', 5.2, "M 2.6 15 L 2.6 0"),
    ('m', 17.6, "M 2 0 L 2 10 M 2 6.5 E 5.4 6.5 3.4 3.5 180 0 L 8.8 0 M 8.8 6.5 E 12.2 6.5 3.4 3.5 180 0 L 15.6 0"),
    ('n', 12.2, "M 2 0 L 2 10 M 2 6 E 6.1 6 4.1 4 180 0 L 10.2 0"),
    ('o', 12.4, "E 6.2 5 4.5 5 0 360"),
    ('p', 12.4, "M 2 10 L 2 -4 E 6.3 5 4.3 5 0 360"),
    ('q', 12.2, "E 5.8 5 4.3 5 0 360 M 10.1 10 L 10.1 -4"),
    ('r', 8.4, "M 2 0 L 2 10 M 2 6 E 5.8 6 3.8 4 180 65"),
    ('s', 10.2, "E 5.1 7.6 3.2 2.4 30 270 E 5.1 2.6 3.4 2.6 90 -145"),
    ('t', 9.0, "M 4.2 14 L 4.2 2.5 E 6.7 2.5 2.5 2.5 180 290 M 1.2 10 L 8.2 10"),
    ('u', 12.2, "M 2 10 L 2 4 E 6.1 4 4.1 4 180 360 M 10.2 10 L 10.2 0"),
    ('v', 11.0, "M 1.2 10 L 5.5 0 L 9.8 10"),
    ('w', 15.6, "M 1.2 10 L 4.4 0 L 7.8 9 L 11.2 0 L 14.4 10"),
    ('x', 11.0, "M 1.5 10 L 9.5 0 M 9.5 10 L 1.5 0"),
    ('y', 11.2, "M 1.2 10 L 5.6 0 M 10 10 L 4.2 -4"),
    ('z', 11.2, "M 2 10 L 9.2 10 L 2 0 L 9.4 0"),
    ('{', 8.0, "M 6.5 15 L 5 15 L 4 14 L 4 7.5 L 2.5 6 L 4 4.5 L 4 -2 L 5 -3 L 6.5 -3"),
    ('|', 5.2, "M 2.6 15.5 L 2.6 -3.5"),
    ('}', 8.0, "M 1.5 15 L 3 15 L 4 14 L 4 7.5 L 5.5 6 L 4 4.5 L 4 -2 L 3 -3 L 1.5 -3"),
    ('~', 12.0, "M 2 5.6 E 4 5.6 2 1.5 180 0 E 8 5.6 2 1.5 180 360"),
];

#[inline]
fn glyph_index(ch: char) -> usize {
    let c = ch as u32;
    if (32..=126).contains(&c) {
        (c - 32) as usize
    } else {
        ('?' as usize) - 32
    }
}

/// Pairwise kerning adjustment in font units (negative pulls glyphs together).
fn kern_units(a: char, b: char) -> f32 {
    match (a, b) {
        ('T', 'a' | 'c' | 'e' | 'o' | 's' | 'u' | 'r' | 'y' | 'w' | 'v') => -1.4,
        ('T' | 'V' | 'W' | 'Y', 'A') | ('A', 'T' | 'V' | 'W' | 'Y') => -1.2,
        ('L', 'T' | 'V' | 'W' | 'Y') => -1.4,
        ('V' | 'W' | 'Y', 'a' | 'e' | 'o') => -0.9,
        ('P' | 'F', 'a' | 'e' | 'o' | '.' | ',') => -0.8,
        ('r', '.' | ',') | ('f', 'f') => -0.8,
        ('v' | 'w' | 'y', '.' | ',') => -0.6,
        _ => 0.0,
    }
}

#[inline]
pub fn bound_f32(v: f32, lo: f32, hi: f32) -> f32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline]
pub const fn bound_u16(v: u16, lo: u16, hi: u16) -> u16 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline]
pub const fn rect_contains(r: (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

#[inline]
pub fn blend_rgb(dst: u32, src: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        return dst & 0x00FF_FFFF;
    }
    if alpha == 255 {
        return src & 0x00FF_FFFF;
    }
    let a = u32::from(alpha);
    let inv = 255 - a;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;
    let r = (sr * a + dr * inv + 127) / 255;
    let g = (sg * a + dg * inv + 127) / 255;
    let b = (sb * a + db * inv + 127) / 255;
    (r << 16) | (g << 8) | b
}

#[inline]
pub fn lerp_rgb(c0: u32, c1: u32, t: f32) -> u32 {
    let a = (bound_f32(t, 0.0, 1.0) * 255.0 + 0.5) as u8;
    blend_rgb(c0, c1, a)
}

#[inline]
fn cov_to_alpha(cov: f32) -> u8 {
    (bound_f32(cov, 0.0, 1.0) * 255.0 + 0.5) as u8
}

/// Exact Euclidean distance from `(px, py)` to segment `s = [x0, y0, x1, y1]`.
#[inline]
fn dist_to_segment(px: f32, py: f32, s: &[f32; 4]) -> f32 {
    let (vx, vy) = (s[2] - s[0], s[3] - s[1]);
    let (wx, wy) = (px - s[0], py - s[1]);
    let len2 = vx * vx + vy * vy;
    let t = if len2 > 1e-9 {
        bound_f32((wx * vx + wy * vy) / len2, 0.0, 1.0)
    } else {
        0.0
    };
    let (dx, dy) = (wx - vx * t, wy - vy * t);
    (dx * dx + dy * dy).sqrt()
}

/// Cached anti-aliased glyph coverage mask (offsets relative to pen / baseline).
#[derive(Clone, Debug)]
struct GlyphMask {
    ox: i32,
    oy: i32,
    w: i32,
    h: i32,
    alpha: Vec<u8>,
}

#[inline]
fn font_scale(size_px: f32) -> f32 {
    bound_f32(size_px, 6.0, 96.0) / FONT_UNITS_PER_EM
}

/// Parses one glyph outline into pixel-space segments and dots.
fn glyph_geometry(path: &str, sx: f32, sy: f32, ox: f32, oy: f32) -> (Vec<[f32; 4]>, Vec<[f32; 2]>) {
    let mut segs: Vec<[f32; 4]> = Vec::new();
    let mut dots: Vec<[f32; 2]> = Vec::new();
    let map = |x: f32, y: f32| (ox + x * sx, oy - y * sy);
    let mut toks = path.split_ascii_whitespace();
    let mut cur = (0.0f32, 0.0f32);
    let num = |it: &mut std::str::SplitAsciiWhitespace<'_>| -> f32 {
        it.next().and_then(|t| t.parse::<f32>().ok()).unwrap_or(0.0)
    };
    while let Some(cmd) = toks.next() {
        match cmd {
            "M" => {
                cur = (num(&mut toks), num(&mut toks));
            }
            "L" => {
                let nxt = (num(&mut toks), num(&mut toks));
                let (a, b) = (map(cur.0, cur.1), map(nxt.0, nxt.1));
                segs.push([a.0, a.1, b.0, b.1]);
                cur = nxt;
            }
            "O" => {
                let p = (num(&mut toks), num(&mut toks));
                let m = map(p.0, p.1);
                dots.push([m.0, m.1]);
                cur = p;
            }
            "E" => {
                let (cx, cy, rx, ry) = (num(&mut toks), num(&mut toks), num(&mut toks), num(&mut toks));
                let (a0, a1) = (num(&mut toks), num(&mut toks));
                let sweep = a1 - a0;
                let n = ((sweep.abs() / 360.0) * 64.0).ceil().max(4.0) as usize;
                let mut prev = map(cx + rx * a0.to_radians().cos(), cy + ry * a0.to_radians().sin());
                for i in 1..=n {
                    let a = (a0 + sweep * (i as f32) / (n as f32)).to_radians();
                    let p = map(cx + rx * a.cos(), cy + ry * a.sin());
                    segs.push([prev.0, prev.1, p.0, p.1]);
                    prev = p;
                }
                let ae = a1.to_radians();
                cur = (cx + rx * ae.cos(), cy + ry * ae.sin());
            }
            _ => {}
        }
    }
    (segs, dots)
}

/// Rasterizes one glyph with exact SDF stroke coverage and `1 px` edge feathering.
fn rasterize_glyph(ch: char, size_px: f32, weight: u8, frac_x: f32) -> GlyphMask {
    let wi = usize::from(weight.min(2));
    let scale = font_scale(size_px);
    // Vertical hinting: snap x-height to whole pixels, baseline stroke to a pixel row center.
    let sy = (FONT_X_HEIGHT * scale).round().max(1.0) / FONT_X_HEIGHT;
    let (segs, dots) = glyph_geometry(GLYPHS[glyph_index(ch)].2, scale, sy, frac_x, -0.5);
    if segs.is_empty() && dots.is_empty() {
        return GlyphMask { ox: 0, oy: 0, w: 0, h: 0, alpha: Vec::new() };
    }
    let hw = (STROKE_UNITS[wi] * scale).max(STROKE_MIN_PX[wi]) * 0.5;
    let dot_r = (hw * 1.3).max(0.95);
    let (mut x0, mut y0, mut x1, mut y1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
    for s in &segs {
        x0 = x0.min(s[0]).min(s[2]);
        x1 = x1.max(s[0]).max(s[2]);
        y0 = y0.min(s[1]).min(s[3]);
        y1 = y1.max(s[1]).max(s[3]);
    }
    for d in &dots {
        x0 = x0.min(d[0]);
        x1 = x1.max(d[0]);
        y0 = y0.min(d[1]);
        y1 = y1.max(d[1]);
    }
    let pad = dot_r.max(hw) + 1.0;
    let (bx0, by0) = ((x0 - pad).floor() as i32, (y0 - pad).floor() as i32);
    let (bx1, by1) = ((x1 + pad).ceil() as i32, (y1 + pad).ceil() as i32);
    let (w, h) = ((bx1 - bx0).max(1), (by1 - by0).max(1));
    let mut alpha = vec![0u8; (w as usize) * (h as usize)];
    for iy in 0..h {
        let py = (by0 + iy) as f32 + 0.5;
        for ix in 0..w {
            let px = (bx0 + ix) as f32 + 0.5;
            let mut cov = 0.0f32;
            for s in &segs {
                let c = hw + 0.5 - dist_to_segment(px, py, s);
                if c > cov {
                    cov = c;
                }
            }
            for d in &dots {
                let (dx, dy) = (px - d[0], py - d[1]);
                let c = dot_r + 0.5 - (dx * dx + dy * dy).sqrt();
                if c > cov {
                    cov = c;
                }
            }
            if cov > 0.0 {
                // Mild gamma lift so light-on-dark strokes keep their perceived weight.
                let c = bound_f32(cov, 0.0, 1.0).powf(0.8);
                alpha[(iy as usize) * (w as usize) + (ix as usize)] = cov_to_alpha(c);
            }
        }
    }
    GlyphMask { ox: bx0, oy: by0, w, h, alpha }
}

fn blit_mask(pixels: &mut [u32], fw: u32, fh: u32, m: &GlyphMask, x: i32, y: i32, rgb: u32) {
    for iy in 0..m.h {
        let py = y + m.oy + iy;
        if py < 0 || py >= fh as i32 {
            continue;
        }
        let row = (py as usize) * (fw as usize);
        for ix in 0..m.w {
            let px = x + m.ox + ix;
            if px < 0 || px >= fw as i32 {
                continue;
            }
            let a = m.alpha[(iy as usize) * (m.w as usize) + (ix as usize)];
            if a != 0 {
                let idx = row + px as usize;
                pixels[idx] = blend_rgb(pixels[idx], rgb, a);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct NativeFrameBuffer {
    /// Physical (backing-store) pixel width = `logical_width * scale`.
    pub width: u32,
    /// Physical (backing-store) pixel height = `logical_height * scale`.
    pub height: u32,
    /// Logical (point) width used by all UI layout and hit-testing.
    pub logical_width: u32,
    /// Logical (point) height used by all UI layout and hit-testing.
    pub logical_height: u32,
    /// Integer HiDPI backing scale (`1` = standard, `2` = Retina), bounded to `1..=3`.
    pub scale: u32,
    pub pixels: Vec<u32>,
    bg_cache: Vec<u32>,
    bg_w: u32,
    bg_h: u32,
    glyphs: HashMap<u64, GlyphMask>,
}

impl PartialEq for NativeFrameBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.width == other.width && self.height == other.height && self.pixels == other.pixels
    }
}

impl Eq for NativeFrameBuffer {}

impl NativeFrameBuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self::new_hidpi(width, height, 1)
    }

    /// HiDPI framebuffer: all drawing primitives take logical coordinates and rasterize
    /// at `scale`x physical resolution (e.g. `460x720 @2x -> 920x1440` Retina backing store).
    pub fn new_hidpi(logical_w: u32, logical_h: u32, scale: u32) -> Self {
        let scale = scale.max(1).min(3);
        let width = logical_w.saturating_mul(scale);
        let height = logical_h.saturating_mul(scale);
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            logical_width: logical_w,
            logical_height: logical_h,
            scale,
            pixels: vec![0x000B_1018; len],
            bg_cache: Vec::new(),
            bg_w: 0,
            bg_h: 0,
            glyphs: HashMap::new(),
        }
    }

    pub fn bg_cache_ready(&self) -> bool {
        self.bg_w == self.width
            && self.bg_h == self.height
            && self.bg_cache.len() == self.pixels.len()
            && !self.bg_cache.is_empty()
    }

    /// Resizes to `width x height` logical pixels (physical = logical * `scale`).
    pub fn resize(&mut self, width: u32, height: u32) {
        let (pw, ph) = (width.saturating_mul(self.scale), height.saturating_mul(self.scale));
        if self.width == pw && self.height == ph {
            return;
        }
        self.logical_width = width;
        self.logical_height = height;
        self.width = pw;
        self.height = ph;
        self.pixels.resize((pw as usize).saturating_mul(ph as usize), 0x000B_1018);
    }

    /// Logical -> physical scale factor as `f32`.
    #[inline]
    fn sf(&self) -> f32 {
        self.scale as f32
    }

    /// Logical -> physical integer coordinate.
    #[inline]
    fn si(&self, v: i32) -> i32 {
        v.saturating_mul(self.scale as i32)
    }

    #[inline]
    pub fn blend_px(&mut self, x: i32, y: i32, rgb: u32, alpha: u8) {
        if alpha == 0 || x < 0 || y < 0 {
            return;
        }
        let (ux, uy) = (x as u32, y as u32);
        if ux >= self.width || uy >= self.height {
            return;
        }
        let idx = (uy as usize) * (self.width as usize) + (ux as usize);
        self.pixels[idx] = blend_rgb(self.pixels[idx], rgb, alpha);
    }

    /// Deep obsidian `#0b1018` surface with a subtle top-edge radial emerald accent,
    /// cached at `(width, height)` so every frame copies `bg_cache` with `copy_from_slice`.
    pub fn fill_obsidian_aurora(&mut self, _phase: f32) {
        let (w, h) = (self.width as usize, self.height as usize);
        if w == 0 || h == 0 {
            return;
        }
        let expected_len = w.saturating_mul(h);
        if self.pixels.len() != expected_len {
            self.pixels.resize(expected_len, 0x000B_1018);
        }
        if self.bg_w != self.width || self.bg_h != self.height || self.bg_cache.len() != expected_len {
            self.bg_cache.resize(expected_len, 0x000B_1018);
            let (fw, fh) = (w as f32, h as f32);
            for py in 0..h {
                let y = py as f32;
                let row_off = py * w;
                for px in 0..w {
                    let x = px as f32;
                    let (mut r, mut g, mut b) = (11.0f32, 16.0f32, 24.0f32);
                    // Top-edge radial emerald accent
                    let dx = (x - fw * 0.5) / (fw * 0.62);
                    let dy = (y + fh * 0.06) / (fh * 0.42);
                    let d = dx * dx + dy * dy;
                    if d < 1.0 {
                        let k = (1.0 - d) * (1.0 - d) * 0.11;
                        r += (16.0 - 11.0) * k;
                        g += (185.0 - 16.0) * k;
                        b += (129.0 - 24.0) * k;
                    }
                    // Faint bottom vignette for depth
                    let v = y / fh;
                    let shade = 1.0 - 0.18 * v * v;
                    r *= shade;
                    g *= shade;
                    b *= shade;
                    // Ordered dither to suppress gradient banding
                    let dith = (((px * 7 + py * 13) & 3) as f32 - 1.5) * 0.33;
                    let rr = bound_f32(r + dith, 0.0, 255.0) as u32;
                    let gg = bound_f32(g + dith, 0.0, 255.0) as u32;
                    let bb = bound_f32(b + dith, 0.0, 255.0) as u32;
                    self.bg_cache[row_off + px] = (rr << 16) | (gg << 8) | bb;
                }
            }
            self.bg_w = self.width;
            self.bg_h = self.height;
        }
        self.pixels.copy_from_slice(&self.bg_cache);
    }

    /// Solid axis-aligned rectangle blend (hairlines, separators).
    pub fn fill_rect(&mut self, rect: (i32, i32, i32, i32), rgb: u32, alpha: u8) {
        let rect = (self.si(rect.0), self.si(rect.1), self.si(rect.2), self.si(rect.3));
        let (x0, y0) = (rect.0.max(0), rect.1.max(0));
        let x1 = (rect.0 + rect.2).min(self.width as i32);
        let y1 = (rect.1 + rect.3).min(self.height as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.blend_px(px, py, rgb, alpha);
            }
        }
    }

    /// Anti-aliased SDF rounded rectangle with optional vertical gradient and crisp 1px hairline border.
    pub fn fill_round_rect(
        &mut self,
        rect: (i32, i32, i32, i32),
        radius: f32,
        top_rgb: u32,
        bot_rgb: u32,
        border_rgb: Option<u32>,
    ) {
        let s = self.sf();
        let (rx, ry, rw, rh) = (self.si(rect.0), self.si(rect.1), self.si(rect.2), self.si(rect.3));
        if rw <= 0 || rh <= 0 {
            return;
        }
        let rad = bound_f32(radius * s, 0.0, (rw.min(rh) as f32) * 0.5);
        let x0 = rx.max(0);
        let y0 = ry.max(0);
        let x1 = (rx + rw).min(self.width as i32);
        let y1 = (ry + rh).min(self.height as i32);
        let cx = (rx as f32) + (rw as f32) * 0.5;
        let cy = (ry as f32) + (rh as f32) * 0.5;
        let bx = (rw as f32) * 0.5 - rad;
        let by = (rh as f32) * 0.5 - rad;
        let inv_h = 1.0 / (rh.max(1) as f32);

        for py in y0..y1 {
            let t = ((py - ry) as f32) * inv_h;
            let fill_c = if top_rgb == bot_rgb { top_rgb } else { lerp_rgb(top_rgb, bot_rgb, t) };
            let qy = ((py as f32) + 0.5 - cy).abs() - by;
            let uy = qy.max(0.0);
            for px in x0..x1 {
                let qx = ((px as f32) + 0.5 - cx).abs() - bx;
                let ux = qx.max(0.0);
                let dist = (ux * ux + uy * uy).sqrt() + qx.max(qy).min(0.0) - rad;
                if dist <= 0.75 {
                    let cov = bound_f32(0.5 - dist, 0.0, 1.0);
                    let col = match border_rgb {
                        Some(bc) => {
                            // 1pt hairline scaled to `s` physical px, feathered over 1 physical px.
                            let bt = bound_f32(dist + s + 0.5, 0.0, 1.0);
                            lerp_rgb(fill_c, bc, bt)
                        }
                        None => fill_c,
                    };
                    self.blend_px(px, py, col, cov_to_alpha(cov));
                }
            }
        }
    }

    /// Anti-aliased filled circle.
    pub fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, rgb: u32, alpha: u8) {
        let s = self.sf();
        let (cx, cy, r) = (cx * s, cy * s, r * s);
        let (x0, y0) = ((cx - r - 1.0).floor() as i32, (cy - r - 1.0).floor() as i32);
        let (x1, y1) = ((cx + r + 1.0).ceil() as i32, (cy + r + 1.0).ceil() as i32);
        for py in y0..=y1 {
            for px in x0..=x1 {
                let (dx, dy) = ((px as f32) + 0.5 - cx, (py as f32) + 0.5 - cy);
                let cov = bound_f32(r + 0.5 - (dx * dx + dy * dy).sqrt(), 0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, rgb, ((cov * f32::from(alpha)) + 0.5) as u8);
                }
            }
        }
    }

    /// Anti-aliased round-capped line (capsule SDF).
    pub fn draw_line_aa(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, rgb: u32) {
        let s = self.sf();
        let (x0, y0, x1, y1, width) = (x0 * s, y0 * s, x1 * s, y1 * s, width * s);
        let hw = width * 0.5;
        let seg = [x0, y0, x1, y1];
        let (bx0, by0) = ((x0.min(x1) - hw - 1.0).floor() as i32, (y0.min(y1) - hw - 1.0).floor() as i32);
        let (bx1, by1) = ((x0.max(x1) + hw + 1.0).ceil() as i32, (y0.max(y1) + hw + 1.0).ceil() as i32);
        for py in by0..=by1 {
            for px in bx0..=bx1 {
                let d = dist_to_segment((px as f32) + 0.5, (py as f32) + 0.5, &seg);
                let cov = hw + 0.5 - d;
                if cov > 0.0 {
                    self.blend_px(px, py, rgb, cov_to_alpha(cov));
                }
            }
        }
    }

    /// Anti-aliased round-capped circular arc stroke with exact arc distance.
    /// Angles are in degrees, counter-clockwise from 3 o'clock (y up), swept from `a0` to `a1 > a0`.
    pub fn draw_arc_aa(&mut self, cx: f32, cy: f32, r: f32, width: f32, a0: f32, a1: f32, rgb: u32) {
        let s = self.sf();
        let (cx, cy, r, width) = (cx * s, cy * s, r * s, width * s);
        let hw = width * 0.5;
        let sweep = (a1 - a0).max(0.0);
        let (e0, e1) = (a0.to_radians(), a1.to_radians());
        let p0 = (cx + r * e0.cos(), cy - r * e0.sin());
        let p1 = (cx + r * e1.cos(), cy - r * e1.sin());
        let ext = r + hw + 1.0;
        let (bx0, by0) = ((cx - ext).floor() as i32, (cy - ext).floor() as i32);
        let (bx1, by1) = ((cx + ext).ceil() as i32, (cy + ext).ceil() as i32);
        for py in by0..=by1 {
            for px in bx0..=bx1 {
                let (fx, fy) = ((px as f32) + 0.5, (py as f32) + 0.5);
                let (dx, dy) = (fx - cx, cy - fy);
                let mut ang = dy.atan2(dx).to_degrees() - a0;
                while ang < 0.0 {
                    ang += 360.0;
                }
                while ang >= 360.0 {
                    ang -= 360.0;
                }
                let d = if ang <= sweep {
                    ((dx * dx + dy * dy).sqrt() - r).abs()
                } else {
                    let d0 = ((fx - p0.0).powi(2) + (fy - p0.1).powi(2)).sqrt();
                    let d1 = ((fx - p1.0).powi(2) + (fy - p1.1).powi(2)).sqrt();
                    d0.min(d1)
                };
                let cov = hw + 0.5 - d;
                if cov > 0.0 {
                    self.blend_px(px, py, rgb, cov_to_alpha(cov));
                }
            }
        }
    }

    /// Analytic BlindVPN power ring driven by tunnel state + animation phase.
    pub fn draw_connect_orb(
        &mut self,
        cx: i32,
        cy: i32,
        radius: f32,
        connected: bool,
        connecting: bool,
        hovered: bool,
        phase: f32,
    ) {
        let s = self.sf();
        let (cx, cy) = (self.si(cx), self.si(cy));
        let outer = ((radius + 40.0) * s) as i32;
        let x0 = (cx - outer).max(0);
        let y0 = (cy - outer).max(0);
        let x1 = (cx + outer + 1).min(self.width as i32);
        let y1 = (cy + outer + 1).min(self.height as i32);
        let pulse = 0.5 + 0.5 * (phase * 2.2).sin();
        let ring_t0 = (phase * 0.42).rem_euclid(1.0);
        let ring_t1 = (phase * 0.42 + 0.5).rem_euclid(1.0);
        let pulse_r0 = (radius + 3.0 + ring_t0 * 28.0) * s;
        let pulse_r1 = (radius + 3.0 + ring_t1 * 28.0) * s;
        let pulse_fade0 = (ring_t0 * std::f32::consts::PI).sin() * (1.0 - 0.30 * ring_t0);
        let pulse_fade1 = (ring_t1 * std::f32::consts::PI).sin() * (1.0 - 0.30 * ring_t1);
        let accent = if connected {
            0x0034_D399
        } else if connecting {
            0x0022_D3EE
        } else if hovered {
            0x0064_7A96
        } else {
            0x0036_4458
        };
        let track_r = (radius + 11.0) * s;
        let radius = radius * s;
        let (halo_w, track_hw, pulse_hw) = (38.0 * s, 1.2 * s, 1.4 * s);

        for py in y0..y1 {
            let dy = (py as f32) + 0.5 - (cy as f32);
            for px in x0..x1 {
                let dx = (px as f32) + 0.5 - (cx as f32);
                let d = (dx * dx + dy * dy).sqrt();

                // Soft outer halo
                if d > radius && d < radius + halo_w {
                    let g = 1.0 - (d - radius) / halo_w;
                    let (col, k) = if connected {
                        (0x0010_B981, 0.30 + 0.10 * pulse)
                    } else if connecting {
                        (0x0022_D3EE, 0.22 + 0.14 * pulse)
                    } else if hovered {
                        (0x0038_BDF8, 0.10)
                    } else {
                        (0x0010_B981, 0.035)
                    };
                    self.blend_px(px, py, col, cov_to_alpha(g * g * g * k));
                }

                // Hairline outer track ring
                let td = (d - track_r).abs();
                if td < track_hw {
                    let col = if connected { 0x0016_5E4A } else { 0x001C_2736 };
                    self.blend_px(px, py, col, cov_to_alpha(track_hw - td));
                }

                // Dual staggered continuous pulse rings when protected/connecting (zero dead gaps)
                if connected || connecting {
                    let rd0 = (d - pulse_r0).abs();
                    if rd0 < pulse_hw {
                        let cov = (1.0 - rd0 / pulse_hw) * pulse_fade0 * 0.55;
                        self.blend_px(px, py, accent, cov_to_alpha(cov));
                    }
                    let rd1 = (d - pulse_r1).abs();
                    if rd1 < pulse_hw {
                        let cov = (1.0 - rd1 / pulse_hw) * pulse_fade1 * 0.55;
                        self.blend_px(px, py, accent, cov_to_alpha(cov));
                    }
                }

                // Disc interior with soft top-left light + crisp accent ring
                if d <= radius + 0.75 {
                    let cov = bound_f32(radius + 0.5 - d, 0.0, 1.0);
                    let hx = (dx + radius * 0.35) / (radius * 1.7);
                    let hy = (dy + radius * 0.55) / (radius * 1.7);
                    let grad = bound_f32((hx * hx + hy * hy).sqrt(), 0.0, 1.0);
                    let fill = if connected {
                        lerp_rgb(0x0013_4A3E, 0x000A_1F1D, grad)
                    } else if connecting {
                        lerp_rgb(0x0012_3A4C, 0x000A_1824, grad)
                    } else if hovered {
                        lerp_rgb(0x001B_2638, 0x000F_1621, grad)
                    } else {
                        lerp_rgb(0x0017_202E, 0x000D_131C, grad)
                    };
                    let ring_w = 3.0 * s;
                    let col = if d >= radius - ring_w - 1.0 {
                        let bt = bound_f32(d - (radius - ring_w - 1.0), 0.0, 1.0);
                        lerp_rgb(fill, accent, bt)
                    } else {
                        fill
                    };
                    self.blend_px(px, py, col, cov_to_alpha(cov));
                }
            }
        }
    }

    /// Vector power glyph (open ring + stem) used inside the power ring.
    pub fn draw_power_glyph(&mut self, cx: f32, cy: f32, r: f32, width: f32, rgb: u32) {
        self.draw_arc_aa(cx, cy, r, width, 125.0, 415.0, rgb);
        self.draw_line_aa(cx, cy - r * 1.18, cx, cy - r * 0.32, width, rgb);
    }

    /// Vector geometric BlindVPN shield emblem (matches desktop/assets/blindvpn.svg),
    /// 4x4 supersampled for smooth anti-aliased edges at every size.
    pub fn draw_shield_mark(&mut self, cx: i32, cy: i32, half: i32, outer_rgb: u32, inner_rgb: u32) {
        if half < 4 {
            return;
        }
        let (cx, cy, half) = (self.si(cx), self.si(cy), self.si(half));
        let hf = half as f32;
        let sample = |nx: f32, ny: f32| -> u8 {
            if !(-1.0..=1.0).contains(&ny) {
                return 0;
            }
            let row_half = if ny < -0.55 {
                0.12 + 0.76 * bound_f32((ny + 1.0) / 0.45, 0.0, 1.0)
            } else if ny <= 0.08 {
                0.88
            } else {
                let t = (ny - 0.08) / 0.92;
                0.88 * (1.0 - t * t).max(0.0)
            };
            let ax = nx.abs();
            if ax > row_half {
                return 0;
            }
            let inner_half = (row_half - 0.22).max(0.0);
            let in_cut = ny > -0.62 && ny < 0.74 && ax <= inner_half;
            let key_d = (nx * nx + (ny + 0.06) * (ny + 0.06)).sqrt();
            let in_key = key_d <= 0.20 || ((0.04..=0.48).contains(&ny) && ax <= 0.12);
            if in_key || !in_cut {
                1
            } else {
                2
            }
        };
        for dy in -half - 1..=half + 1 {
            for dx in -half - 1..=half + 1 {
                let (mut n_out, mut n_in) = (0u32, 0u32);
                for sy in 0..4 {
                    for sx in 0..4 {
                        let nx = ((dx as f32) - 0.375 + (sx as f32) * 0.25) / hf;
                        let ny = ((dy as f32) - 0.375 + (sy as f32) * 0.25) / hf;
                        match sample(nx, ny) {
                            1 => n_out += 1,
                            2 => n_in += 1,
                            _ => {}
                        }
                    }
                }
                let tot = n_out + n_in;
                if tot == 0 {
                    continue;
                }
                let col = lerp_rgb(outer_rgb, inner_rgb, (n_in as f32) / (tot as f32));
                self.blend_px(cx + dx, cy + dy, col, ((tot * 255 + 8) / 16) as u8);
            }
        }
    }

    /// Proportional advance width (px) of `text` at `size_px` with extra per-glyph `track` (px).
    pub fn measure_text(text: &str, size_px: f32, track: f32) -> i32 {
        let scale = font_scale(size_px);
        let mut w = 0.0f32;
        let mut prev: Option<char> = None;
        let mut n = 0usize;
        for ch in text.chars() {
            if let Some(p) = prev {
                w += kern_units(p, ch) * scale;
            }
            w += GLYPHS[glyph_index(ch)].1 * scale + track;
            prev = Some(ch);
            n += 1;
        }
        if n > 0 {
            w -= track;
        }
        (w + 0.5) as i32
    }

    /// Truncates `text` with a trailing `...` so it fits within `max_w` px.
    pub fn fit_text(text: &str, size_px: f32, track: f32, max_w: i32) -> String {
        if Self::measure_text(text, size_px, track) <= max_w {
            return text.to_owned();
        }
        let mut chars: Vec<char> = text.chars().collect();
        while !chars.is_empty() {
            chars.pop();
            let cand: String = chars.iter().collect::<String>().trim_end().to_owned() + "...";
            if Self::measure_text(&cand, size_px, track) <= max_w {
                return cand;
            }
        }
        String::new()
    }

    /// Draws anti-aliased proportional sans text with its line box top at `y`.
    /// Returns the drawn advance width in px. Text wider than `max_w` is ellipsized.
    pub fn draw_text_ex(
        &mut self,
        x: i32,
        y: i32,
        size_px: f32,
        weight: u8,
        track: f32,
        max_w: i32,
        text: &str,
        rgb: u32,
    ) -> i32 {
        let fitted = if max_w == i32::MAX {
            text.to_owned()
        } else {
            Self::fit_text(text, size_px, track, max_w)
        };
        // Layout/ellipsis stay in logical px; rasterization runs at physical `size_px * scale`.
        let s = self.sf();
        let (x, y, size_px, track) = (self.si(x), self.si(y), size_px * s, track * s);
        let scale = font_scale(size_px);
        let size_q = (size_px * 4.0 + 0.5) as u64 & 0xFFFF;
        let baseline = y + (size_px * 0.8 + 0.5) as i32;
        let w8 = u64::from(weight.min(2));
        let Self { glyphs, pixels, width, height, .. } = self;
        if glyphs.len() > GLYPH_CACHE_MAX {
            glyphs.clear();
        }
        let mut pen = x as f32;
        let mut prev: Option<char> = None;
        for ch in fitted.chars() {
            if let Some(p) = prev {
                pen += kern_units(p, ch) * scale;
            }
            let pi = pen.floor();
            let sub = (((pen - pi) * 3.0) as u64).min(2);
            if ch != ' ' {
                let key = ((ch as u64) << 32) | (size_q << 8) | (w8 << 4) | sub;
                let mask = glyphs
                    .entry(key)
                    .or_insert_with(|| rasterize_glyph(ch, size_px, weight, (sub as f32) / 3.0));
                blit_mask(pixels, *width, *height, mask, pi as i32, baseline, rgb);
            }
            pen += GLYPHS[glyph_index(ch)].1 * scale + track;
            prev = Some(ch);
        }
        ((pen - x as f32) / s + 0.5) as i32
    }

    /// Draws regular/medium/bold anti-aliased text (no extra tracking).
    pub fn draw_text(&mut self, x: i32, y: i32, size_px: f32, weight: u8, max_w: i32, text: &str, rgb: u32) -> i32 {
        self.draw_text_ex(x, y, size_px, weight, 0.0, max_w, text, rgb)
    }

    /// Draws text horizontally centered on `cx`.
    pub fn draw_text_center(&mut self, cx: i32, y: i32, size_px: f32, weight: u8, text: &str, rgb: u32) {
        let tw = Self::measure_text(text, size_px, 0.0);
        self.draw_text_ex(cx - tw / 2, y, size_px, weight, 0.0, i32::MAX, text, rgb);
    }

    /// Legacy integer-scale metrics (`scale 1 = 13px`, `scale 2 = 22px`) kept for API stability.
    pub fn measure_text_px(text: &str, scale: i32) -> i32 {
        Self::measure_text(text, legacy_size(scale), 0.0)
    }

    /// Legacy integer-scale text entry point, now rendered with the anti-aliased sans font.
    pub fn draw_text_scaled(&mut self, x: i32, y: i32, scale: i32, max_w: i32, text: &str, rgb: u32) {
        let wt = if scale >= 2 { WEIGHT_BOLD } else { WEIGHT_REGULAR };
        self.draw_text_ex(x, y, legacy_size(scale), wt, 0.0, max_w, text, rgb);
    }

    pub fn draw_text_centered(&mut self, cx: i32, y: i32, scale: i32, text: &str, rgb: u32) {
        let tw = Self::measure_text_px(text, scale);
        self.draw_text_scaled(cx - tw / 2, y, scale, i32::MAX, text, rgb);
    }
}

#[inline]
fn legacy_size(scale: i32) -> f32 {
    if scale >= 2 {
        22.0
    } else {
        13.0
    }
}

/// Renders a crisp `size x size` ARGB (`0xAARR_GGBB`) BlindVPN shield icon
/// directly in memory for Linux `_NET_WM_ICON`, Windows `WM_SETICON`, and macOS `NSImage`.
pub fn render_app_icon_argb(size: u32) -> Vec<u32> {
    let s = size.max(16);
    let mut fb = NativeFrameBuffer::new(s, s);
    fb.pixels.fill(0);
    let pad = (s as i32) / 16;
    let side = (s as i32) - pad * 2;
    fb.fill_round_rect(
        (pad, pad, side, side),
        (side as f32) * 0.24,
        0x0010_1D38,
        0x0005_0A14,
        Some(0x0010_B981),
    );
    fb.draw_shield_mark(
        (s / 2) as i32,
        (s / 2) as i32,
        ((s as i32) * 32) / 100,
        0x0010_B981,
        0x0007_1122,
    );
    // Mark non-zero pixels with full alpha while keeping rounded corners transparent
    let cx = (s as f32) * 0.5;
    let half = (side as f32) * 0.5;
    let rad = (side as f32) * 0.24;
    let bx = half - rad;
    let mut out = vec![0u32; (s * s) as usize];
    for py in 0..s {
        let qy = ((py as f32) + 0.5 - cx).abs() - bx;
        let uy = qy.max(0.0);
        for px in 0..s {
            let qx = ((px as f32) + 0.5 - cx).abs() - bx;
            let ux = qx.max(0.0);
            let dist = (ux * ux + uy * uy).sqrt() + qx.max(qy).min(0.0) - rad;
            let cov = bound_f32(0.5 - dist, 0.0, 1.0);
            let a = (cov * 255.0 + 0.5) as u32;
            let idx = (py * s + px) as usize;
            out[idx] = if a == 0 { 0 } else { (a << 24) | (fb.pixels[idx] & 0x00FF_FFFF) };
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyph_table_is_ordered_printable_ascii() {
        for (i, g) in GLYPHS.iter().enumerate() {
            assert_eq!(g.0 as u32, 32 + i as u32, "glyph table order break at {i}");
            assert!(g.1 > 3.0);
        }
    }
}
