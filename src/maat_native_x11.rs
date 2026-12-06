#![forbid(unsafe_code)]

//! Pure-`std` zero-unsafe X11 / XWayland window host for Maat Native BlindVPN.
//!
//! Talks the X11 core wire protocol directly over `/tmp/.X11-unix/X<n>` (or TCP),
//! sets `WM_CLASS=blindvpn\0BlindVPN\0`, embeds `_NET_WM_ICON` (32x32 + 64x64
//! ARGB shield), handles `WM_DELETE_WINDOW` cleanly with 0 ms shutdown, and
//! renders `NativeCockpitApp` without Chromium, Electron, or WebView.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::client_support::ensure_linux_desktop_icon_at;
use crate::maat_native_canvas::{bound_u16, render_app_icon_argb, NativeFrameBuffer};
use crate::maat_native_ui::{
    NativeCockpitApp, NativeEvent, WindowAction, DEFAULT_NATIVE_H, DEFAULT_NATIVE_W,
};

enum X11Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Read for X11Stream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(b),
            Self::Tcp(s) => s.read(b),
        }
    }
}

impl Write for X11Stream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(b),
            Self::Tcp(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

impl X11Stream {
    fn set_nonblocking(&self, nb: bool) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => s.set_nonblocking(nb),
            Self::Tcp(s) => s.set_nonblocking(nb),
        }
    }
}

#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn parse_x11_display(raw: &str) -> Result<(String, u16, usize), String> {
    let colon = raw.rfind(':').ok_or_else(|| format!("invalid DISPLAY '{raw}'"))?;
    let (host, rest) = (&raw[..colon], &raw[colon + 1..]);
    let (disp_s, scr_s) = rest.split_once('.').unwrap_or((rest, "0"));
    Ok((
        host.to_owned(),
        disp_s.parse::<u16>().map_err(|e| format!("bad display '{raw}': {e}"))?,
        scr_s.parse::<usize>().map_err(|e| format!("bad screen '{raw}': {e}"))?,
    ))
}

#[cfg(target_os = "linux")]
fn connect_local_unix(path: &str) -> std::io::Result<UnixStream> {
    use std::os::linux::net::SocketAddrExt;
    UnixStream::connect(path).or_else(|_| {
        std::os::unix::net::SocketAddr::from_abstract_name(path.as_bytes())
            .and_then(|a| UnixStream::connect_addr(&a))
    })
}

#[cfg(not(target_os = "linux"))]
fn connect_local_unix(path: &str) -> std::io::Result<UnixStream> {
    UnixStream::connect(path)
}

fn take_be_slice<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let n = u16::from_be_bytes([*b.get(*pos)?, *b.get(pos.checked_add(1)?)?]) as usize;
    let start = pos.checked_add(2)?;
    let end = start.checked_add(n)?;
    let out = b.get(start..end)?;
    *pos = end;
    Some(out)
}

fn xauth_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        if let Ok(rd) = std::fs::read_dir(&rt) {
            let mut extra: Vec<PathBuf> = rd
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| {
                    p.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                        n.starts_with(".mutter-Xwaylandauth.") || n.starts_with("xauth_")
                    })
                })
                .collect();
            extra.sort();
            out.extend(extra);
        }
        out.push(rt.join("gdm/Xauthority"));
    }
    if let Some(h) = std::env::var_os("HOME") {
        out.push(PathBuf::from(h).join(".Xauthority"));
    }
    out
}

fn read_xauth_cookie(disp: u16) -> (Vec<u8>, Vec<u8>) {
    let disp_b = disp.to_string();
    let mut fallback = None;
    for path in xauth_candidates() {
        let Ok(bytes) = std::fs::read(path) else { continue };
        let mut pos = 0usize;
        while pos + 4 <= bytes.len() {
            pos += 2;
            let (Some(addr), Some(num), Some(name), Some(data)) = (
                take_be_slice(&bytes, &mut pos),
                take_be_slice(&bytes, &mut pos),
                take_be_slice(&bytes, &mut pos),
                take_be_slice(&bytes, &mut pos),
            ) else {
                break;
            };
            if name == b"MIT-MAGIC-COOKIE-1" && !data.is_empty() && addr.len() <= 65535 {
                if num == disp_b.as_bytes() {
                    return (name.to_vec(), data.to_vec());
                }
                if num.is_empty() && fallback.is_none() {
                    fallback = Some((name.to_vec(), data.to_vec()));
                }
            }
        }
    }
    fallback.unwrap_or_default()
}

fn open_and_setup(
    host: &str,
    disp: u16,
    disp_env: &str,
    auth_name: &[u8],
    auth_data: &[u8],
) -> Result<(X11Stream, Vec<u8>), String> {
    let mut stream = if host.is_empty() || host == "unix" || host.starts_with('/') {
        let p = if host.starts_with('/') {
            format!("{host}:{disp}")
        } else {
            format!("/tmp/.X11-unix/X{disp}")
        };
        connect_local_unix(&p)
            .map(X11Stream::Unix)
            .or_else(|e| {
                TcpStream::connect(("127.0.0.1", 6000u16.saturating_add(disp)))
                    .map(X11Stream::Tcp)
                    .map_err(|_| e)
            })
            .map_err(|e| format!("X11 connect '{disp_env}' failed: {e}"))?
    } else {
        let tcp = TcpStream::connect((host, 6000u16.saturating_add(disp)))
            .map_err(|e| format!("X11 TCP connect '{disp_env}' failed: {e}"))?;
        let _ = tcp.set_nodelay(true);
        X11Stream::Tcp(tcp)
    };
    let mut hs = Vec::with_capacity(16 + auth_name.len() + auth_data.len());
    for s in [
        &[b'l', 0, 11, 0, 0, 0][..],
        &(auth_name.len() as u16).to_le_bytes(),
        &(auth_data.len() as u16).to_le_bytes(),
        &[0, 0],
    ] {
        hs.extend_from_slice(s);
    }
    for part in [auth_name, auth_data] {
        hs.extend_from_slice(part);
        hs.resize((hs.len() + 3) & !3, 0);
    }
    stream
        .write_all(&hs)
        .map_err(|e| format!("X11 handshake write: {e}"))?;
    let mut hdr = [0u8; 8];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("X11 handshake read: {e}"))?;
    let mut setup = vec![0u8; (le16(&hdr, 6) as usize) * 4];
    stream
        .read_exact(&mut setup)
        .map_err(|e| format!("X11 setup read: {e}"))?;
    if hdr[0] != 1 || setup.len() < 40 {
        return Err(format!("X11 setup rejected (status={})", hdr[0]));
    }
    Ok((stream, setup))
}

/// Builds a standards-compliant `_NET_WM_ICON` CARDINAL payload (`[w, h, argb...]`)
/// combining both `32x32` and `64x64` BlindVPN shield icons.
pub fn build_net_wm_icon_payload() -> Vec<u8> {
    let mut out = Vec::with_capacity((2 + 32 * 32 + 2 + 64 * 64) * 4);
    for sz in [32u32, 64u32] {
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        for px in render_app_icon_argb(sz) {
            out.extend_from_slice(&px.to_le_bytes());
        }
    }
    out
}

pub struct MaatX11Window {
    stream: X11Stream,
    wid: u32,
    gc: u32,
    width: u16,
    height: u16,
    root_depth: u8,
    msb_first: bool,
    max_req_words: usize,
    wm_delete_atom: u32,
    root_win: u32,
    net_wm_moveresize: u32,
    wm_change_state: u32,
    press_root: (i32, i32),
    press_local: (i32, i32),
    drag_fallback: Option<(i32, i32)>,
    keymap: [[u32; 2]; 256],
    ctrl_down: bool,
    shift_down: bool,
    expose_dirty: bool,
    rx_stash: Vec<u8>,
    band_buf: Vec<u8>,
}

impl MaatX11Window {
    pub fn connect(title: &str, width: u16, height: u16) -> Result<Self, String> {
        let disp_env = std::env::var("DISPLAY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                for n in [0u16, 1] {
                    if Path::new(&format!("/tmp/.X11-unix/X{n}")).exists() {
                        return Some(format!(":{n}"));
                    }
                }
                None
            })
            .ok_or_else(|| "DISPLAY not set and no /tmp/.X11-unix/X* socket found".to_owned())?;
        let (host, disp, screen_idx) = parse_x11_display(&disp_env)?;
        let (auth_name, auth_data) = read_xauth_cookie(disp);
        let (mut stream, setup) = match open_and_setup(&host, disp, &disp_env, &auth_name, &auth_data) {
            Ok(ok) => ok,
            Err(_) if !auth_name.is_empty() => open_and_setup(&host, disp, &disp_env, b"", b"")?,
            Err(e) => return Err(e),
        };
        let (rid_base, rid_mask) = (le32(&setup, 4), le32(&setup, 8));
        let rid_step = rid_mask & rid_mask.wrapping_neg();
        if rid_step == 0 {
            return Err("X11 invalid resource_id_mask".into());
        }
        let wid = rid_base | rid_step;
        let gc = rid_base | rid_step.wrapping_mul(2);
        let vlen = le16(&setup, 16) as usize;
        let max_req_words = (le16(&setup, 18) as usize).max(4096);
        let (num_screens, num_fmts, msb_first, min_kc, max_kc) =
            (setup[20] as usize, setup[21] as usize, setup[22] != 0, setup[26], setup[27]);
        if num_screens == 0 || screen_idx >= num_screens {
            return Err("X11 screen index out of range".into());
        }
        let mut s_off = 32usize
            .checked_add((vlen + 3) & !3)
            .and_then(|v| v.checked_add(num_fmts * 8))
            .ok_or("X11 setup offset overflow")?;
        for _ in 0..screen_idx {
            if s_off.checked_add(40).is_none_or(|e| e > setup.len()) {
                return Err("X11 truncated screen".into());
            }
            let nd = setup[s_off + 39] as usize;
            s_off = s_off.checked_add(40).ok_or("X11 setup offset overflow")?;
            for _ in 0..nd {
                if s_off.checked_add(8).is_none_or(|e| e > setup.len()) {
                    return Err("X11 truncated depth".into());
                }
                s_off = s_off
                    .checked_add(8)
                    .and_then(|v| v.checked_add((le16(&setup, s_off + 2) as usize).saturating_mul(24)))
                    .ok_or("X11 setup offset overflow")?;
            }
        }
        if s_off.checked_add(40).is_none_or(|e| e > setup.len()) {
            return Err("X11 truncated root screen".into());
        }
        let (root_win, black_px, root_vis, root_depth) = (
            le32(&setup, s_off),
            le32(&setup, s_off + 12),
            le32(&setup, s_off + 32),
            setup[s_off + 38],
        );
        let keymap = fetch_keymap(&mut stream, min_kc, max_kc)?;
        let wm_protocols = intern_atom(&mut stream, b"WM_PROTOCOLS")?;
        let wm_delete_atom = intern_atom(&mut stream, b"WM_DELETE_WINDOW")?;
        let net_wm_name = intern_atom(&mut stream, b"_NET_WM_NAME")?;
        let utf8_string = intern_atom(&mut stream, b"UTF8_STRING")?;
        let net_wm_icon = intern_atom(&mut stream, b"_NET_WM_ICON")?;
        let motif_hints = intern_atom(&mut stream, b"_MOTIF_WM_HINTS")?;
        let net_wm_moveresize = intern_atom(&mut stream, b"_NET_WM_MOVERESIZE")?;
        let wm_change_state = intern_atom(&mut stream, b"WM_CHANGE_STATE")?;

        let mut batch = Vec::with_capacity(256 + title.len());
        // CreateWindow (value-mask 0x0000_0802 = CWBackPixel | CWEventMask)
        for s in [
            &[1u8, root_depth, 10, 0][..],
            &wid.to_le_bytes(),
            &root_win.to_le_bytes(),
            &0i16.to_le_bytes(),
            &0i16.to_le_bytes(),
            &width.to_le_bytes(),
            &height.to_le_bytes(),
            &0u16.to_le_bytes(),
            &1u16.to_le_bytes(),
            &root_vis.to_le_bytes(),
            &0x0000_0802u32.to_le_bytes(),
            &black_px.to_le_bytes(),
            &0x0022_A06Fu32.to_le_bytes(),
        ] {
            batch.extend_from_slice(s);
        }
        // WM_NAME (atom 39), _NET_WM_NAME, WM_CLASS (atom 67 = "blindvpn\0BlindVPN\0"), WM_PROTOCOLS
        append_change_prop(&mut batch, wid, 39, 31, 8, title.as_bytes());
        append_change_prop(&mut batch, wid, net_wm_name, utf8_string, 8, title.as_bytes());
        append_change_prop(&mut batch, wid, 67, 31, 8, b"blindvpn\0BlindVPN\0");
        append_change_prop(&mut batch, wid, wm_protocols, 4, 32, &wm_delete_atom.to_le_bytes());
        // _MOTIF_WM_HINTS {flags = 2 (decorations), functions, decorations = 0, input_mode, status}:
        // frameless window, the app draws its own integrated titlebar + minimize/close chrome.
        let mut motif = Vec::with_capacity(20);
        for v in [2u32, 0, 0, 0, 0] {
            motif.extend_from_slice(&v.to_le_bytes());
        }
        append_change_prop(&mut batch, wid, motif_hints, motif_hints, 32, &motif);
        // CreateGC + MapWindow
        for s in [
            &[55u8, 0, 4, 0][..],
            &gc.to_le_bytes(),
            &wid.to_le_bytes(),
            &0u32.to_le_bytes(),
            &[8u8, 0, 2, 0],
            &wid.to_le_bytes(),
        ] {
            batch.extend_from_slice(s);
        }
        stream
            .write_all(&batch)
            .map_err(|e| format!("X11 window init write: {e}"))?;

        // Set _NET_WM_ICON (32x32 + 64x64 ARGB shield) if it fits within server max_req_words
        let icon_bytes = build_net_wm_icon_payload();
        let icon_words = 6 + (icon_bytes.len() + 3) / 4;
        if icon_words <= max_req_words.min(65535) {
            let mut ibuf = Vec::with_capacity(icon_words * 4);
            append_change_prop(&mut ibuf, wid, net_wm_icon, 6, 32, &icon_bytes);
            let _ = stream.write_all(&ibuf);
        }
        let _ = stream.flush();

        Ok(Self {
            stream,
            wid,
            gc,
            width,
            height,
            root_depth,
            msb_first,
            max_req_words,
            wm_delete_atom,
            root_win,
            net_wm_moveresize,
            wm_change_state,
            press_root: (0, 0),
            press_local: (0, 0),
            drag_fallback: None,
            keymap,
            ctrl_down: false,
            shift_down: false,
            expose_dirty: true,
            rx_stash: Vec::with_capacity(64),
            band_buf: Vec::new(),
        })
    }

    pub fn present(&mut self, fb: &NativeFrameBuffer) -> Result<(), String> {
        let w = fb.width.min(u32::from(self.width)) as usize;
        let h = fb.height.min(u32::from(self.height)) as usize;
        if w == 0 || h == 0 {
            return Ok(());
        }
        let max_rows = (self.max_req_words.min(65535).saturating_sub(6) / w).max(1);
        let fb_w = fb.width as usize;
        let mut y0 = 0usize;
        while y0 < h {
            let bh = (h - y0).min(max_rows);
            let req_words = (6 + w * bh) as u16;
            self.band_buf.clear();
            self.band_buf.reserve(24 + w * bh * 4);
            for s in [
                &[72u8, 2][..],
                &req_words.to_le_bytes(),
                &self.wid.to_le_bytes(),
                &self.gc.to_le_bytes(),
                &(w as u16).to_le_bytes(),
                &(bh as u16).to_le_bytes(),
                &0i16.to_le_bytes(),
                &(y0 as i16).to_le_bytes(),
                &[0, self.root_depth, 0, 0],
            ] {
                self.band_buf.extend_from_slice(s);
            }
            for ry in y0..y0 + bh {
                for &px in &fb.pixels[ry * fb_w..ry * fb_w + w] {
                    let v = 0xFF00_0000 | (px & 0x00FF_FFFF);
                    self.band_buf.extend_from_slice(&if self.msb_first {
                        v.to_be_bytes()
                    } else {
                        v.to_le_bytes()
                    });
                }
            }
            self.stream
                .write_all(&self.band_buf)
                .map_err(|e| format!("X11 PutImage write: {e}"))?;
            y0 += bh;
        }
        self.expose_dirty = false;
        self.stream
            .flush()
            .map_err(|e| format!("X11 PutImage flush: {e}"))
    }

    pub fn poll_events(&mut self) -> Vec<NativeEvent> {
        let mut out = Vec::new();
        if self.stream.set_nonblocking(true).is_err() {
            return out;
        }
        let mut tmp = [0u8; 1024];
        loop {
            if self.rx_stash.len() >= (1 << 20) {
                out.push(NativeEvent::Close);
                break;
            }
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    out.push(NativeEvent::Close);
                    break;
                }
                Ok(n) => self.rx_stash.extend_from_slice(&tmp[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => break,
                Err(_) => {
                    out.push(NativeEvent::Close);
                    break;
                }
            }
        }
        let _ = self.stream.set_nonblocking(false);
        let full = (self.rx_stash.len() / 32) * 32;
        let mut pending_move: Option<(i32, i32)> = None;
        for pkt in self.rx_stash[..full].chunks_exact(32) {
            let ex = le16(pkt, 24) as i16 as i32;
            let ey = le16(pkt, 26) as i16 as i32;
            let st = le16(pkt, 28);
            match pkt[0] & 0x7F {
                2 | 3 => {
                    let down = (pkt[0] & 0x7F) == 2;
                    let kc = pkt[1] as usize;
                    let shifted = (st & 1) != 0 || self.shift_down;
                    let ks = if shifted && self.keymap[kc][1] != 0 {
                        self.keymap[kc][1]
                    } else {
                        self.keymap[kc][0]
                    };
                    if matches!(ks, 0xFFE3 | 0xFFE4) {
                        self.ctrl_down = down;
                    } else if matches!(ks, 0xFFE1 | 0xFFE2) {
                        self.shift_down = down;
                    } else if down {
                        let ctrl = (st & 4) != 0 || self.ctrl_down;
                        if ctrl && (ks == b'v' as u32 || ks == b'V' as u32) {
                            if let Some(clip) = read_unix_clipboard() {
                                out.push(NativeEvent::Paste(clip));
                            }
                        } else if ctrl && (ks == b'q' as u32 || ks == b'Q' as u32) {
                            out.push(NativeEvent::Close);
                        } else if ks == 0xFF08 {
                            out.push(NativeEvent::Backspace);
                        } else if ks == 0xFF0D || ks == 0xFF8D {
                            out.push(NativeEvent::Enter);
                        } else if ks == 0xFF1B {
                            out.push(NativeEvent::Escape);
                        } else if (0x20..=0x7E).contains(&ks) {
                            if let Some(mut ch) = char::from_u32(ks) {
                                if (st & 2) != 0 && ch.is_ascii_alphabetic() {
                                    ch = if ch.is_ascii_lowercase() {
                                        ch.to_ascii_uppercase()
                                    } else {
                                        ch.to_ascii_lowercase()
                                    };
                                }
                                out.push(NativeEvent::Char(ch));
                            }
                        }
                    }
                }
                4 if pkt[1] == 1 => {
                    self.press_root = (le16(pkt, 20) as i16 as i32, le16(pkt, 22) as i16 as i32);
                    self.press_local = (ex, ey);
                    out.push(NativeEvent::MouseDown { x: ex, y: ey });
                }
                5 if pkt[1] == 1 => {
                    self.drag_fallback = None;
                    out.push(NativeEvent::MouseUp { x: ex, y: ey });
                }
                6 => {
                    if let Some((offx, offy)) = self.drag_fallback {
                        if (st & 0x0100) != 0 {
                            let (rx, ry) = (le16(pkt, 20) as i16 as i32, le16(pkt, 22) as i16 as i32);
                            pending_move = Some((rx - offx, ry - offy));
                            continue;
                        }
                        self.drag_fallback = None;
                    }
                    out.push(NativeEvent::PointerMove { x: ex, y: ey });
                }
                9 | 12 | 19 | 21 => self.expose_dirty = true,
                22 => {
                    self.expose_dirty = true;
                    let (nw, nh) = (le16(pkt, 20), le16(pkt, 22));
                    if nw > 0 && nh > 0 {
                        self.width = bound_u16(nw, 360, 3840);
                        self.height = bound_u16(nh, 540, 2160);
                        out.push(NativeEvent::Resize {
                            w: self.width,
                            h: self.height,
                        });
                    }
                }
                17 => out.push(NativeEvent::Close),
                33 if pkt[1] == 32 && le32(pkt, 12) == self.wm_delete_atom => {
                    out.push(NativeEvent::Close);
                }
                _ => {}
            }
        }
        self.rx_stash.drain(..full);
        if let Some((nx, ny)) = pending_move {
            self.move_window_to(nx, ny);
        }
        out
    }

    /// `ConfigureWindow` x/y move (fallback drag path when no EWMH window manager owns the move).
    fn move_window_to(&mut self, x: i32, y: i32) {
        let mut req = Vec::with_capacity(20);
        for s in [
            &[12u8, 0][..],
            &5u16.to_le_bytes(),
            &self.wid.to_le_bytes(),
            &0x0003u16.to_le_bytes(),
            &[0u8, 0],
            &x.to_le_bytes(),
            &y.to_le_bytes(),
        ] {
            req.extend_from_slice(s);
        }
        let _ = self.stream.write_all(&req);
        let _ = self.stream.flush();
    }

    /// `SendEvent` of a 32-bit-format `ClientMessage` to the root window
    /// (`SubstructureRedirect | SubstructureNotify`), as EWMH / ICCCM require.
    fn send_root_client_message(&mut self, msg_type: u32, data: [u32; 5]) {
        let mut req = Vec::with_capacity(44);
        for s in [
            &[25u8, 0][..],
            &11u16.to_le_bytes(),
            &self.root_win.to_le_bytes(),
            &0x0018_0000u32.to_le_bytes(),
            &[33u8, 32, 0, 0],
            &self.wid.to_le_bytes(),
            &msg_type.to_le_bytes(),
        ] {
            req.extend_from_slice(s);
        }
        for v in data {
            req.extend_from_slice(&v.to_le_bytes());
        }
        let _ = self.stream.write_all(&req);
        let _ = self.stream.flush();
    }

    /// Executes a custom-chrome action: `_NET_WM_MOVERESIZE` drag (with pointer-delta
    /// `ConfigureWindow` fallback), ICCCM `WM_CHANGE_STATE` iconify, or close.
    pub fn apply_window_action(&mut self, action: WindowAction) {
        match action {
            WindowAction::None | WindowAction::Close => {}
            WindowAction::Drag => {
                // UngrabPointer(CurrentTime) releases the implicit press grab so the WM can take over.
                let _ = self.stream.write_all(&[27u8, 0, 2, 0, 0, 0, 0, 0]);
                let (rx, ry) = self.press_root;
                self.send_root_client_message(
                    self.net_wm_moveresize,
                    [rx as u32, ry as u32, 8, 1, 1],
                );
                self.drag_fallback = Some(self.press_local);
            }
            WindowAction::Minimize => {
                self.drag_fallback = None;
                self.send_root_client_message(self.wm_change_state, [3, 0, 0, 0, 0]);
            }
        }
    }
}

fn read_unix_clipboard() -> Option<String> {
    for (prog, args) in [
        ("wl-paste", &["-n"][..]),
        ("xclip", &["-o", "-selection", "clipboard"][..]),
        ("xsel", &["-ob"][..]),
    ] {
        if let Ok(out) = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
    }
    None
}

fn intern_atom(stream: &mut X11Stream, name: &[u8]) -> Result<u32, String> {
    let words = (2 + (name.len() + 3) / 4) as u16;
    let mut req = Vec::with_capacity(words as usize * 4);
    for s in [
        &[16u8, 0][..],
        &words.to_le_bytes(),
        &(name.len() as u16).to_le_bytes(),
        &[0, 0],
        name,
    ] {
        req.extend_from_slice(s);
    }
    req.resize(words as usize * 4, 0);
    stream
        .write_all(&req)
        .map_err(|e| format!("X11 InternAtom write: {e}"))?;
    let mut rep = [0u8; 32];
    for _ in 0..4096 {
        stream
            .read_exact(&mut rep)
            .map_err(|e| format!("X11 InternAtom read: {e}"))?;
        if rep[0] == 1 {
            return Ok(le32(&rep, 8));
        }
        if rep[0] == 0 {
            return Err("X11 InternAtom rejected".into());
        }
    }
    Err("X11 InternAtom timeout".into())
}

fn fetch_keymap(stream: &mut X11Stream, min_kc: u8, max_kc: u8) -> Result<[[u32; 2]; 256], String> {
    let mut map = [[0u32; 2]; 256];
    if max_kc < min_kc {
        return Ok(map);
    }
    let count = ((u16::from(max_kc)) - (u16::from(min_kc)) + 1).min(255) as u8;
    stream
        .write_all(&[101, 0, 2, 0, min_kc, count, 0, 0])
        .map_err(|e| format!("X11 keymap write: {e}"))?;
    let mut rep = [0u8; 32];
    stream
        .read_exact(&mut rep)
        .map_err(|e| format!("X11 keymap read: {e}"))?;
    if rep[0] != 1 {
        return Err("X11 GetKeyboardMapping rejected".into());
    }
    let (per_kc, extra) = (rep[1] as usize, le32(&rep, 4) as usize);
    if extra > 65_536 {
        return Err("X11 keymap reply exceeds cap".into());
    }
    let mut body = vec![0u8; extra * 4];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("X11 keymap body: {e}"))?;
    if per_kc > 0 {
        for (i, chunk) in body.chunks_exact(per_kc * 4).enumerate() {
            let kc = (min_kc as usize) + i;
            if kc < 256 {
                map[kc][0] = le32(chunk, 0);
                if per_kc > 1 {
                    map[kc][1] = le32(chunk, 4);
                }
            }
        }
    }
    Ok(map)
}

fn append_change_prop(dst: &mut Vec<u8>, wid: u32, prop: u32, ty: u32, fmt: u8, data: &[u8]) {
    let words = (6 + (data.len() + 3) / 4) as u16;
    let units = (data.len() / ((fmt as usize) / 8)) as u32;
    for s in [
        &[18u8, 0][..],
        &words.to_le_bytes(),
        &wid.to_le_bytes(),
        &prop.to_le_bytes(),
        &ty.to_le_bytes(),
        &[fmt, 0, 0, 0],
        &units.to_le_bytes(),
        data,
    ] {
        dst.extend_from_slice(s);
    }
    dst.resize((dst.len() + 3) & !3, 0);
}

/// Runs the Maat Native Zero-Chromium BlindVPN desktop window over X11/XWayland.
pub fn run_native_x11_desktop() -> Result<(), String> {
    if cfg!(target_os = "linux") {
        if let Ok(home) = std::env::var("HOME") {
            let h = home.trim();
            if !h.is_empty() {
                ensure_linux_desktop_icon_at(Path::new(h));
            }
        }
    }
    let mut win = MaatX11Window::connect("BlindVPN", DEFAULT_NATIVE_W, DEFAULT_NATIVE_H)?;
    let mut app = NativeCockpitApp::new(None, None, true);
    let mut fb = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    app.render(&mut fb);
    win.present(&fb)?;

    while !app.should_quit() {
        let events = win.poll_events();
        let had_events = !events.is_empty();
        for ev in events {
            app.handle_event(ev);
            let act = app.take_window_action();
            if act != WindowAction::None {
                win.apply_window_action(act);
            }
        }
        if app.should_quit() {
            break;
        }
        let need_draw = app.tick() || win.expose_dirty;
        if need_draw {
            app.render(&mut fb);
            if win.present(&fb).is_err() {
                break;
            }
        }
        let sleep_ms = if had_events || need_draw || app.wants_continuous_animation() {
            crate::maat_native_ui::MAAT_FRAME_INTERVAL_MS
        } else {
            crate::maat_native_ui::MAAT_IDLE_SLEEP_MS
        };
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }
    Ok(())
}
