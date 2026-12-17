//! Direct macOS AppKit + CoreGraphics native window host for Maat Native BlindVPN.
//!
//! Zero Chromium, zero WebKit, zero external crates. Links only system
//! `AppKit`, `CoreGraphics`, and `objc` frameworks.

#![cfg(target_os = "macos")]

use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr::null_mut;
use std::time::Duration;

use blindvpn::maat_native_canvas::{render_app_icon_argb, NativeFrameBuffer};
use blindvpn::maat_native_ui::{
    NativeCockpitApp, NativeEvent, WindowAction, DEFAULT_NATIVE_H, DEFAULT_NATIVE_W,
};

type Id = *mut c_void;
type Sel = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct NSPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NSSize {
    w: f64,
    h: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
}

#[link(name = "AppKit", kind = "framework")]
extern "C" {}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFDataCreate(allocator: Id, bytes: *const u8, length: isize) -> Id;
    fn CFRelease(cf: Id);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> Id;
    fn CGColorSpaceRelease(cs: Id);
    fn CGDataProviderCreateWithCFData(data: Id) -> Id;
    fn CGDataProviderRelease(dp: Id);
    fn CGImageCreate(
        w: usize,
        h: usize,
        bpc: usize,
        bpp: usize,
        bpr: usize,
        cs: Id,
        bitmap_info: u32,
        provider: Id,
        decode: *const f64,
        interp: bool,
        intent: u32,
    ) -> Id;
    fn CGImageRelease(img: Id);
}

unsafe fn cls(name: &str) -> Id {
    let c = CString::new(name).unwrap_or_default();
    objc_getClass(c.as_ptr())
}

unsafe fn sel(name: &str) -> Sel {
    let c = CString::new(name).unwrap_or_default();
    sel_registerName(c.as_ptr())
}

unsafe fn msg0(obj: Id, s: &str) -> Id {
    let f: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s))
}

unsafe fn msg1_id(obj: Id, s: &str, a: Id) -> Id {
    let f: extern "C" fn(Id, Sel, Id) -> Id = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s), a)
}

unsafe fn msg1_u64(obj: Id, s: &str, a: u64) -> Id {
    let f: extern "C" fn(Id, Sel, u64) -> Id = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s), a)
}

unsafe fn msg1_bool(obj: Id, s: &str, a: bool) {
    let f: extern "C" fn(Id, Sel, bool) = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s), a);
}

unsafe fn msg0_f64(obj: Id, s: &str) -> f64 {
    let f: extern "C" fn(Id, Sel) -> f64 = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s))
}

unsafe fn msg1_f64(obj: Id, s: &str, a: f64) {
    let f: extern "C" fn(Id, Sel, f64) = std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel(s), a);
}

/// Integer HiDPI framebuffer scale for `win`: `2` on Retina (`backingScaleFactor >= 1.5`), else `1`.
unsafe fn window_backing_scale(win: Id) -> u32 {
    let backing_scale: f64 = msg0_f64(win, "backingScaleFactor");
    if backing_scale >= 1.5 {
        2
    } else {
        1
    }
}

unsafe fn make_cg_image(w: usize, h: usize, rgba_bgra: &[u32], premul_alpha: bool) -> Id {
    let Some(byte_len) = rgba_bgra.len().checked_mul(4) else {
        return null_mut();
    };
    let Ok(cf_len) = isize::try_from(byte_len) else {
        return null_mut();
    };
    let Some(bpr) = w.checked_mul(4) else {
        return null_mut();
    };
    let cf_data = CFDataCreate(null_mut(), rgba_bgra.as_ptr() as *const u8, cf_len);
    if cf_data.is_null() {
        return null_mut();
    }
    let dp = CGDataProviderCreateWithCFData(cf_data);
    CFRelease(cf_data);
    if dp.is_null() {
        return null_mut();
    }
    let cs = CGColorSpaceCreateDeviceRGB();
    if cs.is_null() {
        CGDataProviderRelease(dp);
        return null_mut();
    }
    // kCGBitmapByteOrder32Little (2 << 12) | (kCGImageAlphaFirst=4 or kCGImageAlphaNoneSkipFirst=6)
    let info = (2u32 << 12) | if premul_alpha { 4 } else { 6 };
    let img = CGImageCreate(w, h, 8, 32, bpr, cs, info, dp, null_mut(), false, 0);
    CGDataProviderRelease(dp);
    CGColorSpaceRelease(cs);
    img
}

pub fn run_native_macos_desktop() -> Result<(), String> {
    unsafe {
        let pool = msg0(msg0(cls("NSAutoreleasePool"), "alloc"), "init");
        let app_obj = msg0(cls("NSApplication"), "sharedApplication");
        let _ = msg1_u64(app_obj, "setActivationPolicy:", 0);

        // Set native BlindVPN Dock / App-Switcher icon directly from render_app_icon_argb:
        // 128x128 px backing a 64x64 pt NSImage so the Dock icon stays Retina-sharp.
        let icon_px = render_app_icon_argb(128);
        let icon_cg = make_cg_image(128, 128, &icon_px, true);
        if !icon_cg.is_null() {
            let init_icon: extern "C" fn(Id, Sel, Id, NSSize) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let ns_img = init_icon(
                msg0(cls("NSImage"), "alloc"),
                sel("initWithCGImage:size:"),
                icon_cg,
                NSSize { w: 64.0, h: 64.0 },
            );
            let _ = msg1_id(app_obj, "setApplicationIconImage:", ns_img);
            CGImageRelease(icon_cg);
        }

        let rect = NSRect {
            // Placeholder origin; the window is centered on the active screen via `center` below.
            origin: NSPoint { x: 0.0, y: 0.0 },
            size: NSSize {
                w: f64::from(DEFAULT_NATIVE_W),
                h: f64::from(DEFAULT_NATIVE_H),
            },
        };
        let init_win: extern "C" fn(Id, Sel, NSRect, u64, u64, bool) -> Id =
            std::mem::transmute(objc_msgSend as *const ());
        let win = init_win(
            msg0(cls("NSWindow"), "alloc"),
            sel("initWithContentRect:styleMask:backing:defer:"),
            rect,
            // titled | closable | miniaturizable | fullSizeContentView: the content view fills the
            // whole window edge-to-edge; the native titlebar is made transparent and its traffic
            // lights hidden below, so only the app's own integrated titlebar chrome is visible
            // (unlike NSWindowStyleMaskBorderless, the window can still become key for typing).
            1 | 2 | 4 | (1 << 15),
            2,             // buffered
            false,
        );
        if win.is_null() {
            return Err("macOS NSWindow creation failed".to_owned());
        }
        let title_c = CString::new("BlindVPN").unwrap_or_default();
        let str_fn: extern "C" fn(Id, Sel, *const c_char) -> Id =
            std::mem::transmute(objc_msgSend as *const ());
        let title_ns = str_fn(cls("NSString"), sel("stringWithUTF8String:"), title_c.as_ptr());
        let _ = msg1_id(win, "setTitle:", title_ns);
        msg1_bool(win, "setTitlebarAppearsTransparent:", true);
        let _ = msg1_u64(win, "setTitleVisibility:", 1); // NSWindowTitleHidden
        for btn_kind in 0..3u64 {
            // NSWindowCloseButton / MiniaturizeButton / ZoomButton
            let btn = msg1_u64(win, "standardWindowButton:", btn_kind);
            if !btn.is_null() {
                msg1_bool(btn, "setHidden:", true);
            }
        }
        msg1_bool(win, "setMovableByWindowBackground:", true);
        // Center on the visible screen so the window never clips under the menu bar on small MacBooks.
        let _ = msg0(win, "center");
        let view = msg0(win, "contentView");
        msg1_bool(view, "setWantsLayer:", true);
        let _ = msg1_id(win, "makeKeyAndOrderFront:", null_mut());
        msg1_bool(app_obj, "activateIgnoringOtherApps:", true);

        let mut app = NativeCockpitApp::new(None, None, true);
        // Native 2x Retina backing store: logical 460x720 pt layout rasterized at 920x1440 px.
        let scale: u32 = window_backing_scale(win);
        let mut fb = NativeFrameBuffer::new_hidpi(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H), scale);
        let mode_c = CString::new("kCFRunLoopDefaultMode").unwrap_or_default();
        let mode_ns = str_fn(cls("NSString"), sel("stringWithUTF8String:"), mode_c.as_ptr());

        let next_ev: extern "C" fn(Id, Sel, u64, Id, Id, bool) -> Id =
            std::mem::transmute(objc_msgSend as *const ());
        let is_vis: extern "C" fn(Id, Sel) -> bool = std::mem::transmute(objc_msgSend as *const ());
        let ev_type: extern "C" fn(Id, Sel) -> u64 = std::mem::transmute(objc_msgSend as *const ());
        let ev_loc: extern "C" fn(Id, Sel) -> NSPoint = std::mem::transmute(objc_msgSend as *const ());
        let ev_mods: extern "C" fn(Id, Sel) -> u64 = std::mem::transmute(objc_msgSend as *const ());
        let utf8_fn: extern "C" fn(Id, Sel) -> *const c_char =
            std::mem::transmute(objc_msgSend as *const ());

        let ca_tx_cls = cls("CATransaction");
        while !app.should_quit() {
            let frame_pool = msg0(msg0(cls("NSAutoreleasePool"), "alloc"), "init");
            // A miniaturized (Dock) window reports isVisible == NO; only a truly hidden one quits.
            if !is_vis(win, sel("isVisible")) && !is_vis(win, sel("isMiniaturized")) {
                app.handle_event(NativeEvent::Close);
                let _ = msg0(frame_pool, "drain");
                break;
            }
            loop {
                let ev = next_ev(
                    app_obj,
                    sel("nextEventMatchingMask:untilDate:inMode:dequeue:"),
                    u64::MAX,
                    null_mut(),
                    mode_ns,
                    true,
                );
                if ev.is_null() {
                    break;
                }
                let ty = ev_type(ev, sel("type"));
                let loc = ev_loc(ev, sel("locationInWindow"));
                let x = loc.x as i32;
                let y = (app.height as i32) - (loc.y as i32);
                match ty {
                    1 => {
                        app.handle_event(NativeEvent::MouseDown { x, y });
                        match app.take_window_action() {
                            WindowAction::None => {}
                            WindowAction::Drag => {
                                let _ = msg1_id(win, "performWindowDragWithEvent:", ev);
                            }
                            WindowAction::Minimize => {
                                let _ = msg1_id(win, "miniaturize:", null_mut());
                            }
                            WindowAction::Close => {
                                let _ = msg1_id(win, "orderOut:", null_mut());
                            }
                        }
                    }
                    2 => app.handle_event(NativeEvent::MouseUp { x, y }),
                    5 | 6 => app.handle_event(NativeEvent::PointerMove { x, y }),
                    10 => {
                        let mods = ev_mods(ev, sel("modifierFlags"));
                        let chars = msg0(ev, "characters");
                        if !chars.is_null() {
                            let cptr = utf8_fn(chars, sel("UTF8String"));
                            if !cptr.is_null() {
                                let s = CStr::from_ptr(cptr).to_string_lossy();
                                let cmd = (mods & (1 << 20)) != 0;
                                if cmd && (s == "q" || s == "Q") {
                                    app.handle_event(NativeEvent::Close);
                                } else if cmd && (s == "v" || s == "V") {
                                    let pb = msg0(cls("NSPasteboard"), "generalPasteboard");
                                    let ptype_c = CString::new("public.utf8-plain-text").unwrap_or_default();
                                    let ptype = str_fn(cls("NSString"), sel("stringWithUTF8String:"), ptype_c.as_ptr());
                                    let clip = msg1_id(pb, "stringForType:", ptype);
                                    if !clip.is_null() {
                                        let p = utf8_fn(clip, sel("UTF8String"));
                                        if !p.is_null() {
                                            app.handle_event(NativeEvent::Paste(
                                                CStr::from_ptr(p).to_string_lossy().trim().to_owned(),
                                            ));
                                        }
                                    }
                                } else if let Some(ch) = s.chars().next() {
                                    if ch == '\x7f' || ch == '\x08' {
                                        app.handle_event(NativeEvent::Backspace);
                                    } else if ch == '\r' || ch == '\n' {
                                        app.handle_event(NativeEvent::Enter);
                                    } else if ch.is_ascii() && !ch.is_ascii_control() {
                                        app.handle_event(NativeEvent::Char(ch));
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        let _ = msg1_id(app_obj, "sendEvent:", ev);
                    }
                }
            }
            if app.should_quit() {
                let _ = msg0(frame_pool, "drain");
                break;
            }
            // Follow the window across Retina / non-Retina displays.
            let cur_scale = window_backing_scale(win);
            let rescaled = cur_scale != fb.scale;
            if rescaled {
                fb = NativeFrameBuffer::new_hidpi(app.width, app.height, cur_scale);
            }
            if app.tick() || rescaled {
                app.render(&mut fb);
                let cg = make_cg_image(fb.width as usize, fb.height as usize, &fb.pixels, false);
                if !cg.is_null() {
                    let layer = msg0(view, "layer");
                    if !layer.is_null() {
                        msg1_f64(layer, "setContentsScale:", f64::from(fb.scale));
                        let _ = msg1_id(layer, "setContents:", cg);
                        if !ca_tx_cls.is_null() {
                            let _ = msg0(ca_tx_cls, "flush");
                        }
                    }
                    CGImageRelease(cg);
                }
            }
            let _ = msg0(frame_pool, "drain");
            std::thread::sleep(Duration::from_millis(16));
        }
        let _ = msg0(pool, "drain");
    }
    Ok(())
}
