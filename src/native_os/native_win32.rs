//! Direct Win32 native window host for Maat Native BlindVPN (Zero Chromium / Zero WebView2).
//!
//! Links only standard Windows system libraries (`user32`, `gdi32`, `kernel32`),
//! embeds the native BlindVPN shield icon via `CreateIconIndirect` + `WM_SETICON`,
//! blits `NativeFrameBuffer` with `StretchDIBits`, runs frameless (`WS_POPUP`) with the app's
//! own titlebar (caption drag via `WM_NCLBUTTONDOWN`/`HTCAPTION`, `SW_MINIMIZE`, close),
//! and exits cleanly on `WM_CLOSE`.

#![cfg(target_os = "windows")]

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

use blindvpn::maat_native_canvas::{render_app_icon_argb, NativeFrameBuffer};
use blindvpn::maat_native_ui::{
    NativeCockpitApp, NativeEvent, WindowAction, DEFAULT_NATIVE_H, DEFAULT_NATIVE_W,
};

type Hwnd = *mut c_void;
type Hinstance = *mut c_void;
type Hicon = *mut c_void;
type Hcursor = *mut c_void;
type Hbrush = *mut c_void;
type Hdc = *mut c_void;
type Hbitmap = *mut c_void;
type Hglobal = *mut c_void;
type Wparam = usize;
type Lparam = isize;
type Lresult = isize;
type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

// Frameless popup: the app draws its own integrated titlebar + minimize/close chrome.
const WS_POPUP: u32 = 0x8000_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const FRAMELESS_STYLE: u32 = WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SW_SHOW: i32 = 5;
const SW_MINIMIZE: i32 = 6;
const WM_PAINT: u32 = 0x000F;
const WM_NCLBUTTONDOWN: u32 = 0x00A1;
const HTCAPTION: Wparam = 2;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_CLOSE: u32 = 0x0010;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const VK_BACK: usize = 0x08;
const VK_RETURN: usize = 0x0D;
const VK_CONTROL: i32 = 0x11;
const PM_REMOVE: u32 = 0x0001;
const CF_TEXT: u32 = 1;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const IDC_ARROW: *const u16 = 32512 as *const u16;

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: Wparam,
    lparam: Lparam,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    wnd_proc: WndProc,
    cls_extra: i32,
    wnd_extra: i32,
    hinstance: Hinstance,
    hicon: Hicon,
    hcursor: Hcursor,
    hbr_background: Hbrush,
    menu_name: *const u16,
    class_name: *const u16,
    hicon_sm: Hicon,
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_pels: i32,
    y_pels: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [u32; 1],
}

#[repr(C)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: Hbitmap,
    hbm_color: Hbitmap,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Hinstance;
    fn GlobalLock(hmem: Hglobal) -> *const c_void;
    fn GlobalUnlock(hmem: Hglobal) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: *mut c_void,
        instance: Hinstance,
        param: *mut c_void,
    ) -> Hwnd;
    fn AdjustWindowRectEx(rect: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn ReleaseCapture() -> i32;
    fn ValidateRect(hwnd: Hwnd, rect: *const Rect) -> i32;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn PostQuitMessage(code: i32);
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wp: Wparam, lp: Lparam) -> Lresult;
    fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, fmin: u32, fmax: u32, remove: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> Lresult;
    fn LoadCursorW(inst: Hinstance, name: *const u16) -> Hcursor;
    fn GetDC(hwnd: Hwnd) -> Hdc;
    fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
    fn GetKeyState(vk: i32) -> i16;
    fn OpenClipboard(hwnd: Hwnd) -> i32;
    fn GetClipboardData(fmt: u32) -> Hglobal;
    fn CloseClipboard() -> i32;
    fn CreateIconIndirect(info: *const IconInfo) -> Hicon;
    fn SendMessageW(hwnd: Hwnd, msg: u32, wp: Wparam, lp: Lparam) -> Lresult;
    fn SetProcessDPIAware() -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn StretchDIBits(
        hdc: Hdc,
        dx: i32,
        dy: i32,
        dw: i32,
        dh: i32,
        sx: i32,
        sy: i32,
        sw: i32,
        sh: i32,
        bits: *const c_void,
        bmi: *const BitmapInfo,
        usage: u32,
        rop: u32,
    ) -> i32;
    fn CreateBitmap(w: i32, h: i32, planes: u32, bpp: u32, bits: *const c_void) -> Hbitmap;
    fn DeleteObject(obj: *mut c_void) -> i32;
}

thread_local! {
    static PENDING_EVENTS: RefCell<Vec<NativeEvent>> = const { RefCell::new(Vec::new()) };
    static NEEDS_PAINT: RefCell<bool> = const { RefCell::new(true) };
}

fn push_ev(ev: NativeEvent) {
    PENDING_EVENTS.with(|q| q.borrow_mut().push(ev));
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_win32_clipboard(hwnd: Hwnd) -> Option<String> {
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return None;
        }
        let h = GetClipboardData(CF_TEXT);
        let mut out = None;
        if !h.is_null() {
            let ptr = GlobalLock(h) as *const u8;
            if !ptr.is_null() {
                let mut len = 0usize;
                while len < 512 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let s = String::from_utf8_lossy(slice).trim().to_owned();
                if !s.is_empty() {
                    out = Some(s);
                }
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        out
    }
}

fn create_native_hicon(size: u32) -> Hicon {
    let pixels = render_app_icon_argb(size);
    let mask = vec![0u8; ((size * size + 7) / 8) as usize];
    unsafe {
        let color_bmp = CreateBitmap(
            size as i32,
            size as i32,
            1,
            32,
            pixels.as_ptr() as *const c_void,
        );
        let mask_bmp = CreateBitmap(
            size as i32,
            size as i32,
            1,
            1,
            mask.as_ptr() as *const c_void,
        );
        let info = IconInfo {
            f_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask: mask_bmp,
            hbm_color: color_bmp,
        };
        let icon = CreateIconIndirect(&info);
        if !color_bmp.is_null() {
            DeleteObject(color_bmp);
        }
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp);
        }
        icon
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wp: Wparam, lp: Lparam) -> Lresult {
    match msg {
        WM_CLOSE => {
            push_ev(NativeEvent::Close);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            push_ev(NativeEvent::Close);
            PostQuitMessage(0);
            0
        }
        WM_PAINT => {
            ValidateRect(hwnd, null());
            NEEDS_PAINT.with(|p| *p.borrow_mut() = true);
            0
        }
        WM_SIZE => {
            let w = (lp & 0xFFFF) as u16;
            let h = ((lp >> 16) & 0xFFFF) as u16;
            if w > 0 && h > 0 {
                push_ev(NativeEvent::Resize { w, h });
            }
            0
        }
        WM_MOUSEMOVE => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            push_ev(NativeEvent::PointerMove { x, y });
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            push_ev(NativeEvent::MouseDown { x, y });
            0
        }
        WM_LBUTTONUP => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            push_ev(NativeEvent::MouseUp { x, y });
            0
        }
        WM_KEYDOWN => {
            let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
            if ctrl && wp == b'V' as usize {
                if let Some(clip) = read_win32_clipboard(hwnd) {
                    push_ev(NativeEvent::Paste(clip));
                }
            } else if wp == VK_BACK {
                push_ev(NativeEvent::Backspace);
            } else if wp == VK_RETURN {
                push_ev(NativeEvent::Enter);
            }
            0
        }
        WM_CHAR => {
            if let Some(ch) = char::from_u32(wp as u32) {
                if ch.is_ascii() && !ch.is_ascii_control() {
                    push_ev(NativeEvent::Char(ch));
                }
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

pub fn run_native_win32_desktop() -> Result<(), String> {
    unsafe {
        let _ = SetProcessDPIAware();
    }
    let class_w = to_wide("BlindVPNMaatNative");
    let title_w = to_wide("BlindVPN");
    let icon_big = create_native_hicon(32);
    let icon_sm = create_native_hicon(16);

    let hwnd = unsafe {
        let hinst = GetModuleHandleW(null());
        let wc = WndClassExW {
            cb_size: std::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            wnd_proc,
            cls_extra: 0,
            wnd_extra: 0,
            hinstance: hinst,
            hicon: icon_big,
            hcursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbr_background: null_mut(),
            menu_name: null(),
            class_name: class_w.as_ptr(),
            hicon_sm: icon_sm,
        };
        RegisterClassExW(&wc);
        let mut rect = Rect {
            left: 0,
            top: 0,
            right: i32::from(DEFAULT_NATIVE_W),
            bottom: i32::from(DEFAULT_NATIVE_H),
        };
        AdjustWindowRectEx(&mut rect, FRAMELESS_STYLE, 0, 0);
        let (win_w, win_h) = (rect.right - rect.left, rect.bottom - rect.top);
        let pos_x = ((GetSystemMetrics(SM_CXSCREEN) - win_w) / 2).max(0);
        let pos_y = ((GetSystemMetrics(SM_CYSCREEN) - win_h) / 2).max(0);
        let w = CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            FRAMELESS_STYLE,
            pos_x,
            pos_y,
            rect.right - rect.left,
            rect.bottom - rect.top,
            null_mut(),
            null_mut(),
            hinst,
            null_mut(),
        );
        if w.is_null() {
            return Err("Win32 CreateWindowExW failed".to_owned());
        }
        if !icon_big.is_null() {
            SendMessageW(w, WM_SETICON, 1, icon_big as Lparam);
        }
        if !icon_sm.is_null() {
            SendMessageW(w, WM_SETICON, 0, icon_sm as Lparam);
        }
        ShowWindow(w, SW_SHOW);
        w
    };

    let mut app = NativeCockpitApp::new(None, None, true);
    let mut fb = NativeFrameBuffer::new(u32::from(DEFAULT_NATIVE_W), u32::from(DEFAULT_NATIVE_H));
    let mut msg = Msg {
        hwnd: null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: Point { x: 0, y: 0 },
    };

    while !app.should_quit() {
        unsafe {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let drained: Vec<NativeEvent> = PENDING_EVENTS.with(|q| q.borrow_mut().drain(..).collect());
        for ev in drained {
            app.handle_event(ev);
            match app.take_window_action() {
                WindowAction::None => {}
                WindowAction::Drag => unsafe {
                    // Hand the press to the system move loop as if it hit a native caption.
                    ReleaseCapture();
                    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                    NEEDS_PAINT.with(|p| *p.borrow_mut() = true);
                },
                WindowAction::Minimize => unsafe {
                    ShowWindow(hwnd, SW_MINIMIZE);
                },
                WindowAction::Close => unsafe {
                    PostQuitMessage(0);
                },
            }
        }
        if app.should_quit() {
            break;
        }
        let repaint = NEEDS_PAINT.with(|p| std::mem::replace(&mut *p.borrow_mut(), false));
        if app.tick() || repaint {
            app.render(&mut fb);
            unsafe {
                let hdc = GetDC(hwnd);
                if !hdc.is_null() {
                    let bmi = BitmapInfo {
                        header: BitmapInfoHeader {
                            size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                            width: fb.width as i32,
                            height: -(fb.height as i32),
                            planes: 1,
                            bit_count: 32,
                            compression: BI_RGB,
                            size_image: 0,
                            x_pels: 0,
                            y_pels: 0,
                            clr_used: 0,
                            clr_important: 0,
                        },
                        colors: [0],
                    };
                    StretchDIBits(
                        hdc,
                        0,
                        0,
                        fb.width as i32,
                        fb.height as i32,
                        0,
                        0,
                        fb.width as i32,
                        fb.height as i32,
                        fb.pixels.as_ptr() as *const c_void,
                        &bmi,
                        DIB_RGB_COLORS,
                        SRCCOPY,
                    );
                    ReleaseDC(hwnd, hdc);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(16));
    }
    unsafe {
        DestroyWindow(hwnd);
    }
    Ok(())
}
