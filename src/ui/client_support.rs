//! Minimal pure-Rust client support helpers (settings, gateway HTTP, JSON parsing).

use std::fs::OpenOptions;
use std::io::Write;
use crate::VpnError;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::live_relay::DEFAULT_LIVE_RELAY_WSS_URL;
use crate::vpn_l3_proto::KillSwitchMode;

pub const DEFAULT_API_BASE: &str = "https://blindvpn.io";
pub const DEFAULT_DESKTOP_API_BASE: &str = "https://blindvpn.io";
pub const DEFAULT_RELAY_WSS_URL: &str = "wss://blindvpn.io/vpn/api/relay";
pub const DEFAULT_OPS_LOCAL_ADDR: &str = "127.0.0.1:18100";
pub const OPS_LOCAL_HOSTNAME: &str = "blindops.localhost";
static CAP_SEQ: AtomicU64 = AtomicU64::new(1);


const BLINDVPN_ICON_SVG: &str = include_str!("../../desktop/assets/blindvpn.svg");

pub fn l3_fault_banner_for_mode(mode: KillSwitchMode) -> &'static str {
    match mode {
        KillSwitchMode::Off => {
            "L3 tunnel dropped unexpectedly (Kill-Switch Off -- raw ISP traffic is exposed). Click Reconnect or enable LAN-Safe Kill-Switch."
        }
        KillSwitchMode::Standard | KillSwitchMode::StrictLockdown => {
            "L3 tunnel dropped unexpectedly -- active Kill-Switch held non-tunnel egress closed. Click Reconnect."
        }
    }
}

fn resolve_env_url(env_var: &str, default_val: &str, trim_slash: bool) -> String {
    std::env::var(env_var)
        .ok()
        .map(|s| {
            let t = s.trim();
            if trim_slash {
                t.trim_end_matches('/').to_owned()
            } else {
                t.to_owned()
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_val.to_owned())
}

pub(crate) fn resolve_api_base() -> String {
    resolve_env_url("BLINDVPN_API_BASE", DEFAULT_DESKTOP_API_BASE, true)
}

pub(crate) fn resolve_relay_wss_url() -> String {
    resolve_env_url("BLINDVPN_RELAY_WSS", DEFAULT_LIVE_RELAY_WSS_URL, false)
}

fn resolve_curl_proto(url: &str) -> Result<&'static str, &'static str> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("invalid_api_base");
    }
    if url.starts_with("https://") {
        Ok("=https")
    } else if url.starts_with("http://127.0.0.1:") {
        Ok("=http")
    } else {
        Err("invalid_api_base")
    }
}

fn curl_binary() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

fn http_status_line(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        201 => "201 Created",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        402 => "402 Payment Required",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        409 => "409 Conflict",
        413 => "413 Payload Too Large",
        429 => "429 Too Many Requests",
        451 => "451 Unavailable For Legal Reasons",
        500 => "500 Internal Server Error",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        _ if (200..300).contains(&code) => "200 OK",
        _ if (400..500).contains(&code) => "400 Bad Request",
        _ => "502 Bad Gateway",
    }
}

fn proxy_gateway_request(
    api_base: &str,
    api_path: &str,
    post_payload: Option<&str>,
    timeout_s: &str,
) -> Result<(u16, String), &'static str> {
    let base = api_base.trim().trim_end_matches('/');
    let full_url = format!("{base}{api_path}");
    let proto = resolve_curl_proto(&full_url).map_err(|_| "invalid_api_base")?;
    let mut cmd = Command::new(curl_binary());
    crate::hide_windows_console(&mut cmd);
    cmd.args(["-sS", "--max-time", timeout_s, "--proto", proto]);
    if let Some(payload) = post_payload {
        cmd.args([
            "-H",
            "Content-Type: application/json",
            "-X",
            "POST",
            "--data-raw",
            payload,
        ]);
    }
    cmd.args(["-w", "\n%{http_code}", "--", &full_url])
        .stdin(Stdio::null());
    let out = cmd.output().map_err(|_| "launch_failed")?;
    if !out.status.success() {
        return Err("request_failed");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = match text.rsplit_once('\n') {
        Some((b, c)) => (b.trim(), c.trim().parse::<u16>().unwrap_or(502)),
        None => ("", text.trim().parse::<u16>().unwrap_or(502)),
    };
    Ok((code, body.to_owned()))
}

pub fn proxy_gateway_post(api_base: &str, api_path: &str, payload: &str) -> (&'static str, String) {
    match proxy_gateway_request(api_base, api_path, Some(payload), "10") {
        Err("invalid_api_base") => (
            "500 Internal Server Error",
            "{\"ok\":false,\"error\":\"invalid_api_base\",\"message\":\"BLINDVPN_API_BASE must use https:// (or http://127.0.0.1: for local tests).\"}".to_owned(),
        ),
        Err("launch_failed") => (
            "502 Bad Gateway",
            "{\"ok\":false,\"error\":\"gateway_unreachable\",\"message\":\"Unable to launch curl to reach BlindVPN gateway.\"}".to_owned(),
        ),
        Err(_) => (
            "502 Bad Gateway",
            "{\"ok\":false,\"error\":\"gateway_unreachable\",\"message\":\"BlindVPN gateway request failed or timed out.\"}".to_owned(),
        ),
        Ok((code, body)) if body.is_empty() => (
            http_status_line(code),
            "{\"ok\":false,\"error\":\"empty_gateway_response\"}".to_owned(),
        ),
        Ok((code, body)) => (http_status_line(code), body),
    }
}

pub(crate) fn proxy_gateway_get(api_base: &str, api_path: &str) -> Option<(&'static str, String)> {
    let (code, body) = proxy_gateway_request(api_base, api_path, None, "5").ok()?;
    if body.is_empty() || code != 200 {
        return None;
    }
    Some((http_status_line(code), body))
}

pub(crate) fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || !c.is_ascii() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn desktop_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("BLINDVPN_CONFIG_DIR") {
        let t = dir.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if cfg!(target_os = "windows") {
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(key) {
                let t = base.trim();
                if !t.is_empty() {
                    return PathBuf::from(t).join("BlindVPN");
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Ok(home) = std::env::var("HOME") {
            let t = home.trim();
            if !t.is_empty() {
                return PathBuf::from(t)
                    .join("Library")
                    .join("Application Support")
                    .join("BlindVPN");
            }
        }
    } else {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            let t = xdg.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join("blindvpn");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let t = home.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join(".config").join("blindvpn");
            }
        }
    }
    std::env::temp_dir().join("blindvpn-config")
}

pub fn desktop_settings_file_path() -> PathBuf {
    desktop_config_dir().join("settings.json")
}

pub fn decode_desktop_settings_json(raw: &str) -> Result<KillSwitchMode, VpnError> {
    if !json_object_well_formed(raw) {
        return Err(VpnError::InvalidInput);
    }
    let val = extract_json_str(raw, "kill_switch").ok_or(VpnError::InvalidInput)?;
    KillSwitchMode::parse_str(&val)
}

pub fn encode_desktop_settings_json(mode: KillSwitchMode) -> String {
    format!("{{\"kill_switch\":\"{}\"}}\n", mode.as_str())
}

pub fn read_desktop_kill_switch_setting(path: &Path) -> KillSwitchMode {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return KillSwitchMode::Off;
    };
    decode_desktop_settings_json(&raw).unwrap_or(KillSwitchMode::Off)
}

pub fn write_desktop_kill_switch_setting(path: &Path, mode: KillSwitchMode) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return false;
    }
    let seq = CAP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".settings.{}.{}.tmp",
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let body = encode_desktop_settings_json(mode);
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(mut f) = opts.open(&tmp_path) else {
        return false;
    };
    if f.write_all(body.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    drop(f);
    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    true
}

pub fn ensure_linux_desktop_icon_at(home: &Path) {
    let icon_dir = home
        .join(".local")
        .join("share")
        .join("icons")
        .join("hicolor")
        .join("scalable")
        .join("apps");
    let icon_path = icon_dir.join("blindvpn.svg");
    if !icon_path.exists() {
        let _ = std::fs::create_dir_all(&icon_dir);
        let _ = std::fs::write(&icon_path, BLINDVPN_ICON_SVG.as_bytes());
    }
    let desktop_path = home
        .join(".local")
        .join("share")
        .join("applications")
        .join("blindvpn.desktop");
    if let Ok(text) = std::fs::read_to_string(&desktop_path) {
        let mut updated = text.clone();
        if !updated.lines().any(|l| l.trim_start().starts_with("Icon=")) {
            if !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str("Icon=blindvpn\n");
        }
        updated = updated
            .replace(
                "Comment=2-Hop Privacy & Zero-rANS Speed Boost",
                "Comment=Privacy that makes your internet better (A blindlabs.ai product)",
            )
            .replace(
                "Comment=Zero-dependency post-quantum L3 VPN Client",
                "Comment=Privacy that makes your internet better (A blindlabs.ai product)",
            )
            .replace(
                "Comment=Private 2-Hop VPN",
                "Comment=Privacy that makes your internet better (A blindlabs.ai product)",
            );
        if updated != text {
            let _ = std::fs::write(&desktop_path, updated.as_bytes());
        }
    }
}

fn find_json_value_start<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut offset = 0usize;
    while let Some(rel) = body.get(offset..)?.find(&needle) {
        let after = offset.checked_add(rel)?.checked_add(needle.len())?;
        let rest = body.get(after..)?.trim_start();
        if let Some(val) = rest.strip_prefix(':') {
            return Some(val.trim_start());
        }
        offset = after;
    }
    None
}

pub fn extract_json_str(body: &str, key: &str) -> Option<String> {
    let val = find_json_value_start(body, key)?;
    let inner = val.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                return None;
            }
        } else {
            out.push(ch);
        }
    }
    None
}

pub(crate) fn extract_json_bool(body: &str, key: &str) -> Option<bool> {
    let val = find_json_value_start(body, key)?;
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn extract_json_u64(body: &str, key: &str) -> Option<u64> {
    let val = find_json_value_start(body, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn mask_account_digits(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
        let last4 = digits.get(digits.len() - 4..)?;
        Some(format!("****-****-****-{last4}"))
    } else {
        None
    }
}

pub(crate) fn mask_from_response(resp: &str) -> Option<String> {
    if let Some(last4) = extract_json_str(resp, "masked_last4") {
        let clean: String = last4.chars().filter(|c| c.is_ascii_digit()).collect();
        if clean.len() == 4 {
            return Some(format!("****-****-****-{clean}"));
        }
    }
    if let Some(masked) = extract_json_str(resp, "masked_account") {
        if !masked.trim().is_empty() {
            return Some(masked.trim().to_owned());
        }
    }
    if let Some(acct) = extract_json_str(resp, "account_number") {
        return mask_account_digits(&acct);
    }
    None
}

fn json_object_well_formed(raw: &str) -> bool {
    let s = raw.trim();
    if !(s.starts_with('{') && s.ends_with('}')) {
        return false;
    }
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if in_str {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
        } else {
            match ch {
                '"' => in_str = true,
                '{' => depth += 1,
                '}' => { depth -= 1; if depth < 0 { return false; } }
                _ => {}
            }
        }
    }
    !in_str && depth == 0
}
