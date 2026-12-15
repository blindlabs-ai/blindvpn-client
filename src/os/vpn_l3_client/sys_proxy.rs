use std::net::SocketAddr;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[cfg(target_os = "macos")]
use super::consts::MACOS_PROXY_BYPASS;
#[cfg(target_os = "windows")]
use super::consts::{WINDOWS_INET_KEY, WINDOWS_PROXY_BYPASS};
use super::types::SystemProxyGuard;

static WININET_REFRESH_HOOK: OnceLock<fn()> = OnceLock::new();

/// Registers an optional safe callback invoked after Windows registry proxy
/// updates so binary callers can notify WinINET (`InternetSetOptionW`) while
/// keeping `src/lib.rs` 100% `#![forbid(unsafe_code)]`.
pub fn set_wininet_refresh_hook(f: fn()) {
    let _ = WININET_REFRESH_HOOK.set(f);
}


#[cfg(target_os = "windows")]
fn trigger_wininet_refresh_hook() {
    if let Some(f) = WININET_REFRESH_HOOK.get() {
        f();
    }
}

#[cfg(target_os = "windows")]
fn disable_windows_proxy_registry() {
    let mut cmd = Command::new("reg.exe");
    crate::hide_windows_console(&mut cmd);
    let _ = cmd
        .args([
            "add",
            WINDOWS_INET_KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    trigger_wininet_refresh_hook();
}

fn is_blindvpn_socks_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    let Some(port_str) = lower.strip_prefix("socks=127.0.0.1:") else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Returns `true` only when Windows `reg.exe query ... /v ProxyServer` output
/// matches a BlindVPN-owned loopback SOCKS5 setting (`socks=127.0.0.1:<port>`).
pub fn is_blindvpn_windows_proxy_reg(reg_stdout: &str) -> bool {
    for line in reg_stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() == 1 && is_blindvpn_socks_value(tokens[0]) {
            return true;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("ProxyServer")
            && tokens[1].starts_with("REG_")
            && is_blindvpn_socks_value(tokens[2])
        {
            return true;
        }
    }
    false
}

/// Returns `true` only when macOS `networksetup -getsocksfirewallproxy <svc>`
/// reports both `Enabled: Yes` and `Server: 127.0.0.1`.
pub fn is_blindvpn_macos_proxy_status(stdout: &str) -> bool {
    let mut enabled = false;
    let mut loopback_server = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Enabled:") {
            enabled = val.trim().eq_ignore_ascii_case("Yes");
        } else if let Some(val) = trimmed.strip_prefix("Server:") {
            loopback_server = val.trim() == "127.0.0.1";
        }
    }
    enabled && loopback_server
}

#[cfg(target_os = "macos")]
fn list_macos_network_services() -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|svc| !svc.is_empty() && !svc.starts_with('*'))
        .map(str::to_owned)
        .collect()
}

/// Crash-safe startup recovery: clears a stale BlindVPN loopback SOCKS5 proxy
/// left behind by a prior crash without ever touching a user's corporate proxy.
pub fn clear_stale_system_proxy() {
    if std::env::var("BLINDVPN_DISABLE_SYSTEM_PROXY").ok().as_deref() == Some("1") {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        let mut q_cmd = Command::new("reg.exe");
        crate::hide_windows_console(&mut q_cmd);
        if let Ok(out) = q_cmd
            .args(["query", WINDOWS_INET_KEY, "/v", "ProxyServer"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success()
                && is_blindvpn_windows_proxy_reg(&String::from_utf8_lossy(&out.stdout))
            {
                disable_windows_proxy_registry();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for svc in list_macos_network_services() {
            if let Ok(out) = Command::new("/usr/sbin/networksetup")
                .args(["-getsocksfirewallproxy", &svc])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                if out.status.success()
                    && is_blindvpn_macos_proxy_status(&String::from_utf8_lossy(&out.stdout))
                {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setsocksfirewallproxystate", &svc, "off"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }
}

/// RAII OS-level system SOCKS5 proxy guard for Windows and macOS so clicking
/// Connect routes desktop browsers and apps automatically with zero manual
/// proxy setup, and cleanly restores prior OS proxy settings on Disconnect/Drop.

impl SystemProxyGuard {
    /// Returns `true` when OS system SOCKS5 proxy was enabled by this guard.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Enables OS system SOCKS5 proxy pointing at `socks_addr` (`127.0.0.1:<port>`)
    /// on Windows and macOS with localhost bypass domains. Returns `None` on
    /// Linux or when disabled for tests.
    pub fn enable(socks_addr: &str) -> Option<Self> {
        if std::env::var("BLINDVPN_DISABLE_SYSTEM_PROXY").ok().as_deref() == Some("1") {
            return None;
        }
        let sa: SocketAddr = socks_addr.parse().ok()?;
        if !sa.ip().is_loopback() || sa.port() == 0 {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            let proxy_val = format!("socks={}:{}", sa.ip(), sa.port());
            let mut c1 = Command::new("reg.exe");
            crate::hide_windows_console(&mut c1);
            let ok1 = c1
                .args([
                    "add",
                    WINDOWS_INET_KEY,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &proxy_val,
                    "/f",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            let ok_override = ok1 && {
                let mut c_ov = Command::new("reg.exe");
                crate::hide_windows_console(&mut c_ov);
                c_ov
                    .args([
                        "add",
                        WINDOWS_INET_KEY,
                        "/v",
                        "ProxyOverride",
                        "/t",
                        "REG_SZ",
                        "/d",
                        WINDOWS_PROXY_BYPASS,
                        "/f",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            };
            if ok1 && ok_override {
                let mut c2 = Command::new("reg.exe");
                crate::hide_windows_console(&mut c2);
                let ok2 = c2
                    .args([
                        "add",
                        WINDOWS_INET_KEY,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "1",
                        "/f",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if ok2 {
                    trigger_wininet_refresh_hook();
                    return Some(Self { active: true });
                }
            }
            return None;
        }
        #[cfg(target_os = "macos")]
        {
            let host = sa.ip().to_string();
            let port = sa.port().to_string();
            let mut applied = Vec::new();
            for svc in list_macos_network_services() {
                let ok1 = Command::new("/usr/sbin/networksetup")
                    .args(["-setsocksfirewallproxy", &svc, &host, &port])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                let ok_bypass = ok1
                    && Command::new("/usr/sbin/networksetup")
                        .arg("-setproxybypassdomains")
                        .arg(&svc)
                        .args(MACOS_PROXY_BYPASS)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                if ok1 && ok_bypass {
                    let ok2 = Command::new("/usr/sbin/networksetup")
                        .args(["-setsocksfirewallproxystate", &svc, "on"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success());
                    if ok2 {
                        applied.push(svc);
                    }
                }
            }
            if applied.is_empty() {
                return None;
            }
            return Some(Self {
                active: true,
                services: applied,
            });
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = sa;
            None
        }
    }

    /// Reverts the OS system SOCKS5 proxy back to disabled.
    pub fn disable(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        #[cfg(target_os = "windows")]
        {
            disable_windows_proxy_registry();
        }
        #[cfg(target_os = "macos")]
        {
            for svc in self.services.drain(..) {
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setsocksfirewallproxystate", &svc, "off"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.disable();
    }
}
