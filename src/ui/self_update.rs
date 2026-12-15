#![forbid(unsafe_code)]

//! Fail-closed SHA-256 verified self-updater for BlindVPN binaries.
//!
//! Download origin is strictly pinned to `https://` (or `http://127.0.0.1:<port>`
//! for local loopback tests) and is never controlled by white-label manifests.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::sha256_hkdf::{ct_eq_32, sha256};
use crate::{hex_decode, hex_encode};

pub const MAX_UPDATE_BINARY_BYTES: u64 = 32 * 1024 * 1024;
pub const MIN_UPDATE_BINARY_BYTES_PROD: u64 = 1024;
pub const MIN_UPDATE_BINARY_BYTES_TEST: u64 = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub supported: bool,
    pub update_available: bool,
    pub current_sha256: String,
    pub latest_sha256: String,
    pub artifact: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateApplyResult {
    pub updated: bool,
    pub already_latest: bool,
    pub sha256: String,
}

pub fn platform_artifact_name() -> Option<&'static str> {
    platform_artifact_name_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn platform_artifact_name_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("blindvpn-linux-x86_64"),
        ("linux", "aarch64") => Some("blindvpn-linux-aarch64"),
        ("windows", "x86_64") => Some("blindvpn-windows-x86_64.exe"),
        ("macos", "aarch64") => Some("blindvpn-macos-arm64"),
        ("macos", "x86_64") => Some("blindvpn-macos-x86_64"),
        _ => None,
    }
}

fn validate_url_proto(url: &str) -> Result<&'static str, &'static str> {
    if url.is_empty()
        || url.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || url.contains('?')
        || url.contains('#')
        || url.contains('@')
        || url.contains('\\')
    {
        return Err("invalid_download_origin");
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.starts_with('.') {
            return Err("invalid_download_origin");
        }
        if let Some((host, port)) = authority.split_once(':') {
            if host.is_empty() || port.is_empty() || port.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return Err("invalid_download_origin");
            }
        }
        Ok("=https")
    } else if let Some(rest) = url.strip_prefix("http://127.0.0.1:") {
        let port = rest.split('/').next().unwrap_or("");
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().is_none_or(|p| p == 0)
        {
            return Err("invalid_download_origin");
        }
        Ok("=http")
    } else {
        Err("invalid_download_origin")
    }
}

pub fn downloads_base_from_api_base(api_base: &str) -> Result<String, &'static str> {
    let trimmed = api_base.trim().trim_end_matches('/');
    validate_url_proto(trimmed)?;
    if trimmed.contains("blindlabs.ai") {
        Ok(format!("{trimmed}/vpn/downloads"))
    } else {
        Ok(format!("{trimmed}/downloads"))
    }
}

fn is_safe_artifact_name(artifact: &str) -> bool {
    !artifact.is_empty()
        && artifact.len() <= 128
        && !artifact.contains("..")
        && artifact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn parse_sha256sums_for_artifact(sums_text: &str, artifact: &str) -> Option<String> {
    if !is_safe_artifact_name(artifact) {
        return None;
    }
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let fname = file.strip_prefix('*').unwrap_or(file);
        if fname == artifact
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_file_bytes(path: &Path) -> Result<[u8; 32], String> {
    let meta = fs::metadata(path).map_err(|e| format!("missing_file: {e}"))?;
    if !meta.is_file() {
        return Err("not_a_regular_file".to_owned());
    }
    if meta.len() > MAX_UPDATE_BINARY_BYTES {
        return Err("file_too_large".to_owned());
    }
    let f = File::open(path).map_err(|e| format!("open_failed: {e}"))?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.take(MAX_UPDATE_BINARY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read_failed: {e}"))?;
    if (buf.len() as u64) > MAX_UPDATE_BINARY_BYTES {
        return Err("file_too_large".to_owned());
    }
    Ok(sha256(&buf))
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let digest = sha256_file_bytes(path)?;
    Ok(hex_encode(&digest))
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let raw = hex_decode(hex_str).ok()?;
    let mut out = [0u8; 32];
    if raw.len() != 32 {
        return None;
    }
    out.copy_from_slice(&raw);
    Some(out)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    match (decode_hex_32(a), decode_hex_32(b)) {
        (Some(da), Some(db)) => ct_eq_32(&da, &db),
        _ => false,
    }
}

fn curl_binary() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

fn fetch_text_curl(url: &str, timeout_secs: &str) -> Result<String, String> {
    let proto = validate_url_proto(url).map_err(str::to_owned)?;
    let mut cmd = Command::new(curl_binary());
    crate::hide_windows_console(&mut cmd);
    let out = cmd
        .args([
            "-sS",
            "-L",
            "--max-redirs",
            "5",
            "--max-time",
            timeout_secs,
            "--proto",
            proto,
            "--proto-redir",
            proto,
            "-w",
            "\n%{http_code}",
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("curl_spawn_failed: {e}"))?;
    if !out.status.success() {
        return Err("curl_fetch_failed".to_owned());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = match text.rsplit_once('\n') {
        Some((b, c)) => (b, c.trim().parse::<u16>().unwrap_or(0)),
        None => ("", text.trim().parse::<u16>().unwrap_or(0)),
    };
    if code != 200 {
        return Err(format!("http_status_{code}"));
    }
    Ok(body.to_owned())
}

fn download_file_curl(url: &str, dest: &Path, timeout_secs: &str) -> Result<&'static str, String> {
    let proto = validate_url_proto(url).map_err(str::to_owned)?;
    let dest_str = dest
        .to_str()
        .ok_or_else(|| "non_utf8_target_path".to_owned())?;
    let mut cmd = Command::new(curl_binary());
    crate::hide_windows_console(&mut cmd);
    let out = cmd
        .args([
            "-sS",
            "-L",
            "--max-redirs",
            "5",
            "--max-time",
            timeout_secs,
            "--proto",
            proto,
            "--proto-redir",
            proto,
            "-w",
            "%{http_code}",
            "-o",
            dest_str,
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(dest);
            format!("curl_spawn_failed: {e}")
        })?;
    if !out.status.success() {
        let _ = fs::remove_file(dest);
        return Err("download_failed".to_owned());
    }
    let code = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    if code != 200 {
        let _ = fs::remove_file(dest);
        return Err(format!("http_status_{code}"));
    }
    Ok(proto)
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub fn check_for_update_at(
    downloads_base: &str,
    current_exe: &Path,
    artifact: &str,
) -> UpdateCheckResult {
    let base = downloads_base.trim().trim_end_matches('/');
    let mut res = UpdateCheckResult {
        supported: true,
        update_available: false,
        current_sha256: String::new(),
        latest_sha256: String::new(),
        artifact: artifact.to_owned(),
        error: None,
    };
    if !is_safe_artifact_name(artifact) {
        res.error = Some("invalid_artifact".to_owned());
        return res;
    }
    if let Err(e) = validate_url_proto(base) {
        res.error = Some(e.to_owned());
        return res;
    }
    match sha256_file_hex(current_exe) {
        Ok(h) => res.current_sha256 = h,
        Err(e) => {
            res.error = Some(e);
            return res;
        }
    }
    let sums_url = format!("{base}/SHA256SUMS");
    let sums_text = match fetch_text_curl(&sums_url, "6") {
        Ok(s) => s,
        Err(e) => {
            res.error = Some(e);
            return res;
        }
    };
    let Some(latest) = parse_sha256sums_for_artifact(&sums_text, artifact) else {
        res.error = Some("artifact_not_in_sha256sums".to_owned());
        return res;
    };
    res.update_available = !ct_eq_hex(&res.current_sha256, &latest);
    res.latest_sha256 = latest;
    res
}

pub fn apply_verified_update_to_path(
    downloads_base: &str,
    target_exe: &Path,
    artifact: &str,
    expected_sha256: Option<&str>,
    run_selftest: bool,
) -> Result<UpdateApplyResult, String> {
    let base = downloads_base.trim().trim_end_matches('/');
    validate_url_proto(base).map_err(str::to_owned)?;
    if !is_safe_artifact_name(artifact) {
        return Err("invalid_artifact".to_owned());
    }
    let sums_url = format!("{base}/SHA256SUMS");
    let sums_text = fetch_text_curl(&sums_url, "10")?;
    let latest_sha256 = parse_sha256sums_for_artifact(&sums_text, artifact)
        .ok_or_else(|| "artifact_not_in_sha256sums".to_owned())?;
    let expected_bytes = decode_hex_32(&latest_sha256)
        .ok_or_else(|| "invalid_latest_sha256".to_owned())?;

    if let Some(exp) = expected_sha256 {
        if !ct_eq_hex(exp.trim(), &latest_sha256) {
            return Err("expected_sha256_mismatch".to_owned());
        }
    }

    if let Ok(cur_hex) = sha256_file_hex(target_exe) {
        if ct_eq_hex(&cur_hex, &latest_sha256) {
            return Ok(UpdateApplyResult {
                updated: false,
                already_latest: true,
                sha256: latest_sha256,
            });
        }
    }

    let tmp_path = sibling_with_suffix(target_exe, ".update.tmp");
    let _ = fs::remove_file(&tmp_path);

    let bin_url = format!("{base}/{artifact}");
    let proto = download_file_curl(&bin_url, &tmp_path, "60")?;
    let min_bytes = if proto == "=https" {
        MIN_UPDATE_BINARY_BYTES_PROD
    } else {
        MIN_UPDATE_BINARY_BYTES_TEST
    };

    let dl_meta = fs::metadata(&tmp_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("tmp_metadata_failed: {e}")
    })?;
    if !dl_meta.is_file()
        || dl_meta.len() < min_bytes
        || dl_meta.len() > MAX_UPDATE_BINARY_BYTES
    {
        let _ = fs::remove_file(&tmp_path);
        return Err("invalid_download_size".to_owned());
    }

    let got_bytes = sha256_file_bytes(&tmp_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        e
    })?;
    if !ct_eq_32(&got_bytes, &expected_bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err("sha256_mismatch".to_owned());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod_failed: {e}"));
        }
    }

    if run_selftest {
        let mut st_cmd = Command::new(&tmp_path);
        crate::hide_windows_console(&mut st_cmd);
        let status = st_cmd
            .arg("selftest")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(status, Ok(st) if st.success()) {
            let _ = fs::remove_file(&tmp_path);
            return Err("selftest_failed".to_owned());
        }
    }

    #[cfg(unix)]
    {
        if let Err(e) = fs::rename(&tmp_path, target_exe) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename_failed: {e}"));
        }
    }

    #[cfg(windows)]
    {
        let old_path = sibling_with_suffix(target_exe, ".old");
        let _ = fs::remove_file(&old_path);
        if target_exe.exists() {
            if let Err(e) = fs::rename(target_exe, &old_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("backup_rename_failed: {e}"));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, target_exe) {
            let _ = fs::rename(&old_path, target_exe);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename_failed: {e}"));
        }
    }

    Ok(UpdateApplyResult {
        updated: true,
        already_latest: false,
        sha256: latest_sha256,
    })
}

pub fn cleanup_stale_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let old_path = sibling_with_suffix(&exe, ".old");
        if old_path.exists() {
            let _ = fs::remove_file(&old_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_artifact_maps_all_five_desktop_targets_and_rejects_unknown() {
        assert_eq!(
            platform_artifact_name_for("linux", "x86_64"),
            Some("blindvpn-linux-x86_64")
        );
        assert_eq!(
            platform_artifact_name_for("linux", "aarch64"),
            Some("blindvpn-linux-aarch64")
        );
        assert_eq!(
            platform_artifact_name_for("windows", "x86_64"),
            Some("blindvpn-windows-x86_64.exe")
        );
        assert_eq!(
            platform_artifact_name_for("macos", "aarch64"),
            Some("blindvpn-macos-arm64")
        );
        assert_eq!(
            platform_artifact_name_for("macos", "x86_64"),
            Some("blindvpn-macos-x86_64")
        );
        assert_eq!(platform_artifact_name_for("freebsd", "x86_64"), None);
        assert_ne!(
            platform_artifact_name_for("macos", "aarch64"),
            platform_artifact_name_for("macos", "x86_64")
        );
    }
}
