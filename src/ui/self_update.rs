#![forbid(unsafe_code)]

//! Fail-closed SHA-256 verified self-updater for BlindVPN binaries.
//!
//! Download origin is strictly pinned to `https://` (or `http://127.0.0.1:<port>`
//! for local loopback tests) and is never controlled by white-label manifests.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static UPDATE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

const ALLOWED_UPDATE_HTTPS_HOSTS: &[&str] = &[
    "blindvpn.io",
    "www.blindvpn.io",
    "blindvpn.lol",
    "www.blindvpn.lol",
    "blindlabs.ai",
    "api.blindlabs.ai",
];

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
        let host = match authority.split_once(':') {
            Some((h, port)) => {
                if h.is_empty() || port != "443" {
                    return Err("invalid_download_origin");
                }
                h
            }
            None => authority,
        };
        let pinned = ALLOWED_UPDATE_HTTPS_HOSTS
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed));
        if !pinned {
            return Err("invalid_download_origin");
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

/// Returns `true` iff `url` matches a pinned BlindVPN update origin
/// (`https://blindvpn.lol`, `https://blindlabs.ai`, or explicit loopback test port).
pub fn is_allowed_update_origin(url: &str) -> bool {
    validate_url_proto(url.trim().trim_end_matches('/')).is_ok()
}

/// Returns `true` when `path` resides inside a macOS `.app/Contents/MacOS/` bundle.
/// In-place single-Mach-O replacement would invalidate `Contents/_CodeSignature/CodeResources`
/// and must be rejected in favor of a full signed/notarized `.dmg`/`.app` update.
pub fn is_inside_macos_app_bundle(path: &Path) -> bool {
    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.len() < 3 {
        return false;
    }
    for i in 0..=parts.len() - 3 {
        let app_seg = &parts[i];
        let is_app = app_seg.len() > 4
            && app_seg[app_seg.len() - 4..].eq_ignore_ascii_case(".app");
        if is_app
            && parts[i + 1].eq_ignore_ascii_case("Contents")
            && parts[i + 2].eq_ignore_ascii_case("MacOS")
        {
            return true;
        }
    }
    false
}

/// Extracts `TeamIdentifier=<TEAM_ID>` from `codesign -dv --verbose=4` stderr output.
pub fn parse_codesign_team_id(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("TeamIdentifier=") {
            let tid = rest.trim();
            if !tid.is_empty()
                && !tid.eq_ignore_ascii_case("not set")
                && tid.len() <= 32
                && tid.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Some(tid.to_owned());
            }
        }
    }
    None
}

/// Validates a parsed `codesign -dv` Team ID against an optional pinned Apple Team ID.
pub fn verify_codesign_team_id(
    codesign_output: &str,
    expected_team_id: Option<&str>,
) -> Result<(), String> {
    let Some(expected) = expected_team_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let actual = parse_codesign_team_id(codesign_output)
        .ok_or_else(|| "macos_codesign_missing_team_id".to_owned())?;
    if actual != expected {
        return Err("macos_codesign_team_id_mismatch".to_owned());
    }
    Ok(())
}

struct StageDirGuard {
    dir: PathBuf,
}

impl StageDirGuard {
    fn create_private() -> Result<Self, String> {
        let tmp_seq = UPDATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "blindvpn-upd-{}-{tmp_seq}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b.create(&dir)
                .map_err(|e| format!("stage_dir_create_failed: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir).map_err(|e| format!("stage_dir_create_failed: {e}"))?;
        }
        Ok(Self { dir })
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "macos")]
fn verify_macos_codesign_before_exec(path: &Path, proto: &str) -> Result<(), String> {
    let pinned_team = std::env::var("BLINDVPN_APPLE_TEAM_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if proto != "=https" && pinned_team.is_none() {
        return Ok(());
    }
    let verify_st = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--verbose=2"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("macos_codesign_spawn_failed: {e}"))?;
    if !verify_st.success() {
        return Err("macos_codesign_verify_failed".to_owned());
    }
    if let Some(ref team) = pinned_team {
        let dv_out = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=4"])
            .arg(path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("macos_codesign_inspect_failed: {e}"))?;
        if !dv_out.status.success() {
            return Err("macos_codesign_inspect_failed".to_owned());
        }
        let stderr = String::from_utf8_lossy(&dv_out.stderr);
        verify_codesign_team_id(&stderr, Some(team))?;
    }
    Ok(())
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
    #[cfg(windows)]
    {
        if Path::new(r"C:\Windows\System32\curl.exe").exists() {
            r"C:\Windows\System32\curl.exe"
        } else {
            "curl.exe"
        }
    }
    #[cfg(not(windows))]
    {
        if Path::new("/usr/bin/curl").exists() {
            "/usr/bin/curl"
        } else {
            "curl"
        }
    }
}

fn configure_hidden_command(cmd: &mut Command) {
    crate::hide_windows_console(cmd);
}

fn fetch_text_curl(url: &str, timeout_secs: &str) -> Result<String, String> {
    let proto = validate_url_proto(url).map_err(str::to_owned)?;
    let mut cmd = Command::new(curl_binary());
    configure_hidden_command(&mut cmd);
    let out = cmd
        .args([
            "-sS",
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
    configure_hidden_command(&mut cmd);
    let out = cmd
        .args([
            "-sS",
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
        let code = out.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.lines().next().unwrap_or("").trim();
        if detail.is_empty() {
            return Err(format!("download_failed(curl_exit_{code})"));
        }
        return Err(format!("download_failed(curl_exit_{code}): {detail}"));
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
    if is_inside_macos_app_bundle(target_exe) {
        return Err("macos_app_bundle_requires_notarized_dmg_update".to_owned());
    }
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

    let stage_guard = StageDirGuard::create_private()?;
    let tmp_path = stage_guard.dir.join(format!("{artifact}.tmp"));

    let bin_url = format!("{base}/{artifact}");
    let proto = download_file_curl(&bin_url, &tmp_path, "60")?;
    let min_bytes = if proto == "=https" {
        MIN_UPDATE_BINARY_BYTES_PROD
    } else {
        MIN_UPDATE_BINARY_BYTES_TEST
    };

    let dl_meta = fs::metadata(&tmp_path).map_err(|e| format!("tmp_metadata_failed: {e}"))?;
    if !dl_meta.is_file()
        || dl_meta.len() < min_bytes
        || dl_meta.len() > MAX_UPDATE_BINARY_BYTES
    {
        return Err("invalid_download_size".to_owned());
    }

    let got_bytes = sha256_file_bytes(&tmp_path)?;
    if !ct_eq_32(&got_bytes, &expected_bytes) {
        return Err("sha256_mismatch".to_owned());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod_failed: {e}"))?;
    }

    #[cfg(target_os = "macos")]
    verify_macos_codesign_before_exec(&tmp_path, proto)?;

    if run_selftest {
        let mut cmd = Command::new(&tmp_path);
        configure_hidden_command(&mut cmd);
        let status = cmd
            .arg("selftest")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(status, Ok(st) if st.success()) {
            return Err("selftest_failed".to_owned());
        }
    }

    #[cfg(unix)]
    {
        if let Err(rename_err) = fs::rename(&tmp_path, target_exe) {
            let sibling_tmp = sibling_with_suffix(target_exe, ".update.tmp");
            let copy_ok = fs::copy(&tmp_path, &sibling_tmp)
                .and_then(|_| {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&sibling_tmp, fs::Permissions::from_mode(0o755))?;
                    fs::rename(&sibling_tmp, target_exe)
                });
            match copy_ok {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                }
                Err(copy_err) => {
                    let _ = fs::remove_file(&sibling_tmp);
                    let elevated_ok = copy_err.kind() == std::io::ErrorKind::PermissionDenied
                        && elevate_unix_install(&tmp_path, target_exe);
                    let _ = fs::remove_file(&tmp_path);
                    if !elevated_ok {
                        return Err(format!(
                            "install_failed: rename={rename_err}; copy={copy_err}"
                        ));
                    }
                }
            }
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
        if fs::rename(&tmp_path, target_exe).is_err() {
            if let Err(e) = fs::copy(&tmp_path, target_exe) {
                let _ = fs::rename(&old_path, target_exe);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("rename_failed: {e}"));
            }
            let _ = fs::remove_file(&tmp_path);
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

#[cfg(unix)]
fn elevate_unix_install(src: &Path, dst: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let (Some(s), Some(d)) = (src.to_str(), dst.to_str()) else {
            return false;
        };
        let esc = |p: &str| p.replace('\'', "'\\''");
        let shell_cmd = format!("/usr/bin/install -m 0755 '{}' '{}'", esc(s), esc(d));
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        matches!(
            Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .stdin(Stdio::null())
                .status(),
            Ok(st) if st.success()
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        Path::new("/usr/bin/pkexec").exists()
            && matches!(
                Command::new("/usr/bin/pkexec")
                    .args(["/usr/bin/install", "-m", "0755"])
                    .arg(src)
                    .arg(dst)
                    .stdin(Stdio::null())
                    .status(),
                Ok(st) if st.success()
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_update_pins_origins_seals_macos_app_bundle_and_uses_0700_stage_dir() {
        assert!(is_allowed_update_origin("https://blindvpn.lol"));
        assert!(is_allowed_update_origin("https://blindvpn.lol/downloads"));
        assert!(is_allowed_update_origin("https://blindlabs.ai/vpn/downloads"));
        assert!(is_allowed_update_origin("http://127.0.0.1:8099/downloads"));
        for bad in [
            "https://evil.example.com/downloads",
            "https://blindvpn.lol.evil.com/downloads",
            "https://blindvpn.lol:8443/downloads",
            "http://blindvpn.lol/downloads",
            "file:///tmp/evil",
        ] {
            assert!(!is_allowed_update_origin(bad), "must reject {bad}");
            assert_ne!(is_allowed_update_origin("https://blindvpn.lol"), is_allowed_update_origin(bad));
        }

        let app_bin = Path::new("/Applications/BlindVPN.app/Contents/MacOS/BlindVPN");
        let cli_bin = Path::new("/Library/Application Support/BlindVPN/bin/blindvpn");
        assert!(is_inside_macos_app_bundle(app_bin));
        assert!(!is_inside_macos_app_bundle(cli_bin));
        assert_ne!(is_inside_macos_app_bundle(app_bin), is_inside_macos_app_bundle(cli_bin));

        let blocked = apply_verified_update_to_path(
            "https://blindvpn.lol/downloads",
            app_bin,
            "blindvpn-macos-arm64",
            None,
            true,
        );
        assert_eq!(
            blocked.unwrap_err(),
            "macos_app_bundle_requires_notarized_dmg_update"
        );

        let guard = StageDirGuard::create_private().expect("private stage dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&guard.dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let staged_dir = guard.dir.clone();
        drop(guard);
        assert!(!staged_dir.exists());

        let cs_out = "Executable=/tmp/blindvpn\nIdentifier=ai.blindlabs.blindvpn\nTeamIdentifier=ABC123XYZ9\n";
        assert_eq!(parse_codesign_team_id(cs_out).as_deref(), Some("ABC123XYZ9"));
        assert!(verify_codesign_team_id(cs_out, Some("ABC123XYZ9")).is_ok());
        assert!(verify_codesign_team_id(cs_out, Some("WRONGTID00")).is_err());
        assert_ne!(
            verify_codesign_team_id(cs_out, Some("ABC123XYZ9")).is_ok(),
            verify_codesign_team_id(cs_out, Some("WRONGTID00")).is_ok()
        );
    }
}
