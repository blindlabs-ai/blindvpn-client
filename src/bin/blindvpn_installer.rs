#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![forbid(unsafe_code)]

//! BlindVPN Cross-Platform Native Release Installer, Auto-Updater & Uninstaller.
//!
//! Single zero-dependency binary compiled for Windows (`BlindVPN-Setup-x86_64.exe`)
//! and Linux (`BlindVPN-Installer-linux-x86_64`, `BlindVPN-Installer-linux-aarch64`):
//!   - Double-click / default: SHA-256 verified install or seamless in-place update,
//!     desktop/Start Menu shortcuts, native Add/Remove Programs / uninstaller copy,
//!     scheduled SHA-256 verified auto-updates, and immediate desktop app launch.
//!   - `--update`: SHA-256 verified in-place binary upgrade via `blindvpn::self_update`.
//!   - `--uninstall` (or invoked as `Uninstall-BlindVPN*` / `blindvpn-uninstall`):
//!     cleanly stops BlindVPN, removes auto-updater, shortcuts, registry entry, and binaries.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use blindvpn::self_update::{
    apply_verified_update_to_path, check_for_update_at, platform_artifact_name,
};

const DEFAULT_DOWNLOADS_BASE: &str = "https://blindvpn.io/downloads";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Install,
    Update,
    Uninstall,
    Help,
}

#[derive(Clone, Debug)]
struct Opts {
    mode: Mode,
    downloads_base: String,
    install_dir: Option<PathBuf>,
    no_launch: bool,
    no_selftest: bool,
    quiet: bool,
}

fn invoked_as_uninstaller(argv0: &str) -> bool {
    let lower = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    lower.contains("uninstall")
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let default_mode = if args.first().is_some_and(|a| invoked_as_uninstaller(a)) {
        Mode::Uninstall
    } else {
        Mode::Install
    };
    let mut opts = Opts {
        mode: default_mode,
        downloads_base: env::var("BLINDVPN_DOWNLOAD_BASE")
            .unwrap_or_else(|_| DEFAULT_DOWNLOADS_BASE.to_owned()),
        install_dir: None,
        no_launch: false,
        no_selftest: false,
        quiet: false,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "install" | "--install" => opts.mode = Mode::Install,
            "update" | "--update" => opts.mode = Mode::Update,
            "uninstall" | "--uninstall" => opts.mode = Mode::Uninstall,
            "-h" | "--help" | "help" => opts.mode = Mode::Help,
            "--no-launch" => opts.no_launch = true,
            "--no-selftest" => opts.no_selftest = true,
            "--quiet" | "-q" => opts.quiet = true,
            "--downloads-base" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("missing value for --downloads-base".to_owned());
                };
                opts.downloads_base = v.trim_end_matches('/').to_owned();
            }
            "--install-dir" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Err("missing value for --install-dir".to_owned());
                };
                opts.install_dir = Some(PathBuf::from(v));
            }
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn default_install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("BlindVPN");
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile).join("AppData").join("Local").join("BlindVPN");
            }
        }
        PathBuf::from(r"C:\ProgramData\BlindVPN")
    }
    #[cfg(not(windows))]
    {
        let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_owned());
        PathBuf::from(home).join(".local").join("bin")
    }
}

fn installed_binary_path(dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join("blindvpn.exe")
    }
    #[cfg(not(windows))]
    {
        dir.join("blindvpn")
    }
}

fn installed_uninstaller_path(dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join("Uninstall-BlindVPN.exe")
    }
    #[cfg(not(windows))]
    {
        dir.join("blindvpn-uninstall")
    }
}

fn curl_bin() -> &'static str {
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

fn hide_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

fn download_asset_best_effort(url: &str, dest: &Path) -> bool {
    let Some(dest_str) = dest.to_str() else {
        return false;
    };
    let mut cmd = Command::new(curl_bin());
    hide_window(&mut cmd);
    let ok = cmd
        .args(["-fsSL", "--max-time", "20", "-o", dest_str, "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let _ = fs::remove_file(dest);
    }
    ok
}

fn stop_running_blindvpn() {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        hide_window(&mut cmd);
        let _ = cmd
            .args(["/F", "/IM", "blindvpn.exe"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("pkill")
            .args(["-x", "blindvpn"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn copy_self_as_uninstaller(dir: &Path) -> PathBuf {
    let uninst = installed_uninstaller_path(dir);
    if let Ok(cur) = env::current_exe() {
        if cur != uninst {
            let _ = fs::copy(&cur, &uninst);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&uninst, fs::Permissions::from_mode(0o755));
            }
        }
    }
    uninst
}

#[cfg(windows)]
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(windows)]
fn run_powershell(script: &str) {
    let mut cmd = Command::new("powershell.exe");
    hide_window(&mut cmd);
    let _ = cmd
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(windows)]
fn setup_windows_integration(install_dir: &Path, exe: &Path, uninst: &Path, icon: &Path) {
    let dir_s = ps_quote(&install_dir.display().to_string());
    let exe_s = ps_quote(&exe.display().to_string());
    let uni_s = ps_quote(&uninst.display().to_string());
    let ico_s = ps_quote(&icon.display().to_string());
    let ver_s = ps_quote(APP_VERSION);
    let ps = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $sm = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\BlindVPN'; \
         New-Item -ItemType Directory -Force -Path $sm | Out-Null; \
         $s1 = $ws.CreateShortcut((Join-Path $sm 'BlindVPN.lnk')); \
         $s1.TargetPath = {exe_s}; $s1.Arguments = 'desktop'; $s1.WorkingDirectory = {dir_s}; \
         if (Test-Path {ico_s}) {{ $s1.IconLocation = {ico_s} }}; $s1.Save(); \
         $s2 = $ws.CreateShortcut((Join-Path $sm 'Uninstall BlindVPN.lnk')); \
         $s2.TargetPath = {uni_s}; $s2.Arguments = '--uninstall'; $s2.WorkingDirectory = {dir_s}; $s2.Save(); \
         $desk = [Environment]::GetFolderPath('Desktop'); \
         if ($desk) {{ \
           $s3 = $ws.CreateShortcut((Join-Path $desk 'BlindVPN.lnk')); \
           $s3.TargetPath = {exe_s}; $s3.Arguments = 'desktop'; $s3.WorkingDirectory = {dir_s}; \
           if (Test-Path {ico_s}) {{ $s3.IconLocation = {ico_s} }}; $s3.Save(); \
         }}; \
         $reg = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BlindVPN'; \
         New-Item -Path $reg -Force | Out-Null; \
         Set-ItemProperty -Path $reg -Name 'DisplayName' -Value 'BlindVPN'; \
         Set-ItemProperty -Path $reg -Name 'Publisher' -Value 'Blind Labs'; \
         Set-ItemProperty -Path $reg -Name 'DisplayVersion' -Value {ver_s}; \
         Set-ItemProperty -Path $reg -Name 'InstallLocation' -Value {dir_s}; \
         if (Test-Path {ico_s}) {{ Set-ItemProperty -Path $reg -Name 'DisplayIcon' -Value {ico_s} }}; \
         Set-ItemProperty -Path $reg -Name 'UninstallString' -Value ('\"' + {uni_s} + '\" --uninstall'); \
         Set-ItemProperty -Path $reg -Name 'NoModify' -Value 1 -Type DWord; \
         Set-ItemProperty -Path $reg -Name 'NoRepair' -Value 1 -Type DWord;"
    );
    run_powershell(&ps);

    let tr = format!("\"{}\" update", exe.display());
    let mut sch = Command::new("schtasks.exe");
    hide_window(&mut sch);
    let _ = sch
        .args([
            "/Create",
            "/F",
            "/SC",
            "DAILY",
            "/TN",
            "BlindVPN-AutoUpdate",
            "/TR",
            &tr,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(windows)]
fn teardown_windows_integration(install_dir: &Path) {
    let mut sch = Command::new("schtasks.exe");
    hide_window(&mut sch);
    let _ = sch
        .args(["/Delete", "/F", "/TN", "BlindVPN-AutoUpdate"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let ps = "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\BlindVPN'); \
         $desk = [Environment]::GetFolderPath('Desktop'); \
         if ($desk) { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $desk 'BlindVPN.lnk') }; \
         Remove-Item -Recurse -Force -ErrorAction SilentlyContinue 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\BlindVPN'; \
         $inet = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; \
         $psrv = (Get-ItemProperty -Path $inet -ErrorAction SilentlyContinue).ProxyServer; \
         if ($psrv -and $psrv -like '*127.0.0.1:1080*') { Set-ItemProperty -Path $inet -Name ProxyEnable -Value 0 };";
    run_powershell(ps);

    let _ = fs::remove_file(install_dir.join("blindvpn.exe"));
    let _ = fs::remove_file(install_dir.join("wintun.dll"));
    let _ = fs::remove_file(install_dir.join("blindvpn.ico"));
    let dir_str = install_dir.display().to_string();
    let mut cleanup = Command::new("cmd.exe");
    hide_window(&mut cleanup);
    let _ = cleanup
        .args([
            "/C",
            &format!("ping 127.0.0.1 -n 2 >NUL & rmdir /S /Q \"{dir_str}\""),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(not(windows))]
fn setup_unix_integration(downloads_base: &str, exe: &Path, uninst: &Path) {
    let Ok(home) = env::var("HOME") else {
        return;
    };
    let home_p = PathBuf::from(home);
    let apps = home_p.join(".local/share/applications");
    let icons = home_p.join(".local/share/icons/hicolor/scalable/apps");
    let _ = fs::create_dir_all(&apps);
    let _ = fs::create_dir_all(&icons);
    let icon_path = icons.join("blindvpn.svg");
    let _ = download_asset_best_effort(&format!("{downloads_base}/blindvpn.svg"), &icon_path);

    let desktop_main = format!(
        "[Desktop Entry]\nType=Application\nName=BlindVPN\nComment=Post-Quantum Zero-Log VPN\n\
         Exec={} desktop\nIcon=blindvpn\nTerminal=false\nCategories=Network;Security;\n",
        exe.display()
    );
    let _ = fs::write(apps.join("blindvpn.desktop"), desktop_main);

    let desktop_uninst = format!(
        "[Desktop Entry]\nType=Application\nName=Uninstall BlindVPN\nComment=Remove BlindVPN and auto-updater\n\
         Exec={} --uninstall\nIcon=blindvpn\nTerminal=true\nCategories=Network;Utility;\n",
        uninst.display()
    );
    let _ = fs::write(apps.join("blindvpn-uninstall.desktop"), desktop_uninst);

    let sd_dir = home_p.join(".config/systemd/user");
    if fs::create_dir_all(&sd_dir).is_ok() {
        let svc = format!(
            "[Unit]\nDescription=BlindVPN SHA-256 Verified Auto-Updater\n\n\
             [Service]\nType=oneshot\nExecStart={} update\n",
            exe.display()
        );
        let timer = "[Unit]\nDescription=Daily BlindVPN Update Check\n\n\
             [Timer]\nOnBootSec=10m\nOnUnitActiveSec=24h\nPersistent=true\n\n\
             [Install]\nWantedBy=timers.target\n";
        let _ = fs::write(sd_dir.join("blindvpn-update.service"), svc);
        let _ = fs::write(sd_dir.join("blindvpn-update.timer"), timer);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "blindvpn-update.timer"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(windows))]
fn teardown_unix_integration(install_dir: &Path) {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "blindvpn-update.timer"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Ok(home) = env::var("HOME") {
        let home_p = PathBuf::from(home);
        for rel in [
            ".local/share/applications/blindvpn.desktop",
            ".local/share/applications/blindvpn-uninstall.desktop",
            ".local/share/icons/hicolor/scalable/apps/blindvpn.svg",
            ".local/share/icons/hicolor/256x256/apps/blindvpn.png",
            ".config/systemd/user/blindvpn-update.timer",
            ".config/systemd/user/blindvpn-update.service",
        ] {
            let _ = fs::remove_file(home_p.join(rel));
        }
    }
    let _ = fs::remove_file(installed_binary_path(install_dir));
    let _ = fs::remove_file(installed_uninstaller_path(install_dir));
}

fn launch_desktop(exe: &Path) {
    #[cfg(not(windows))]
    {
        let has_gui = env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
        if !has_gui {
            return;
        }
    }
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.arg("desktop")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = cmd.spawn();
}

fn run_install_or_update(opts: &Opts) -> Result<(), String> {
    let Some(artifact) = platform_artifact_name() else {
        return Err(format!(
            "unsupported platform: {}/{}",
            env::consts::OS,
            env::consts::ARCH
        ));
    };
    let install_dir = opts.install_dir.clone().unwrap_or_else(default_install_dir);
    fs::create_dir_all(&install_dir)
        .map_err(|e| format!("failed to create {}: {e}", install_dir.display()))?;
    let target_exe = installed_binary_path(&install_dir);
    let was_installed = target_exe.is_file();

    if opts.mode == Mode::Update && was_installed {
        let chk = check_for_update_at(&opts.downloads_base, &target_exe, artifact);
        if let Some(err) = chk.error {
            return Err(format!("update check failed: {err}"));
        }
        if !chk.update_available {
            if !opts.quiet {
                println!(
                    "BlindVPN is already up to date (sha256={}).",
                    &chk.current_sha256[..12.min(chk.current_sha256.len())]
                );
            }
            return Ok(());
        }
    }

    if was_installed {
        stop_running_blindvpn();
    }

    let apply = apply_verified_update_to_path(
        &opts.downloads_base,
        &target_exe,
        artifact,
        None,
        !opts.no_selftest,
    )?;

    if opts.mode == Mode::Install {
        let uninst = copy_self_as_uninstaller(&install_dir);
        #[cfg(windows)]
        {
            let wintun = install_dir.join("wintun.dll");
            let icon = install_dir.join("blindvpn.ico");
            let _ = download_asset_best_effort(&format!("{}/wintun.dll", opts.downloads_base), &wintun);
            let _ = download_asset_best_effort(&format!("{}/blindvpn.ico", opts.downloads_base), &icon);
            if opts.install_dir.is_none() {
                setup_windows_integration(&install_dir, &target_exe, &uninst, &icon);
            }
        }
        #[cfg(not(windows))]
        {
            if opts.install_dir.is_none() {
                setup_unix_integration(&opts.downloads_base, &target_exe, &uninst);
            }
        }
    }

    if !opts.quiet {
        let verb = if apply.already_latest {
            "Verified up-to-date"
        } else if was_installed {
            "Updated"
        } else {
            "Installed"
        };
        println!(
            "{verb} BlindVPN at {} (sha256={}, auto-update & uninstaller ready).",
            target_exe.display(),
            &apply.sha256[..12.min(apply.sha256.len())]
        );
    }

    if opts.mode == Mode::Install && !opts.no_launch {
        launch_desktop(&target_exe);
    }
    Ok(())
}

fn run_uninstall(opts: &Opts) -> Result<(), String> {
    let install_dir = opts.install_dir.clone().unwrap_or_else(default_install_dir);
    stop_running_blindvpn();
    #[cfg(windows)]
    {
        if opts.install_dir.is_none() {
            teardown_windows_integration(&install_dir);
        } else {
            let _ = fs::remove_file(installed_binary_path(&install_dir));
            let _ = fs::remove_file(installed_uninstaller_path(&install_dir));
        }
    }
    #[cfg(not(windows))]
    {
        if opts.install_dir.is_none() {
            teardown_unix_integration(&install_dir);
        } else {
            let _ = fs::remove_file(installed_binary_path(&install_dir));
            let _ = fs::remove_file(installed_uninstaller_path(&install_dir));
        }
    }
    if !opts.quiet {
        println!(
            "BlindVPN cleanly uninstalled from {}.",
            install_dir.display()
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("blindvpn-installer error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if opts.mode == Mode::Help {
        println!(
            "BlindVPN Installer v{APP_VERSION}\n\
             Usage: blindvpn-installer [install|update|uninstall] [--downloads-base URL] [--install-dir DIR] [--no-launch] [--quiet]"
        );
        return ExitCode::SUCCESS;
    }
    let res = match opts.mode {
        Mode::Install | Mode::Update => run_install_or_update(&opts),
        Mode::Uninstall => run_uninstall(&opts),
        Mode::Help => Ok(()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("blindvpn-installer error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blindvpn::hex_encode;
    use blindvpn::sha256_hkdf::sha256;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn parse_args_detects_uninstaller_name_and_modes() {
        let a1 = vec!["Uninstall-BlindVPN.exe".to_owned()];
        assert_eq!(parse_args(&a1).unwrap().mode, Mode::Uninstall);
        let a2 = vec!["BlindVPN-Setup.exe".to_owned(), "--update".to_owned()];
        assert_eq!(parse_args(&a2).unwrap().mode, Mode::Update);
        let a3 = vec!["BlindVPN-Setup.exe".to_owned()];
        assert_eq!(parse_args(&a3).unwrap().mode, Mode::Install);
    }

    #[test]
    fn install_update_and_uninstall_lifecycle_sha256_verified() {
        let artifact = platform_artifact_name().expect("supported test host");
        let payload_v1 = vec![0x41u8; 256];
        let payload_v2 = vec![0x42u8; 320];
        let sha_v1 = hex_encode(&sha256(&payload_v1));
        let sha_v2 = hex_encode(&sha256(&payload_v2));
        assert_ne!(sha_v1, sha_v2);

        let active_bin = Arc::new(Mutex::new((payload_v1.clone(), sha_v1.clone())));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_state = Arc::clone(&active_bin);
        let art_name = artifact.to_owned();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut req_buf = [0u8; 1024];
                let n = s.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let (bin, hash) = srv_state.lock().unwrap().clone();
                let (code, body): (&str, Vec<u8>) = if path == "/SHA256SUMS" {
                    ("200 OK", format!("{hash}  {art_name}\n").into_bytes())
                } else if path == format!("/{art_name}") {
                    ("200 OK", bin)
                } else {
                    ("404 Not Found", b"not found".to_vec())
                };
                let hdr = format!(
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&body);
            }
        });

        let tmp = env::temp_dir().join(format!("blindvpn-inst-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let base = format!("http://127.0.0.1:{port}");

        // 1. Fresh install v1
        let inst_opts = Opts {
            mode: Mode::Install,
            downloads_base: base.clone(),
            install_dir: Some(tmp.clone()),
            no_launch: true,
            no_selftest: true,
            quiet: true,
        };
        run_install_or_update(&inst_opts).expect("install v1");
        let bin_path = installed_binary_path(&tmp);
        assert_eq!(fs::read(&bin_path).unwrap(), payload_v1);
        assert!(installed_uninstaller_path(&tmp).is_file());

        // 2. Update v1 -> v2 (counterfactual binary change verified)
        *active_bin.lock().unwrap() = (payload_v2.clone(), sha_v2.clone());
        let upd_opts = Opts {
            mode: Mode::Update,
            ..inst_opts.clone()
        };
        run_install_or_update(&upd_opts).expect("update v2");
        assert_eq!(fs::read(&bin_path).unwrap(), payload_v2);

        // 3. Uninstall removes installed binary and uninstaller copy cleanly
        let uni_opts = Opts {
            mode: Mode::Uninstall,
            ..inst_opts
        };
        run_uninstall(&uni_opts).expect("uninstall");
        assert!(!bin_path.exists());
        assert!(!installed_uninstaller_path(&tmp).exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
