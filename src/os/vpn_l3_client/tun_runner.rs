use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::vpn_l3_proto::KillSwitchMode;
#[cfg(target_os = "linux")]
use crate::vpn_l3_proto::DEFAULT_TUN_IFACE;
use crate::VpnError;

use super::consts::L3_READY_SENTINEL;
use super::types::{L3TunProcessHandle, LinuxTunNetConfig, LinuxTunRouteGuard};

fn validate_linux_iface(iface: &str) -> Result<&str, VpnError> {
    let trimmed = iface.trim();
    if trimmed.is_empty() || trimmed.len() > 15 || trimmed == "lo" {
        return Err(VpnError::InvalidInput);
    }
    let bytes = trimmed.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric) {
        return Err(VpnError::InvalidInput);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(VpnError::InvalidInput);
    }
    Ok(trimmed)
}

fn validate_routably_pinned_ip(raw: &str) -> Result<IpAddr, VpnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| !b.is_ascii() || b.is_ascii_whitespace())
    {
        return Err(VpnError::InvalidInput);
    }
    let ip: IpAddr = trimmed.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(VpnError::InvalidInput);
    }
    Ok(ip)
}

fn validate_ipv4_cidr(cidr: &str) -> Result<String, VpnError> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or(VpnError::InvalidInput)?;
    let ip: Ipv4Addr = ip_str.parse().map_err(|_| VpnError::InvalidInput)?;
    let prefix: u8 = prefix_str.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified() || ip.is_multicast() || prefix == 0 || prefix > 32 {
        return Err(VpnError::InvalidInput);
    }
    Ok(format!("{ip}/{prefix}"))
}

fn validate_ipv6_cidr(cidr: &str) -> Result<String, VpnError> {
    let trimmed = cidr.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VpnError::InvalidInput);
    }
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or(VpnError::InvalidInput)?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VpnError::InvalidInput);
    }
    let ip: Ipv6Addr = ip_str.parse().map_err(|_| VpnError::InvalidInput)?;
    let prefix: u8 = prefix_str.parse().map_err(|_| VpnError::InvalidInput)?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback()
        || !(64..=128).contains(&prefix)
    {
        return Err(VpnError::InvalidInput);
    }
    Ok(format!("{ip}/{prefix}"))
}

fn nft_ip_match(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("ip daddr {v4}"),
        IpAddr::V6(v6) => format!("ip6 daddr {v6}"),
    }
}

/// Validates parameters and builds the mode-aware atomic `nft -f -` kill-switch
/// ruleset (`table inet blindvpn_ks`). Returns `Ok(None)` when `mode == KillSwitchMode::Off`.
/// Returns `Err(VpnError::InvalidInput)` on any malformed IP, port 0, or injection attempt.
pub fn try_build_nftables_killswitch_ruleset_with_mode(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
    mode: KillSwitchMode,
) -> Result<Option<String>, VpnError> {
    if vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let iface = validate_linux_iface(tun_iface)?;
    let endpoint = validate_routably_pinned_ip(vpn_endpoint_ip)?;
    let dns = validate_routably_pinned_ip(dns_ip)?;

    if mode == KillSwitchMode::Off {
        return Ok(None);
    }

    let ep_match = nft_ip_match(endpoint);
    let dns_match = nft_ip_match(dns);
    let mut rules = String::new();
    rules.push_str("add table inet blindvpn_ks\n");
    rules.push_str("flush table inet blindvpn_ks\n");
    rules.push_str("table inet blindvpn_ks {\n");
    rules.push_str("  chain output {\n");
    rules.push_str("    type filter hook output priority 0; policy drop;\n");
    rules.push_str("    oifname \"lo\" accept\n");
    rules.push_str(&format!("    oifname \"{iface}\" {dns_match} udp dport 53 accept\n"));
    rules.push_str(&format!("    oifname \"{iface}\" {dns_match} tcp dport 53 accept\n"));
    rules.push_str(&format!("    oifname \"{iface}\" accept\n"));
    if mode == KillSwitchMode::Standard {
        rules.push_str("    oifname \"tailscale0\" accept\n");
    }
    rules.push_str(&format!("    {ep_match} udp dport {vpn_port} accept\n"));
    rules.push_str(&format!("    {ep_match} tcp dport 443 accept\n"));
    rules.push_str("    udp sport 68 udp dport 67 accept\n");
    rules.push_str("    meta nfproto ipv6 udp sport 546 udp dport 547 accept\n");
    rules.push_str("    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n");
    rules.push_str("    udp dport { 53, 853 } reject with icmpx type admin-prohibited\n");
    rules.push_str("    tcp dport { 53, 853 } reject with icmpx type admin-prohibited\n");
    if mode == KillSwitchMode::Standard {
        rules.push_str("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/24 } accept\n");
        rules.push_str("    ip6 daddr { fe80::/10, fd7a:115c:a1e0::/48, ff02::/16 } accept\n");
    }
    rules.push_str("    reject with icmpx type admin-prohibited\n");
    rules.push_str("  }\n");
    rules.push_str("}\n");
    Ok(Some(rules))
}

/// Validates parameters and builds the atomic `nft -f -` `Standard` kill-switch
/// ruleset (`table inet blindvpn_ks`). Returns `Err(VpnError::InvalidInput)` on any
/// malformed IP, port 0, or non-interface injection attempt.
pub fn try_build_nftables_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> Result<String, VpnError> {
    try_build_nftables_killswitch_ruleset_with_mode(
        vpn_endpoint_ip,
        vpn_port,
        tun_iface,
        dns_ip,
        KillSwitchMode::Standard,
    )?
    .ok_or(VpnError::InvalidInput)
}

/// Pure function generating an atomic `nft -f -` table `inet blindvpn_ks`
/// `Standard` ruleset. Fails closed to an empty string on invalid/injected input.
pub fn build_nftables_killswitch_ruleset(
    vpn_endpoint_ip: &str,
    vpn_port: u16,
    tun_iface: &str,
    dns_ip: &str,
) -> String {
    try_build_nftables_killswitch_ruleset(vpn_endpoint_ip, vpn_port, tun_iface, dns_ip)
        .unwrap_or_default()
}

/// Parses `ip -4/-6 route get <endpoint>` stdout into `(via_gateway, dev_iface)`.
pub fn parse_ip_route_get(stdout: &str) -> (Option<String>, Option<String>) {
    let mut via = None;
    let mut dev = None;
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let mut idx = 0usize;
    while idx + 1 < tokens.len() {
        match tokens[idx] {
            "via" if via.is_none() => {
                if let Ok(ip) = tokens[idx + 1].parse::<IpAddr>() {
                    via = Some(ip.to_string());
                }
                idx += 2;
            }
            "dev" if dev.is_none() => {
                let candidate = tokens[idx + 1];
                if candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !candidate.is_empty()
                    && candidate.len() <= 15
                {
                    dev = Some(candidate.to_owned());
                }
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    (via, dev)
}

/// Builds the exact deterministic `ip` command plan for configuring Linux TUN
/// interface (dual-stack IPv4 + IPv6), anti-loop endpoint host route, and
/// split-default tunnel routes.
pub fn build_linux_route_plan(
    cfg: &LinuxTunNetConfig,
    orig_via: Option<&str>,
    orig_dev: Option<&str>,
) -> Result<Vec<Vec<String>>, VpnError> {
    let iface = validate_linux_iface(&cfg.tun_iface)?;
    let cidr = validate_ipv4_cidr(&cfg.tun_cidr)?;
    let v6_cidr = cfg
        .tun_ipv6_cidr
        .as_deref()
        .map(validate_ipv6_cidr)
        .transpose()?;
    let endpoint = validate_routably_pinned_ip(&cfg.vpn_endpoint_ip)?;
    if cfg.mtu < 576 || cfg.mtu > 9000 || cfg.vpn_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    let _ = validate_routably_pinned_ip(&cfg.dns_ip)?;

    let mut cmds = Vec::new();
    if let Some(dev) = orig_dev {
        let mut host_route = Vec::new();
        match endpoint {
            IpAddr::V4(ep_v4) => {
                host_route.extend(["route".to_owned(), "replace".to_owned(), format!("{ep_v4}/32")]);
                if let Some(via) = orig_via {
                    let _ = via.parse::<Ipv4Addr>().map_err(|_| VpnError::InvalidInput)?;
                    host_route.extend(["via".to_owned(), via.to_owned()]);
                }
            }
            IpAddr::V6(ep_v6) => {
                host_route.extend([
                    "-6".to_owned(),
                    "route".to_owned(),
                    "replace".to_owned(),
                    format!("{ep_v6}/128"),
                ]);
                if let Some(via) = orig_via {
                    let _ = via.parse::<Ipv6Addr>().map_err(|_| VpnError::InvalidInput)?;
                    host_route.extend(["via".to_owned(), via.to_owned()]);
                }
            }
        }
        host_route.extend(["dev".to_owned(), dev.to_owned()]);
        cmds.push(host_route);
    }

    cmds.push(vec![
        "addr".to_owned(),
        "replace".to_owned(),
        cidr,
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    cmds.push(vec![
        "link".to_owned(),
        "set".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
        "mtu".to_owned(),
        cfg.mtu.to_string(),
        "txqueuelen".to_owned(),
        "2000".to_owned(),
        "up".to_owned(),
    ]);
    cmds.push(vec![
        "route".to_owned(),
        "replace".to_owned(),
        "0.0.0.0/1".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    cmds.push(vec![
        "route".to_owned(),
        "replace".to_owned(),
        "128.0.0.0/1".to_owned(),
        "dev".to_owned(),
        iface.to_owned(),
    ]);
    if let Some(v6) = v6_cidr {
        cmds.push(vec![
            "-6".to_owned(),
            "addr".to_owned(),
            "replace".to_owned(),
            v6,
            "dev".to_owned(),
            iface.to_owned(),
        ]);
        cmds.push(vec![
            "-6".to_owned(),
            "route".to_owned(),
            "replace".to_owned(),
            "::/1".to_owned(),
            "dev".to_owned(),
            iface.to_owned(),
        ]);
        cmds.push(vec![
            "-6".to_owned(),
            "route".to_owned(),
            "replace".to_owned(),
            "8000::/1".to_owned(),
            "dev".to_owned(),
            iface.to_owned(),
        ]);
    }
    Ok(cmds)
}

impl LinuxTunRouteGuard {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config(&self) -> &LinuxTunNetConfig {
        &self.config
    }

    pub fn nft_table_installed(&self) -> bool {
        self.nft_table_installed
    }

    pub fn ipv6_routes_installed(&self) -> bool {
        self.ipv6_routes_installed
    }
}

impl Drop for LinuxTunRouteGuard {
    fn drop(&mut self) {
        let _ = teardown_linux_tun_routes(self);
    }
}

fn find_tool(candidates: &[&'static str]) -> Option<&'static str> {
    for &path in candidates {
        if Path::new(path).exists() {
            return Some(path);
        }
    }
    None
}

fn run_ip(args: &[String]) -> Result<(), VpnError> {
    let ip_bin = find_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]).unwrap_or("ip");
    let out = Command::new(ip_bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| VpnError::IoError(format!("ip exec failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(VpnError::IoError(format!(
            "ip {} failed: {}",
            args.join(" "),
            err.trim()
        )));
    }
    Ok(())
}

fn run_nft_stdin(ruleset: &str) -> Result<(), VpnError> {
    let nft_bin = find_tool(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]).unwrap_or("nft");
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| VpnError::IoError(format!("nft exec failed: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|e| VpnError::IoError(format!("nft stdin write failed: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| VpnError::IoError(format!("nft wait failed: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(VpnError::IoError(format!("nft -f - failed: {}", err.trim())));
    }
    Ok(())
}

fn discover_endpoint_uplink(endpoint_ip: IpAddr) -> (Option<String>, Option<String>) {
    let ip_bin = find_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]).unwrap_or("ip");
    let flag = match endpoint_ip {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    };
    let Ok(out) = Command::new(ip_bin)
        .args([flag, "route", "get", &endpoint_ip.to_string()])
        .stdin(Stdio::null())
        .output()
    else {
        return (None, None);
    };
    if !out.status.success() {
        return (None, None);
    }
    parse_ip_route_get(&String::from_utf8_lossy(&out.stdout))
}

fn resolv_conf_uses_systemd_stub() -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return false;
    };
    text.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.contains("127.0.0.53")
    })
}

fn configure_linux_dns(
    iface: &str,
    dns_ip: &str,
    guard: &mut LinuxTunRouteGuard,
) -> Result<(), VpnError> {
    if resolv_conf_uses_systemd_stub() {
        if let Some(res_bin) = find_tool(&["/usr/bin/resolvectl", "/bin/resolvectl"]) {
            let ok_dns = Command::new(res_bin)
                .args(["dns", iface, dns_ip])
                .stdin(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            let ok_dom = ok_dns
                && Command::new(res_bin)
                    .args(["domain", iface, "~."])
                    .stdin(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            let ok_def = ok_dom
                && Command::new(res_bin)
                    .args(["default-route", iface, "yes"])
                    .stdin(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            if ok_def {
                let _ = Command::new(res_bin)
                    .args(["dnssec", iface, "no"])
                    .stdin(Stdio::null())
                    .status();
                let _ = Command::new(res_bin)
                    .args(["dnsovertls", iface, "no"])
                    .stdin(Stdio::null())
                    .status();
                let _ = Command::new(res_bin)
                    .arg("flush-caches")
                    .stdin(Stdio::null())
                    .status();
                guard.used_resolvectl = true;
                return Ok(());
            }
        }
    }

    let resolv_path = Path::new("/etc/resolv.conf");
    if let Ok(prev) = std::fs::read(resolv_path) {
        guard.saved_resolv_conf = Some(prev);
    }
    let body = format!("# Managed by BlindVPN ({iface})\nnameserver {dns_ip}\n");
    std::fs::write(resolv_path, body.as_bytes())
        .map_err(|e| VpnError::IoError(format!("write /etc/resolv.conf failed: {e}")))?;
    Ok(())
}

fn enable_linux_iface_ipv6_best_effort(iface: &str) {
    let sysctl_bin =
        find_tool(&["/usr/sbin/sysctl", "/sbin/sysctl", "/usr/bin/sysctl"]).unwrap_or("sysctl");
    let key = format!("net.ipv6.conf.{iface}.disable_ipv6=0");
    let _ = Command::new(sysctl_bin)
        .args(["-w", &key])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6"), b"0\n");
}

/// Atomically applies Linux TUN interface dual-stack address/MTU, endpoint bypass host
/// route, default tunnel routes, DNS routing, and optional `nftables` kill-switch.
/// Rolls back cleanly on any failure and returns an RAII `LinuxTunRouteGuard`.
pub fn apply_linux_tun_routes(cfg: &LinuxTunNetConfig) -> Result<LinuxTunRouteGuard, VpnError> {
    let iface = validate_linux_iface(&cfg.tun_iface)?.to_owned();
    let _ = validate_ipv4_cidr(&cfg.tun_cidr)?;
    let _ = cfg
        .tun_ipv6_cidr
        .as_deref()
        .map(validate_ipv6_cidr)
        .transpose()?;
    let endpoint = validate_routably_pinned_ip(&cfg.vpn_endpoint_ip)?;
    let dns = validate_routably_pinned_ip(&cfg.dns_ip)?;
    let ruleset_opt = try_build_nftables_killswitch_ruleset_with_mode(
        &cfg.vpn_endpoint_ip,
        cfg.vpn_port,
        &iface,
        &cfg.dns_ip,
        cfg.kill_switch_mode,
    )?;

    let (orig_via, orig_dev) = discover_endpoint_uplink(endpoint);
    let plan = build_linux_route_plan(cfg, orig_via.as_deref(), orig_dev.as_deref())?;

    let mut guard = LinuxTunRouteGuard {
        config: cfg.clone(),
        endpoint_host_route: if orig_dev.is_some() {
            match endpoint {
                IpAddr::V4(ep_v4) => Some(format!("{ep_v4}/32")),
                IpAddr::V6(ep_v6) => Some(format!("{ep_v6}/128")),
            }
        } else {
            None
        },
        saved_resolv_conf: None,
        used_resolvectl: false,
        nft_table_installed: false,
        routes_applied: false,
        ipv6_routes_installed: false,
        active: true,
    };

    if cfg.tun_ipv6_cidr.is_some() {
        enable_linux_iface_ipv6_best_effort(&iface);
    }

    for args in &plan {
        if args.first().map(String::as_str) == Some("-6") {
            guard.ipv6_routes_installed = true;
        } else {
            guard.routes_applied = true;
        }
        if let Err(err) = run_ip(args) {
            let _ = teardown_linux_tun_routes(&mut guard);
            return Err(err);
        }
    }

    if let Err(err) = configure_linux_dns(&iface, &dns.to_string(), &mut guard) {
        let _ = teardown_linux_tun_routes(&mut guard);
        return Err(err);
    }

    tune_linux_tun_qdisc_best_effort(&iface);

    if let Some(ref ruleset) = ruleset_opt {
        if let Err(err) = run_nft_stdin(ruleset) {
            let _ = teardown_linux_tun_routes(&mut guard);
            return Err(err);
        }
        guard.nft_table_installed = true;
    }

    Ok(guard)
}

/// Replaces default `fq_codel` (which ECN-marks local TUN bursts and caps single-stream
/// Linux TCP upload at ~5-9 Mbps) with `fq` pacing (`flow_limit 2048` to avoid 100p
/// high-BDP tail drops), `txqueuelen 2000`, and `initcwnd 32 initrwnd 64` (best-effort).
pub fn tune_linux_tun_qdisc_best_effort(iface: &str) {
    let Ok(valid) = validate_linux_iface(iface) else {
        return;
    };
    if let Some(ip_bin) = find_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]) {
        let _ = Command::new(ip_bin)
            .args(["link", "set", "dev", valid, "txqueuelen", "2000"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new(ip_bin)
                .args([
                    "route", "change", prefix, "dev", valid, "initcwnd", "32", "initrwnd", "64",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    if let Some(tc_bin) = find_tool(&["/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc", "/bin/tc"]) {
        let high_bdp_ok = Command::new(tc_bin)
            .args([
                "qdisc",
                "replace",
                "dev",
                valid,
                "root",
                "fq",
                "limit",
                "20000",
                "flow_limit",
                "2048",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !high_bdp_ok {
            let _ = Command::new(tc_bin)
                .args(["qdisc", "replace", "dev", valid, "root", "fq"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Idempotently removes the `nftables` kill-switch table (if installed), tunnel
/// dual-stack default routes, endpoint host route, and restores prior DNS settings.
pub fn teardown_linux_tun_routes(guard: &mut LinuxTunRouteGuard) -> Result<(), VpnError> {
    if !guard.active {
        return Ok(());
    }
    guard.active = false;

    let mut first_err: Option<VpnError> = None;

    if guard.nft_table_installed {
        if let Err(e) = run_nft_stdin("table inet blindvpn_ks\ndelete table inet blindvpn_ks\n") {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        guard.nft_table_installed = false;
    }

    if guard.used_resolvectl {
        if let Some(res_bin) = find_tool(&["/usr/bin/resolvectl", "/bin/resolvectl"]) {
            let _ = Command::new(res_bin)
                .args(["revert", &guard.config.tun_iface])
                .stdin(Stdio::null())
                .status();
            let _ = Command::new(res_bin)
                .arg("flush-caches")
                .stdin(Stdio::null())
                .status();
        }
        guard.used_resolvectl = false;
    }

    if let Some(prev) = guard.saved_resolv_conf.take() {
        if let Err(e) = std::fs::write("/etc/resolv.conf", prev) {
            if first_err.is_none() {
                first_err = Some(VpnError::IoError(format!(
                    "restore /etc/resolv.conf failed: {e}"
                )));
            }
        }
    }

    let iface = &guard.config.tun_iface;
    if guard.ipv6_routes_installed {
        for target in ["::/1", "8000::/1"] {
            let _ = run_ip(&[
                "-6".to_owned(),
                "route".to_owned(),
                "del".to_owned(),
                target.to_owned(),
                "dev".to_owned(),
                iface.clone(),
            ]);
        }
        if let Some(ref raw_v6) = guard.config.tun_ipv6_cidr {
            if let Ok(v6_cidr) = validate_ipv6_cidr(raw_v6) {
                let _ = run_ip(&[
                    "-6".to_owned(),
                    "addr".to_owned(),
                    "del".to_owned(),
                    v6_cidr,
                    "dev".to_owned(),
                    iface.clone(),
                ]);
            }
        }
        guard.ipv6_routes_installed = false;
    }

    if guard.routes_applied {
        for target in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = run_ip(&[
                "route".to_owned(),
                "del".to_owned(),
                target.to_owned(),
                "dev".to_owned(),
                iface.clone(),
            ]);
        }
        if let Some(ref host_cidr) = guard.endpoint_host_route {
            if host_cidr.contains(':') {
                let _ = run_ip(&[
                    "-6".to_owned(),
                    "route".to_owned(),
                    "del".to_owned(),
                    host_cidr.clone(),
                ]);
            } else {
                let _ = run_ip(&[
                    "route".to_owned(),
                    "del".to_owned(),
                    host_cidr.clone(),
                ]);
            }
        }
        let _ = run_ip(&[
            "link".to_owned(),
            "set".to_owned(),
            "dev".to_owned(),
            iface.clone(),
            "down".to_owned(),
        ]);
        guard.routes_applied = false;
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}


/// Parses the active TUN interface name from a `BLINDVPN_L3_READY ...` line.
pub fn parse_ready_sentinel_iface(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(L3_READY_SENTINEL)?;
    for tok in rest.split_whitespace() {
        if let Some(iface) = tok.strip_prefix("iface=") {
            let valid = !iface.is_empty()
                && iface.len() <= 32
                && !iface.starts_with('-')
                && iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if valid {
                return Some(iface.to_owned());
            }
            return None;
        }
    }
    None
}

impl L3TunProcessHandle {
    /// Wraps an already-spawned child process and optional `stdin` lifetime pipe.
    pub fn from_child(
        child: std::process::Child,
        stdin: Option<std::process::ChildStdin>,
        iface: String,
    ) -> Self {
        Self {
            child,
            stdin,
            iface,
            active: true,
            last_exit_detail: None,
        }
    }

    /// Returns `true` while the helper's lifetime `stdin` pipe is still held open.
    pub fn has_stdin(&self) -> bool {
        self.stdin.is_some()
    }

    /// Returns the active kernel TUN interface name (e.g. `"bvpn0"`, `"utun4"`, `"BlindVPN"`).
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Returns `true` when the privileged L3 TUN helper reported `L3_READY_SENTINEL`.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Non-blocking liveness poll: reaps an exited helper child immediately via
    /// `try_wait()` and closes its `stdin` pipe so `[sudo] <defunct>` never leaks.
    pub fn poll_alive(&mut self) -> bool {
        if !self.active {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                self.active = false;
                drop(self.stdin.take());
                self.last_exit_detail = Some(format!("L3 TUN helper exited ({status})"));
                false
            }
            Err(err) => {
                self.active = false;
                drop(self.stdin.take());
                self.last_exit_detail = Some(format!("L3 TUN helper wait failed: {err}"));
                false
            }
        }
    }

    /// Polls liveness and returns a human-readable exit detail if the helper
    /// has already exited.
    pub fn poll_exit_detail(&mut self) -> Option<String> {
        if self.poll_alive() {
            return None;
        }
        self.last_exit_detail.clone()
    }

    /// Attempts to start the device-wide L3 TUN helper on Linux, macOS, or Windows
    /// with an explicit `KillSwitchMode`, without blocking on interactive prompts:
    /// - `KillSwitchMode::Off`: `l3-connect --pass-stdin --iface <iface>` (zero firewall rules).
    /// - `KillSwitchMode::Standard`: appends `--kill-switch standard`.
    /// - `KillSwitchMode::StrictLockdown`: appends `--kill-switch strict`.
    /// Fails closed on invalid `bp1_` pass format or unavailable privilege/TUN helper.
    pub fn spawn_for_pass_with_mode(
        pass_code: &str,
        mode: KillSwitchMode,
    ) -> Result<Self, VpnError> {
        Self::spawn_for_pass_with_endpoint(pass_code, mode, None)
    }

    /// Starts the device-wide L3 TUN helper with an explicit `KillSwitchMode` and optional
    /// PoP `udp_endpoint` override (passed on the same stdin line so sudoers rules stay fixed).
    pub fn spawn_for_pass_with_endpoint(
        pass_code: &str,
        mode: KillSwitchMode,
        udp_endpoint: Option<&str>,
    ) -> Result<Self, VpnError> {
        let pass_trimmed = pass_code.trim();
        if !pass_trimmed.starts_with("bp1_") {
            return Err(VpnError::InvalidInput);
        }
        if std::env::var("BLINDVPN_DISABLE_AUTO_TUN").ok().as_deref() == Some("1") {
            return Err(VpnError::IoError("L3 TUN auto-spawn disabled".to_owned()));
        }
        let stdin_payload = match udp_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ep) => format!("{pass_trimmed} {ep}"),
            None => pass_trimmed.to_owned(),
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let (cmd, default_iface) = build_default_l3_command(mode)
                .ok_or_else(|| VpnError::IoError("L3 TUN helper unavailable".to_owned()))?;
            spawn_l3_child_and_wait_ready(cmd, &stdin_payload, default_iface)
                .ok_or_else(|| VpnError::IoError("L3 TUN helper failed to start".to_owned()))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (mode, stdin_payload);
            Err(VpnError::IoError("L3 TUN unsupported on this platform".to_owned()))
        }
    }

    /// Attempts to start the device-wide L3 TUN helper with default `KillSwitchMode::Off`.
    pub fn spawn_for_pass(pass_code: &str) -> Result<Self, VpnError> {
        Self::spawn_for_pass_with_mode(pass_code, KillSwitchMode::Off)
    }

    /// Non-throwing wrapper around `spawn_for_pass_with_mode`.
    pub fn try_spawn_with_mode(pass: &str, mode: KillSwitchMode) -> Option<Self> {
        Self::spawn_for_pass_with_mode(pass, mode).ok()
    }

    /// Non-throwing wrapper around `spawn_for_pass_with_endpoint`.
    pub fn try_spawn_with_mode_and_endpoint(
        pass: &str,
        mode: KillSwitchMode,
        udp_endpoint: Option<&str>,
    ) -> Option<Self> {
        Self::spawn_for_pass_with_endpoint(pass, mode, udp_endpoint).ok()
    }

    /// Non-throwing wrapper around `spawn_for_pass` (default `KillSwitchMode::Off`).
    pub fn try_spawn_default(pass: &str) -> Option<Self> {
        Self::try_spawn_with_mode(pass, KillSwitchMode::Off)
    }

    /// Cleanly stops the L3 TUN child by closing `stdin` (triggering EOF teardown
    /// of firewall kill-switch, routes, and DNS) and reaping the child process.
    pub fn stop(&mut self) {
        self.active = false;
        drop(self.stdin.take());
        let _ = wait_child_exit(&mut self.child, Duration::from_secs(2));
    }
}

impl Drop for L3TunProcessHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Builds the exact fixed `blindvpn` CLI argument list for `l3-connect` under `mode`.
/// In `KillSwitchMode::Off`, omits `--kill-switch` so zero-flag sudoers rules match.
pub fn build_l3_connect_args(iface: &str, mode: KillSwitchMode) -> Vec<String> {
    let mut args = vec![
        "l3-connect".to_owned(),
        "--pass-stdin".to_owned(),
        "--iface".to_owned(),
        iface.to_owned(),
    ];
    match mode {
        KillSwitchMode::Off => {}
        KillSwitchMode::Standard | KillSwitchMode::StrictLockdown => {
            args.push("--kill-switch".to_owned());
            args.push(mode.as_str().to_owned());
        }
    }
    args
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_unix_l3_command(iface: &str, is_root: bool, mode: KillSwitchMode) -> Option<Command> {
    let l3_args = build_l3_connect_args(iface, mode);
    if is_root {
        let exe = std::env::current_exe().ok()?;
        let mut c = Command::new(exe);
        c.args(&l3_args);
        return Some(c);
    }
    let sys_bin = Path::new("/usr/local/bin/blindvpn");
    if !sys_bin.exists() {
        return None;
    }
    let sudo_bin = find_tool(&["/usr/bin/sudo", "/bin/sudo"])?;
    let mut c = Command::new(sudo_bin);
    c.args(["-n", "/usr/local/bin/blindvpn"]);
    c.args(&l3_args);
    Some(c)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn build_default_l3_command(mode: KillSwitchMode) -> Option<(Command, String)> {
    #[cfg(target_os = "linux")]
    {
        let iface = DEFAULT_TUN_IFACE.to_owned();
        let cmd = build_unix_l3_command(&iface, linux_effective_uid_is_zero(), mode)?;
        return Some((cmd, iface));
    }
    #[cfg(target_os = "macos")]
    {
        let iface = "utun".to_owned();
        let cmd = build_unix_l3_command(&iface, macos_effective_uid_is_zero(), mode)?;
        return Some((cmd, iface));
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let iface = "BlindVPN".to_owned();
        let exe = std::env::current_exe().ok()?;
        let wintun_dll = exe.parent()?.join("wintun.dll");
        if !wintun_dll.is_file() {
            return None;
        }
        let mut cmd = Command::new(&exe);
        cmd.args(build_l3_connect_args(&iface, mode));
        cmd.creation_flags(CREATE_NO_WINDOW);
        Some((cmd, iface))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn spawn_l3_child_and_wait_ready(
    mut cmd: Command,
    pass: &str,
    default_iface: String,
) -> Option<L3TunProcessHandle> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    if stdin
        .write_all(format!("{}\n", pass.trim()).as_bytes())
        .is_err()
        || stdin.flush().is_err()
    {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let stdout = child.stdout.take()?;
    let fallback_iface = default_iface.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    let _ = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let mut ready_iface = None;
        for _ in 0..8 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(parsed) = parse_ready_sentinel_iface(&line) {
                        ready_iface = Some(parsed);
                        break;
                    }
                    if line.starts_with(L3_READY_SENTINEL) {
                        ready_iface = Some(fallback_iface);
                        break;
                    }
                }
            }
        }
        let _ = tx.send(ready_iface);
    });
    let ready_iface = rx.recv_timeout(Duration::from_secs(7)).ok().flatten();
    let Some(iface) = ready_iface else {
        drop(stdin);
        let _ = wait_child_exit(&mut child, Duration::from_millis(800));
        return None;
    };
    Some(L3TunProcessHandle::from_child(child, Some(stdin), iface))
}

#[cfg(target_os = "macos")]
fn macos_effective_uid_is_zero() -> bool {
    let Ok(out) = Command::new("/usr/bin/id")
        .arg("-u")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "0"
}

#[cfg(target_os = "linux")]
fn linux_effective_uid_is_zero() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(eff) = rest.split_whitespace().nth(1) {
                return eff == "0";
            }
        }
    }
    false
}

fn wait_child_exit(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    }
}

