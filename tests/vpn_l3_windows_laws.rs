#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use blindvpn::vpn_l3_proto::{tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams};
use blindvpn::vpn_l3_windows::{
    apply_windows_tun_routes, build_windows_netsh_plan, build_windows_teardown_plan,
    parse_windows_route_print, plan_windows_killswitch_commands, validate_ipv4_endpoint,
    validate_windows_endpoint, validate_windows_iface, WindowsTunNetConfig,
    DEFAULT_WINDOWS_TUN_IFACE, WINDOWS_KS_RULE_NAMES,
};
use blindvpn::VpnError;

fn sample_windows_cfg(mode: KillSwitchMode) -> WindowsTunNetConfig {
    let mut cfg = WindowsTunNetConfig::from_session(
        DEFAULT_WINDOWS_TUN_IFACE,
        "203.0.113.10",
        443,
        &L3SessionParams {
            assigned_ipv4: [10, 66, 0, 2],
            dns_ipv4: [10, 66, 0, 1],
            mtu: 1420,
        },
    );
    cfg.kill_switch_mode = mode;
    cfg
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimProto {
    Udp,
    Tcp,
    Icmpv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimVerdict {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRangeSetKind {
    Any,
    V4,
    V6,
}

#[derive(Debug, Clone)]
enum IpRangeList {
    Any,
    V4(Vec<(u32, u32)>),
    V6(Vec<(u128, u128)>),
}

impl IpRangeList {
    fn kind(&self) -> IpRangeSetKind {
        match self {
            Self::Any => IpRangeSetKind::Any,
            Self::V4(_) => IpRangeSetKind::V4,
            Self::V6(_) => IpRangeSetKind::V6,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::Any, _) => true,
            (Self::V4(ranges), IpAddr::V4(v4)) => {
                let x = u32::from(v4);
                ranges.iter().any(|&(lo, hi)| x >= lo && x <= hi)
            }
            (Self::V6(ranges), IpAddr::V6(v6)) => {
                let x = u128::from(v6);
                ranges.iter().any(|&(lo, hi)| x >= lo && x <= hi)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct SimFirewallRule {
    name: String,
    is_block: bool,
    proto: Option<SimProto>,
    local_ip: IpRangeList,
    remote_ip: IpRangeList,
    local_ports: Option<Vec<(u16, u16)>>,
    remote_ports: Option<Vec<(u16, u16)>>,
}

impl SimFirewallRule {
    fn matches(
        &self,
        local_ip: IpAddr,
        remote_ip: IpAddr,
        proto: SimProto,
        local_port: u16,
        remote_port: u16,
    ) -> bool {
        if let Some(rule_proto) = self.proto {
            if rule_proto != proto {
                return false;
            }
        }
        // If either address filter is v4-only or v6-only, enforce family compatibility.
        let pkt_is_v4 = local_ip.is_ipv4() && remote_ip.is_ipv4();
        let pkt_is_v6 = local_ip.is_ipv6() && remote_ip.is_ipv6();
        if !pkt_is_v4 && !pkt_is_v6 {
            return false;
        }
        match (self.local_ip.kind(), self.remote_ip.kind(), pkt_is_v4) {
            (IpRangeSetKind::V4, _, false) | (_, IpRangeSetKind::V4, false) => return false,
            (IpRangeSetKind::V6, _, true) | (_, IpRangeSetKind::V6, true) => return false,
            _ => {}
        }
        if !self.local_ip.contains(local_ip) || !self.remote_ip.contains(remote_ip) {
            return false;
        }
        if let Some(ref ports) = self.local_ports {
            if !ports.iter().any(|&(lo, hi)| local_port >= lo && local_port <= hi) {
                return false;
            }
        }
        if let Some(ref ports) = self.remote_ports {
            if !ports
                .iter()
                .any(|&(lo, hi)| remote_port >= lo && remote_port <= hi)
            {
                return false;
            }
        }
        true
    }
}

fn parse_v4_cidr_or_range(tok: &str) -> (u32, u32) {
    if let Some((base_s, pfx_s)) = tok.split_once('/') {
        let base: Ipv4Addr = base_s.parse().expect("valid v4 CIDR base");
        let pfx: u8 = pfx_s.parse().expect("valid v4 CIDR prefix");
        assert!(pfx <= 32, "invalid v4 prefix {pfx}");
        if pfx == 0 {
            return (0, u32::MAX);
        }
        let mask = !0u32 << (32 - pfx);
        let lo = u32::from(base) & mask;
        return (lo, lo | !mask);
    }
    if let Some((a_s, b_s)) = tok.split_once('-') {
        let a: Ipv4Addr = a_s.parse().expect("valid v4 range start");
        let b: Ipv4Addr = b_s.parse().expect("valid v4 range end");
        let lo = u32::from(a);
        let hi = u32::from(b);
        assert!(lo < hi, "non-increasing v4 range {tok}");
        return (lo, hi);
    }
    let ip: Ipv4Addr = tok.parse().expect("valid single v4");
    let v = u32::from(ip);
    (v, v)
}

fn parse_v6_cidr_or_range(tok: &str) -> (u128, u128) {
    if let Some((base_s, pfx_s)) = tok.split_once('/') {
        let base: Ipv6Addr = base_s.parse().expect("valid v6 CIDR base");
        let pfx: u8 = pfx_s.parse().expect("valid v6 CIDR prefix");
        assert!(pfx <= 128, "invalid v6 prefix {pfx}");
        if pfx == 0 {
            return (0, u128::MAX);
        }
        let mask = !0u128 << (128 - pfx);
        let lo = u128::from(base) & mask;
        return (lo, lo | !mask);
    }
    if let Some((a_s, b_s)) = tok.split_once('-') {
        let a: Ipv6Addr = a_s.parse().expect("valid v6 range start");
        let b: Ipv6Addr = b_s.parse().expect("valid v6 range end");
        let lo = u128::from(a);
        let hi = u128::from(b);
        assert!(lo < hi, "non-increasing v6 range {tok}");
        return (lo, hi);
    }
    let ip: Ipv6Addr = tok.parse().expect("valid single v6");
    let v = u128::from(ip);
    (v, v)
}

fn parse_ip_range_list(spec: &str) -> IpRangeList {
    assert!(!spec.eq_ignore_ascii_case("any"), "must not pass 'any' explicitly");
    let parts: Vec<&str> = spec.split(',').collect();
    assert!(!parts.is_empty() && !parts[0].is_empty(), "empty IP range list");
    let is_v6 = parts[0].contains(':');
    if is_v6 {
        let mut out = Vec::with_capacity(parts.len());
        let mut prev_hi: Option<u128> = None;
        for part in parts {
            let (lo, hi) = parse_v6_cidr_or_range(part);
            if let Some(p) = prev_hi {
                assert!(lo > p, "unsorted or overlapping v6 intervals in {spec}");
            }
            prev_hi = Some(hi);
            out.push((lo, hi));
        }
        IpRangeList::V6(out)
    } else {
        let mut out = Vec::with_capacity(parts.len());
        let mut prev_hi: Option<u32> = None;
        for part in parts {
            let (lo, hi) = parse_v4_cidr_or_range(part);
            if let Some(p) = prev_hi {
                assert!(lo > p, "unsorted or overlapping v4 intervals in {spec}");
            }
            prev_hi = Some(hi);
            out.push((lo, hi));
        }
        IpRangeList::V4(out)
    }
}

fn parse_port_ranges(spec: &str) -> Vec<(u16, u16)> {
    spec.split(',')
        .map(|part| {
            if let Some((a_s, b_s)) = part.split_once('-') {
                let lo: u16 = a_s.parse().expect("valid port lo");
                let hi: u16 = b_s.parse().expect("valid port hi");
                assert!(lo <= hi, "invalid port range {part}");
                (lo, hi)
            } else {
                let p: u16 = part.parse().expect("valid single port");
                (p, p)
            }
        })
        .collect()
}

fn parse_netsh_firewall_rules(plan: &[(String, Vec<String>)]) -> Vec<SimFirewallRule> {
    let mut rules = Vec::new();
    for (prog, args) in plan {
        if prog != "netsh" || args.first().map(String::as_str) != Some("advfirewall") {
            continue;
        }
        assert_eq!(
            args.get(0..4).map(|s| s.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(vec!["advfirewall", "firewall", "add", "rule"])
        );
        let mut name = String::new();
        let mut is_block: Option<bool> = None;
        let mut proto: Option<SimProto> = None;
        let mut local_ip = IpRangeList::Any;
        let mut remote_ip = IpRangeList::Any;
        let mut local_ports = None;
        let mut remote_ports = None;
        let mut seen_dir_out = false;

        for arg in &args[4..] {
            if let Some(v) = arg.strip_prefix("name=") {
                name = v.to_owned();
            } else if arg == "dir=out" {
                seen_dir_out = true;
            } else if arg == "action=allow" {
                is_block = Some(false);
            } else if arg == "action=block" {
                is_block = Some(true);
            } else if let Some(v) = arg.strip_prefix("protocol=") {
                proto = Some(match v {
                    "UDP" => SimProto::Udp,
                    "TCP" => SimProto::Tcp,
                    other => panic!("unexpected protocol {other}"),
                });
            } else if let Some(v) = arg.strip_prefix("localip=") {
                local_ip = parse_ip_range_list(v);
            } else if let Some(v) = arg.strip_prefix("remoteip=") {
                remote_ip = parse_ip_range_list(v);
            } else if let Some(v) = arg.strip_prefix("localport=") {
                local_ports = Some(parse_port_ranges(v));
            } else if let Some(v) = arg.strip_prefix("remoteport=") {
                remote_ports = Some(parse_port_ranges(v));
            }
        }
        assert!(seen_dir_out, "rule {name} must specify dir=out");
        let is_block = is_block.expect("rule must specify action");
        if is_block {
            assert!(
                !matches!(local_ip, IpRangeList::Any),
                "block rule {name} must never use localip=any"
            );
            assert!(
                !matches!(remote_ip, IpRangeList::Any),
                "block rule {name} must never use remoteip=any"
            );
        }
        rules.push(SimFirewallRule {
            name,
            is_block,
            proto,
            local_ip,
            remote_ip,
            local_ports,
            remote_ports,
        });
    }
    rules
}

/// Evaluates Windows Defender Firewall outbound precedence:
/// ANY matching `action=block` rule ALWAYS overrides ANY `action=allow` rule,
/// regardless of rule order.
fn eval_windows_firewall(
    rules: &[SimFirewallRule],
    local_ip: IpAddr,
    remote_ip: IpAddr,
    proto: SimProto,
    local_port: u16,
    remote_port: u16,
) -> SimVerdict {
    let mut blocked_by: Option<&str> = None;
    for rule in rules {
        if rule.is_block && rule.matches(local_ip, remote_ip, proto, local_port, remote_port) {
            blocked_by = Some(rule.name.as_str());
            break;
        }
    }
    if blocked_by.is_some() {
        SimVerdict::Block
    } else {
        SimVerdict::Allow
    }
}

#[test]
fn parse_windows_route_print_extracts_lowest_metric_default_gw_and_rejects_on_link() {
    let route_stdout = "\
===========================================================================
Interface List
 12...00 15 5d 01 02 03 ......Realtek PCIe GbE Family Controller
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.254  192.168.1.99     281
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.42      25
          0.0.0.0          0.0.0.0         On-link       10.66.0.2        5
===========================================================================
Persistent Routes:
          0.0.0.0          0.0.0.0      10.0.0.1        10.0.0.2          1
";
    let parsed = parse_windows_route_print(route_stdout);
    assert_eq!(
        parsed,
        Some(("192.168.1.1".to_owned(), "192.168.1.42".to_owned()))
    );

    let on_link_only = "\
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0         On-link       10.66.0.2        5
Persistent Routes:
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.42      1
";
    let none_parsed = parse_windows_route_print(on_link_only);
    assert_eq!(none_parsed, None);
    assert_ne!(parsed, none_parsed);
    assert_eq!(parse_windows_route_print(""), None);
    assert_eq!(parse_windows_route_print("garbage & | ; \n"), None);
}

#[test]
fn windows_validators_reject_injection_and_accept_valid_inputs() {
    assert_eq!(validate_windows_iface("BlindVPN"), Ok("BlindVPN"));
    assert_eq!(validate_windows_iface("bvpn0"), Ok("bvpn0"));
    assert_eq!(validate_windows_iface("Blind_Tun-1"), Ok("Blind_Tun-1"));

    let bad_ifaces = [
        "",
        "-BlindVPN",
        "lo",
        "Loopback",
        "BlindVPN & calc",
        "BlindVPN|whoami",
        "BlindVPN;dir",
        "BlindVPN\"x",
        "BlindVPN\ncalc",
        "BlindVPN\rcalc",
        "Blind VPN",
        "BlindVPN$env",
        "BlindVPN`id`",
    ];
    for bad in bad_ifaces {
        assert_eq!(
            validate_windows_iface(bad),
            Err(VpnError::InvalidInput),
            "must reject iface {bad:?}"
        );
    }
    let too_long = "a".repeat(33);
    assert_eq!(validate_windows_iface(&too_long), Err(VpnError::InvalidInput));

    assert!(validate_ipv4_endpoint("203.0.113.10").is_ok());
    assert!(validate_ipv4_endpoint("192.168.1.1").is_ok());
    assert!(validate_windows_endpoint("2606:4700::1").is_ok());
    assert!(validate_windows_endpoint("203.0.113.10").is_ok());
    let bad_ips = [
        "",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "203.0.113.10 & calc",
        "203.0.113.10|whoami",
        "203.0.113.10;dir",
        "203.0.113.10\n",
        " 203.0.113.10",
    ];
    for bad_ip in bad_ips {
        assert_eq!(
            validate_ipv4_endpoint(bad_ip),
            Err(VpnError::InvalidInput),
            "must reject ip {bad_ip:?}"
        );
        assert_eq!(
            validate_windows_endpoint(bad_ip),
            Err(VpnError::InvalidInput),
            "must reject generic ip {bad_ip:?}"
        );
    }

    let bad_v6 = ["::", "::1", "ff02::1", "fe80::1", "fe80::1%12", "[2001:db8::1]"];
    for bad in bad_v6 {
        assert_eq!(
            validate_windows_endpoint(bad),
            Err(VpnError::InvalidInput),
            "must reject v6 {bad:?}"
        );
    }
}

#[test]
fn windows_default_off_mode_emits_zero_firewall_rules_and_dual_stack_routes() {
    let default_cfg = WindowsTunNetConfig::default();
    assert_eq!(default_cfg.kill_switch_mode, KillSwitchMode::Off);
    assert_eq!(
        default_cfg.assigned_ipv6,
        tun_ipv6_from_ipv4(default_cfg.assigned_ipv4)
    );

    let cfg = sample_windows_cfg(KillSwitchMode::Off);
    assert_eq!(cfg.kill_switch_mode, KillSwitchMode::Off);
    assert_eq!(
        cfg.assigned_ipv6,
        [0xfd, 0x66, 0xb1, 0x1d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    );

    let off_cmds = plan_windows_killswitch_commands(&cfg).expect("off ks cmds");
    assert!(off_cmds.is_empty(), "Off mode MUST emit 0 firewall rules");

    let plan = build_windows_netsh_plan(&cfg, Some("192.168.1.1")).expect("off plan");
    let fw_rules = parse_netsh_firewall_rules(&plan);
    assert!(fw_rules.is_empty(), "Off plan MUST emit 0 advfirewall rules");

    assert!(plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ipv6",
                "set",
                "address",
                "interface=BlindVPN",
                "address=fd66:b11d::2/64",
                "store=active",
            ]
    }));
    assert!(plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ipv6",
                "add",
                "route",
                "prefix=::/1",
                "interface=BlindVPN",
                "nexthop=::",
                "metric=5",
                "store=active",
            ]
    }));
    assert!(plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ipv6",
                "add",
                "route",
                "prefix=8000::/1",
                "interface=BlindVPN",
                "nexthop=::",
                "metric=5",
                "store=active",
            ]
    }));
}

#[test]
fn windows_firewall_simulator_proves_standard_vs_strict_and_block_wins_precedence() {
    let std_cfg = sample_windows_cfg(KillSwitchMode::Standard);
    let strict_cfg = sample_windows_cfg(KillSwitchMode::StrictLockdown);
    let std_plan = build_windows_netsh_plan(&std_cfg, Some("192.168.1.1")).expect("std plan");
    let strict_plan =
        build_windows_netsh_plan(&strict_cfg, Some("192.168.1.1")).expect("strict plan");
    assert_ne!(std_plan, strict_plan);

    let std_rules = parse_netsh_firewall_rules(&std_plan);
    let strict_rules = parse_netsh_firewall_rules(&strict_plan);
    assert_eq!(std_rules.len(), WINDOWS_KS_RULE_NAMES.len());
    assert_eq!(strict_rules.len(), WINDOWS_KS_RULE_NAMES.len());
    for rule_name in WINDOWS_KS_RULE_NAMES {
        assert!(rule_name.starts_with("BlindVPN-KS-"));
        assert!(std_rules.iter().any(|r| r.name == rule_name));
        assert!(strict_rules.iter().any(|r| r.name == rule_name));
    }

    let tun_v4 = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2));
    let tun_dns_v4 = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1));
    let tun_v6 = IpAddr::V6(Ipv6Addr::new(0xfd66, 0xb11d, 0, 0, 0, 0, 0, 2));
    let tun_dns_v6 = IpAddr::V6(Ipv6Addr::new(0xfd66, 0xb11d, 0, 0, 0, 0, 0, 1));
    let lan_local_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
    let lan_local_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10));
    let pub_local_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2));
    let endpoint_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let pub_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let pub_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    let lo_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let lo_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    for (label, rules) in [("Standard", &std_rules), ("StrictLockdown", &strict_rules)] {
        // Tunnel IPv4 & IPv6 + DNS must PASS under block-wins precedence.
        assert_eq!(
            eval_windows_firewall(rules, tun_v4, pub_v4, SimProto::Tcp, 51234, 443),
            SimVerdict::Allow,
            "{label}: tunnel v4 HTTPS must pass"
        );
        assert_eq!(
            eval_windows_firewall(rules, tun_v4, tun_dns_v4, SimProto::Udp, 51235, 53),
            SimVerdict::Allow,
            "{label}: tunnel v4 DNS must pass"
        );
        assert_eq!(
            eval_windows_firewall(rules, tun_v6, pub_v6, SimProto::Tcp, 51236, 443),
            SimVerdict::Allow,
            "{label}: tunnel v6 HTTPS must pass"
        );
        assert_eq!(
            eval_windows_firewall(rules, tun_v6, tun_dns_v6, SimProto::Udp, 51237, 53),
            SimVerdict::Allow,
            "{label}: tunnel v6 DNS must pass"
        );

        // VPN endpoint UDP + TCP 443 must PASS.
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, endpoint_v4, SimProto::Udp, 55000, 443),
            SimVerdict::Allow,
            "{label}: VPN endpoint UDP must pass"
        );
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, endpoint_v4, SimProto::Tcp, 55001, 443),
            SimVerdict::Allow,
            "{label}: VPN endpoint TCP must pass"
        );

        // Loopback v4 & v6 must PASS.
        assert_eq!(
            eval_windows_firewall(rules, lo_v4, lo_v4, SimProto::Tcp, 50000, 8080),
            SimVerdict::Allow,
            "{label}: loopback v4 must pass"
        );
        assert_eq!(
            eval_windows_firewall(rules, lo_v6, lo_v6, SimProto::Udp, 50001, 53),
            SimVerdict::Allow,
            "{label}: loopback v6 DNS must pass"
        );

        // DHCP renewal must PASS.
        let bcast = IpAddr::V4(Ipv4Addr::BROADCAST);
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, bcast, SimProto::Udp, 68, 67),
            SimVerdict::Allow,
            "{label}: DHCP broadcast must pass"
        );

        // ISP / hotspot DNS (v4 + v6) and DoT must BLOCK in both active modes.
        let hotspot_dns = IpAddr::V4(Ipv4Addr::new(172, 20, 10, 1));
        let router_dns_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let router_dns_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, hotspot_dns, SimProto::Udp, 52000, 53),
            SimVerdict::Block,
            "{label}: hotspot DNS UDP must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, router_dns_v4, SimProto::Tcp, 52001, 53),
            SimVerdict::Block,
            "{label}: router DNS TCP must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, pub_v4, SimProto::Tcp, 52002, 853),
            SimVerdict::Block,
            "{label}: DoT 853 must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v6, router_dns_v6, SimProto::Udp, 52003, 53),
            SimVerdict::Block,
            "{label}: router v6 DNS UDP must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, pub_local_v6, pub_v6, SimProto::Udp, 52004, 53),
            SimVerdict::Block,
            "{label}: public v6 DNS UDP must block"
        );

        // Non-tunnel public IPv4 & IPv6 leaks must BLOCK.
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, pub_v4, SimProto::Tcp, 52010, 443),
            SimVerdict::Block,
            "{label}: public v4 leak TCP must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, lan_local_v4, pub_v4, SimProto::Udp, 52011, 443),
            SimVerdict::Block,
            "{label}: public v4 leak UDP must block"
        );
        assert_eq!(
            eval_windows_firewall(rules, pub_local_v6, pub_v6, SimProto::Tcp, 52012, 443),
            SimVerdict::Block,
            "{label}: public v6 leak must block"
        );
    }

    // Counterfactual Standard vs StrictLockdown: LAN, Tailscale, MagicDNS, Link-Local.
    let lan_peer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let lan_10 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let lan_172 = IpAddr::V4(Ipv4Addr::new(172, 16, 5, 10));
    let ts_peer_v4 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5));
    let magic_dns_v4 = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
    let ts_local_v6 = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2));
    let ts_peer_v6 = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1));
    let magic_dns_v6 = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053));
    let ndp_dst = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1));

    let standard_verdict_lan =
        eval_windows_firewall(&std_rules, lan_local_v4, lan_peer, SimProto::Tcp, 53000, 8080);
    let strict_verdict_lan = eval_windows_firewall(
        &strict_rules,
        lan_local_v4,
        lan_peer,
        SimProto::Tcp,
        53000,
        8080,
    );
    assert_eq!(standard_verdict_lan, SimVerdict::Allow);
    assert_eq!(strict_verdict_lan, SimVerdict::Block);
    assert_ne!(standard_verdict_lan, strict_verdict_lan);

    assert_eq!(
        eval_windows_firewall(&std_rules, lan_local_v4, lan_10, SimProto::Tcp, 53001, 22),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&strict_rules, lan_local_v4, lan_10, SimProto::Tcp, 53001, 22),
        SimVerdict::Block
    );
    assert_eq!(
        eval_windows_firewall(&std_rules, lan_local_v4, lan_172, SimProto::Tcp, 53002, 443),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&strict_rules, lan_local_v4, lan_172, SimProto::Tcp, 53002, 443),
        SimVerdict::Block
    );

    let standard_verdict_ts = eval_windows_firewall(
        &std_rules,
        lan_local_v4,
        ts_peer_v4,
        SimProto::Udp,
        41641,
        41641,
    );
    let strict_verdict_ts = eval_windows_firewall(
        &strict_rules,
        lan_local_v4,
        ts_peer_v4,
        SimProto::Udp,
        41641,
        41641,
    );
    assert_eq!(standard_verdict_ts, SimVerdict::Allow);
    assert_eq!(strict_verdict_ts, SimVerdict::Block);
    assert_ne!(standard_verdict_ts, strict_verdict_ts);

    assert_eq!(
        eval_windows_firewall(&std_rules, lan_local_v4, magic_dns_v4, SimProto::Udp, 53010, 53),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&strict_rules, lan_local_v4, magic_dns_v4, SimProto::Udp, 53010, 53),
        SimVerdict::Block
    );

    assert_eq!(
        eval_windows_firewall(&std_rules, ts_local_v6, ts_peer_v6, SimProto::Tcp, 53011, 8080),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&strict_rules, ts_local_v6, ts_peer_v6, SimProto::Tcp, 53011, 8080),
        SimVerdict::Block
    );
    assert_eq!(
        eval_windows_firewall(&std_rules, ts_local_v6, magic_dns_v6, SimProto::Udp, 53012, 53),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&strict_rules, ts_local_v6, magic_dns_v6, SimProto::Udp, 53012, 53),
        SimVerdict::Block
    );
    assert_eq!(
        eval_windows_firewall(&std_rules, lan_local_v6, ndp_dst, SimProto::Icmpv6, 0, 0),
        SimVerdict::Allow
    );
}

#[test]
fn windows_ipv6_endpoint_excludes_endpoint_from_public_v6_block_and_rejects_injection() {
    let mut cfg = sample_windows_cfg(KillSwitchMode::Standard);
    cfg.vpn_endpoint_ip = "2606:4700::1".to_owned();
    let plan = build_windows_netsh_plan(&cfg, None).expect("v6 endpoint plan");
    let rules = parse_netsh_firewall_rules(&plan);

    let local_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2));
    let ep_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));
    let other_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2));

    assert_eq!(
        eval_windows_firewall(&rules, local_v6, ep_v6, SimProto::Udp, 54000, 443),
        SimVerdict::Allow
    );
    assert_eq!(
        eval_windows_firewall(&rules, local_v6, other_v6, SimProto::Udp, 54000, 443),
        SimVerdict::Block
    );

    let mut injected_iface = cfg.clone();
    injected_iface.iface_name = "BlindVPN & calc".to_owned();
    assert_eq!(
        build_windows_netsh_plan(&injected_iface, Some("192.168.1.1")),
        Err(VpnError::InvalidInput)
    );

    let mut injected_ep = cfg.clone();
    injected_ep.vpn_endpoint_ip = "203.0.113.10|calc".to_owned();
    assert_eq!(
        build_windows_netsh_plan(&injected_ep, Some("192.168.1.1")),
        Err(VpnError::InvalidInput)
    );

    assert_eq!(
        build_windows_netsh_plan(&cfg, Some("192.168.1.1;whoami")),
        Err(VpnError::InvalidInput)
    );

    let mut zero_port = cfg.clone();
    zero_port.vpn_port = 0;
    assert_eq!(
        build_windows_netsh_plan(&zero_port, Some("192.168.1.1")),
        Err(VpnError::InvalidInput)
    );

    let mut bad_v6_tun = cfg.clone();
    bad_v6_tun.assigned_ipv6 = Ipv6Addr::LOCALHOST.octets();
    assert_eq!(
        build_windows_netsh_plan(&bad_v6_tun, None),
        Err(VpnError::InvalidInput)
    );
}

#[test]
fn windows_teardown_plan_deletes_rules_routes_and_flushes_dns() {
    let cfg = sample_windows_cfg(KillSwitchMode::Off);
    let td_with_host = build_windows_teardown_plan(&cfg, true).expect("teardown with host");
    let td_without_host = build_windows_teardown_plan(&cfg, false).expect("teardown without host");
    assert_ne!(td_with_host, td_without_host);

    for rule_name in WINDOWS_KS_RULE_NAMES {
        let name_arg = format!("name={rule_name}");
        assert!(td_with_host.iter().any(|(p, args)| {
            p == "netsh"
                && args == &["advfirewall", "firewall", "delete", "rule", &name_arg]
        }));
    }
    assert!(td_with_host
        .iter()
        .any(|(p, args)| p == "route" && args == &["DELETE", "0.0.0.0", "MASK", "128.0.0.0"]));
    assert!(td_with_host
        .iter()
        .any(|(p, args)| p == "route" && args == &["DELETE", "128.0.0.0", "MASK", "128.0.0.0"]));
    assert!(td_with_host.iter().any(|(p, args)| {
        p == "netsh"
            && args
                == &[
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    "prefix=::/1",
                    "interface=BlindVPN",
                    "store=active",
                ]
    }));
    assert!(td_with_host.iter().any(|(p, args)| {
        p == "netsh"
            && args
                == &[
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    "prefix=8000::/1",
                    "interface=BlindVPN",
                    "store=active",
                ]
    }));
    assert!(td_with_host.iter().any(|(p, args)| {
        p == "route" && args == &["DELETE", "203.0.113.10", "MASK", "255.255.255.255"]
    }));
    assert!(td_with_host
        .iter()
        .any(|(p, args)| p == "ipconfig" && args == &["/flushdns"]));

    let mut bad = cfg.clone();
    bad.iface_name = "bad;name".to_owned();
    assert!(matches!(apply_windows_tun_routes(&bad), Err(VpnError::InvalidInput)));
    if cfg!(not(target_os = "windows")) {
        assert!(matches!(
            apply_windows_tun_routes(&cfg),
            Err(VpnError::UnsupportedPlatform)
        ));
    }
}

#[test]
fn tun_windows_ffi_abi_and_wininet_invariants() {
    let src = include_str!("../src/os/native_os/tun_windows.rs");
    assert!(src.is_ascii(), "tun_windows.rs must be pure 7-bit ASCII");
    assert!(!src.contains(concat!(".cla", "mp(")));
    assert!(!src.contains(concat!("#[al", "low(")));
    assert!(src.contains("#![cfg(target_os = \"windows\")]"));
    assert!(src.contains("unsafe impl Send for WindowsWintun"));
    assert!(src.contains("impl L3PacketIo for WindowsWintun"));

    let required_tokens = [
        "LoadLibraryW",
        "GetProcAddress",
        "FreeLibrary",
        "SetConsoleCtrlHandler",
        "WintunCreateAdapter",
        "WintunCloseAdapter",
        "WintunStartSession",
        "WintunEndSession",
        "WintunReceivePacket",
        "WintunReleaseReceivePacket",
        "WintunAllocateSendPacket",
        "WintunSendPacket",
        "ERROR_NO_MORE_ITEMS: u32 = 259",
        "ErrorKind::WouldBlock",
        "pub fn install_shutdown_signal_handlers()",
    ];
    for tok in required_tokens {
        assert!(src.contains(tok), "missing required FFI/ABI token: {tok}");
    }
}

#[test]
fn windows_installer_verifies_wintun_and_exe_sha256_fail_closed() {
    let ps1 = include_str!("../desktop/windows/install_blindvpn_windows.ps1");
    assert!(ps1.is_ascii(), "Windows installer must be pure 7-bit ASCII");
    assert!(!ps1.contains("2-Hop"));
    assert!(!ps1.contains("if ($Expected -and"));
    assert!(ps1.contains("[0-9a-f]{64}"));
    assert!(ps1.contains("blindvpn-windows-x86_64.exe"));
    assert!(ps1.contains("wintun.dll"));
    assert!(ps1.contains("SHA256SUMS"));
    assert!(ps1.contains("blindvpn.ico"));
    assert!(ps1.contains("IconLocation"));
    assert!(ps1.contains("BlindVPN Client"));
    assert!(ps1.contains("netsh advfirewall"));
    assert!(ps1.contains("throw \"SHA-256 verification failed"));
}

#[test]
fn windows_winsock_sockbuf_wintun_wait_and_compartment_mss_fq_codel_counterfactuals() {
    const LINUX_SOL_SOCKET: i32 = 1;
    const LINUX_SO_SNDBUF: i32 = 7;
    const LINUX_SO_RCVBUF: i32 = 8;
    const WINSOCK_SOL_SOCKET: i32 = 0xffff;
    const WINSOCK_SO_SNDBUF: i32 = 0x1001;
    const WINSOCK_SO_RCVBUF: i32 = 0x1002;

    assert_ne!(WINSOCK_SOL_SOCKET, LINUX_SOL_SOCKET);
    assert_ne!(WINSOCK_SO_SNDBUF, LINUX_SO_SNDBUF);
    assert_ne!(WINSOCK_SO_RCVBUF, LINUX_SO_RCVBUF);

    let win_src = include_str!("../src/os/native_os/tun_windows.rs");
    let linux_src = include_str!("../src/os/native_os/tun_linux.rs");
    let cli_src = include_str!("../src/bin/blindvpn.rs");

    for required in [
        "pub const SOL_SOCKET: i32 = 0xffff;",
        "pub const SO_SNDBUF: i32 = 0x1001;",
        "pub const SO_RCVBUF: i32 = 0x1002;",
        "8 * 1024 * 1024",
        "4 * 1024 * 1024",
        "2 * 1024 * 1024",
        "1024 * 1024",
        "AsRawSocket",
        "#[link(name = \"ws2_32\")]",
        "fn setsockopt(",
        "pub fn tune_udp_socket_buffers(sock: &UdpSocket)",
        "WintunGetReadWaitEvent",
        "WaitForSingleObject",
        "fn wait_readable(&self, _udp_sock: &UdpSocket, max_wait: Duration) -> bool",
    ] {
        assert!(win_src.contains(required), "tun_windows.rs missing {required}");
    }
    for forbidden_linux_leak in [
        "SOL_SOCKET: i32 = 1;",
        "SO_SNDBUF: i32 = 7;",
        "SO_RCVBUF: i32 = 8;",
        "SO_RCVBUFFORCE",
        "SO_SNDBUFFORCE",
    ] {
        assert!(
            !win_src.contains(forbidden_linux_leak),
            "tun_windows.rs must not leak Linux constant {forbidden_linux_leak}"
        );
    }
    assert!(linux_src.contains("SOL_SOCKET: c_int = 1;"));
    assert!(linux_src.contains("SO_RCVBUF: c_int = 8;"));
    assert!(cli_src.contains("cfg.udp_socket_tuner = Some(tun_windows::tune_udp_socket_buffers);"));


}

#[test]
fn windows_dns_metric_smhnr_and_self_elevation_counterfactuals() {
    let off_cfg = sample_windows_cfg(KillSwitchMode::Off);
    let std_cfg = sample_windows_cfg(KillSwitchMode::Standard);
    let setup_plan = build_windows_netsh_plan(&off_cfg, Some("192.168.1.1")).expect("setup plan");
    let std_plan = build_windows_netsh_plan(&std_cfg, Some("192.168.1.1")).expect("std plan");
    let teardown_plan = build_windows_teardown_plan(&off_cfg, true).expect("teardown plan");

    assert_ne!(setup_plan, teardown_plan);
    assert_ne!(setup_plan, std_plan);
    assert!(parse_netsh_firewall_rules(&setup_plan).is_empty());
    assert_eq!(parse_netsh_firewall_rules(&std_plan).len(), 16);

    assert!(setup_plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ip",
                "set",
                "dns",
                "name=BlindVPN",
                "source=static",
                "addr=10.66.0.1",
                "validate=no",
            ]
    }));
    assert!(setup_plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ipv4",
                "set",
                "interface",
                "interface=BlindVPN",
                "metric=5",
            ]
    }));
    assert!(setup_plan.iter().any(|(p, a)| {
        p == "reg"
            && a == &[
                "add",
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "/v",
                "DisableSmartNameResolution",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ]
    }));

    assert!(teardown_plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ip",
                "set",
                "dns",
                "name=BlindVPN",
                "source=dhcp",
            ]
    }));
    assert!(teardown_plan.iter().any(|(p, a)| {
        p == "netsh"
            && a == &[
                "interface",
                "ipv4",
                "set",
                "interface",
                "interface=BlindVPN",
                "metric=automatic",
            ]
    }));
    assert!(teardown_plan.iter().any(|(p, a)| {
        p == "reg"
            && a == &[
                "delete",
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "/v",
                "DisableSmartNameResolution",
                "/f",
            ]
    }));

    let ps1 = include_str!("../desktop/windows/install_blindvpn_windows.ps1");
    for required in [
        "-NoElevate",
        "-NonInteractive",
        "-Verb RunAs",
        "$env:ProgramFiles",
        "BlindVPN-L3-Helper",
        "L3 Wintun Ready",
        "Degraded: SOCKS5 only (re-run elevated for L3 + DNS acceleration)",
    ] {
        assert!(ps1.contains(required), "install_blindvpn_windows.ps1 missing {required}");
    }
    assert!(
        !ps1.contains("-WindowStyle Minimized"),
        "Windows GUI binary must launch normally without -WindowStyle Minimized"
    );
}

#[test]
fn windows_gui_subsystem_and_zero_console_flash_laws() {
    let bin_src = include_str!("../src/bin/blindvpn.rs");
    assert!(
        bin_src.contains(r#"#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]"#),
        "blindvpn.rs must declare windows_subsystem = \"windows\" so Windows never attaches a mandatory terminal"
    );
    assert!(
        bin_src.contains("AttachConsole"),
        "blindvpn.rs must attach parent console only for explicit CLI subcommands"
    );
    for (name, src) in [
        ("client_support.rs", include_str!("../src/ui/client_support.rs")),
        ("self_update.rs", include_str!("../src/ui/self_update.rs")),
        ("vpn_l3_windows.rs", include_str!("../src/os/vpn_l3_windows.rs")),
        ("sys_proxy.rs", include_str!("../src/os/vpn_l3_client/sys_proxy.rs")),
        ("actions.rs", include_str!("../src/ui/maat_native_ui/actions.rs")),
    ] {
        assert!(
            src.contains("hide_windows_console"),
            "{name} must apply hide_windows_console (CREATE_NO_WINDOW) to Windows helper subprocesses"
        );
    }
}
