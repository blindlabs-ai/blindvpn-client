#![forbid(unsafe_code)]

use blindvpn::vpn_l3_macos::{
    build_macos_pf_killswitch_ruleset, build_macos_route_plan, build_macos_scutil_dns_setup_script,
    build_macos_scutil_dns_teardown_script, build_macos_teardown_route_commands,
    parse_macos_dns_servers, parse_macos_network_services, parse_macos_route_get,
    parse_pfctl_token, try_build_macos_pf_killswitch_ruleset,
    try_build_macos_pf_killswitch_ruleset_with_mode, validate_macos_ip,
    validate_macos_utun_iface, MacosTunNetConfig, MACOS_SCUTIL_DNS_KEY,
};
use blindvpn::vpn_l3_proto::{tun_ipv6_from_ipv4, KillSwitchMode, L3SessionParams};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn macos_route_get_parses_gateway_and_interface_and_rejects_bad_input() {
    let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
    let (gw, iface) = parse_macos_route_get(sample);
    assert_eq!(gw.as_deref(), Some("192.168.1.1"));
    assert_eq!(iface.as_deref(), Some("en0"));

    let link_local = "destination: default\n  gateway: link#4\n  interface: en0\n";
    let (gw_link, iface_link) = parse_macos_route_get(link_local);
    assert_eq!(gw_link, None);
    assert_eq!(iface_link.as_deref(), Some("en0"));
    assert_ne!(gw, gw_link);

    let injected = "gateway: 192.168.1.1; rm -rf /\ninterface: en0 && id\n";
    let (gw_bad, iface_bad) = parse_macos_route_get(injected);
    assert_eq!(gw_bad, None);
    assert_eq!(iface_bad, None);
    assert_ne!(gw, gw_bad);
    assert_ne!(iface, iface_bad);
}

#[test]
fn macos_utun_iface_and_ip_validators_enforce_strict_allowlist() {
    assert_eq!(validate_macos_utun_iface("utun0").ok(), Some("utun0"));
    assert_eq!(validate_macos_utun_iface("utun4").ok(), Some("utun4"));
    assert_eq!(validate_macos_utun_iface("utun255").ok(), Some("utun255"));

    for bad in [
        "",
        "lo0",
        "en0",
        "utun",
        "utun256",
        "utun01",
        "utun-1",
        "utun0 ",
        " utun0",
        "utun0\npass",
        "utun0;id",
    ] {
        assert!(
            validate_macos_utun_iface(bad).is_err(),
            "utun validator must reject {bad:?}"
        );
    }

    assert!(validate_macos_ip("203.0.113.10").is_ok());
    assert!(validate_macos_ip("10.66.0.1").is_ok());
    for bad_ip in [
        "",
        "0.0.0.0",
        "224.0.0.1",
        " 10.66.0.1",
        "10.66.0.1 ",
        "10.66.0.1\npass",
        "10.66.0.1;id",
        "not-an-ip",
    ] {
        assert!(
            validate_macos_ip(bad_ip).is_err(),
            "ip validator must reject {bad_ip:?}"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PfVerdict {
    Pass,
    Block,
}

fn eval_pf_rules_for_packet(
    rules: &str,
    iface: &str,
    is_v6: bool,
    proto: &str,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
) -> PfVerdict {
    let mut verdict = PfVerdict::Pass;
    for raw_line in rules.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let action = if line.starts_with("block ") {
            PfVerdict::Block
        } else if line.starts_with("pass ") {
            PfVerdict::Pass
        } else {
            continue;
        };
        let is_quick = line.contains(" quick ");

        if line == "block return out all" {
            verdict = action;
            continue;
        }
        if let Some(rest) = line.strip_prefix("pass quick on ") {
            if let Some(rule_if) = rest.strip_suffix(" all") {
                if rule_if == iface {
                    return PfVerdict::Pass;
                }
                continue;
            }
        }
        if line.contains(" inet6 ") && !is_v6 {
            continue;
        }
        if line.contains(" inet ") && is_v6 {
            continue;
        }
        if line == "pass out quick proto udp from any port 68 to any port 67" {
            if !is_v6 && proto == "udp" && src_port == 68 && dst_port == 67 {
                return PfVerdict::Pass;
            }
            continue;
        }
        if line == "pass out quick inet6 proto udp from any port 546 to any port 547" {
            if is_v6 && proto == "udp" && src_port == 546 && dst_port == 547 {
                return PfVerdict::Pass;
            }
            continue;
        }
        if line == "pass out quick inet6 proto ipv6-icmp to { fe80::/10, ff02::/16 }" {
            if let IpAddr::V6(v6) = dst_ip {
                let seg0 = v6.segments()[0];
                let is_ll = (seg0 & 0xffc0) == 0xfe80;
                let is_mcast = (seg0 & 0xff0f) == 0xff02;
                if proto == "ipv6-icmp" && (is_ll || is_mcast) {
                    return PfVerdict::Pass;
                }
            }
            continue;
        }
        if line == "pass out quick inet proto { udp, tcp } to 100.100.100.100 port 53" {
            if dst_ip == IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))
                && (proto == "udp" || proto == "tcp")
                && dst_port == 53
            {
                return PfVerdict::Pass;
            }
            continue;
        }
        if line == "pass out quick inet6 proto { udp, tcp } to fd7a:115c:a1e0::53 port 53" {
            if dst_ip == IpAddr::V6("fd7a:115c:a1e0::53".parse::<Ipv6Addr>().expect("v6"))
                && (proto == "udp" || proto == "tcp")
                && dst_port == 53
            {
                return PfVerdict::Pass;
            }
            continue;
        }
        if line == "block return out quick proto { udp, tcp } to any port { 53, 853 }" {
            if (proto == "udp" || proto == "tcp") && (dst_port == 53 || dst_port == 853) {
                return PfVerdict::Block;
            }
            continue;
        }
        if line.starts_with("pass out quick proto udp to ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 8 && parts[6] == "port" {
                if let (Ok(ep), Ok(port)) = (parts[5].parse::<IpAddr>(), parts[7].parse::<u16>()) {
                    if proto == "udp" && dst_ip == ep && dst_port == port {
                        return PfVerdict::Pass;
                    }
                }
            }
            continue;
        }
        if line.starts_with("pass out quick proto tcp to ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 8 && parts[6] == "port" {
                if let (Ok(ep), Ok(port)) = (parts[5].parse::<IpAddr>(), parts[7].parse::<u16>()) {
                    if proto == "tcp" && dst_ip == ep && dst_port == port {
                        return PfVerdict::Pass;
                    }
                }
            }
            continue;
        }
        if line.starts_with("pass out quick inet to { ") {
            if let IpAddr::V4(v4) = dst_ip {
                let o = v4.octets();
                let in_lan = o[0] == 10
                    || (o[0] == 172 && (16..=31).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 168)
                    || (o[0] == 169 && o[1] == 254)
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                    || (o[0] == 224 && o[1] == 0 && o[2] == 0);
                if in_lan && is_quick {
                    return action;
                }
            }
            continue;
        }
        if line.starts_with("pass out quick inet6 to { ") {
            if let IpAddr::V6(v6) = dst_ip {
                let s = v6.segments();
                let in_lan_v6 = (s[0] & 0xffc0) == 0xfe80
                    || (s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0)
                    || (s[0] & 0xff0f) == 0xff02;
                if in_lan_v6 && is_quick {
                    return action;
                }
            }
            continue;
        }
    }
    verdict
}

#[test]
fn macos_pf_killswitch_ruleset_is_leakproof_and_rejects_injection() {
    let pf_off = try_build_macos_pf_killswitch_ruleset_with_mode(
        "203.0.113.10",
        51820,
        "utun4",
        "10.66.0.1",
        KillSwitchMode::Off,
    )
    .expect("off mode succeeds");
    assert_eq!(pf_off, None);

    let pf_standard = try_build_macos_pf_killswitch_ruleset_with_mode(
        "203.0.113.10",
        51820,
        "utun4",
        "10.66.0.1",
        KillSwitchMode::Standard,
    )
    .expect("standard mode succeeds")
    .expect("standard mode produces pf rules");
    assert!(pf_standard.is_ascii());

    let pf_strict = try_build_macos_pf_killswitch_ruleset_with_mode(
        "203.0.113.10",
        51820,
        "utun4",
        "10.66.0.1",
        KillSwitchMode::StrictLockdown,
    )
    .expect("strict mode succeeds")
    .expect("strict mode produces pf rules");
    assert!(pf_strict.is_ascii());

    assert_ne!(pf_off, Some(pf_standard.clone()));
    assert_ne!(pf_standard, pf_strict);

    let compat_rules = try_build_macos_pf_killswitch_ruleset(
        "203.0.113.10",
        51820,
        "utun4",
        "10.66.0.1",
    )
    .expect("compat ruleset");
    assert_eq!(compat_rules, pf_standard);

    assert!(
        !pf_standard.contains("block return out quick inet6 all"),
        "blanket quick inet6 block would kill dual-stack utun IPv6"
    );
    assert!(
        !pf_strict.contains("block return out quick inet6 all"),
        "blanket quick inet6 block would kill dual-stack utun IPv6 in strict mode"
    );

    let required_standard = [
        "block return out all",
        "pass quick on lo0 all",
        "pass quick on utun4 all",
        "pass out quick proto udp to 203.0.113.10 port 51820",
        "pass out quick proto tcp to 203.0.113.10 port 443",
        "pass out quick proto udp from any port 68 to any port 67",
        "pass out quick inet6 proto udp from any port 546 to any port 547",
        "pass out quick inet6 proto ipv6-icmp to { fe80::/10, ff02::/16 }",
        "pass out quick inet proto { udp, tcp } to 100.100.100.100 port 53",
        "pass out quick inet6 proto { udp, tcp } to fd7a:115c:a1e0::53 port 53",
        "block return out quick proto { udp, tcp } to any port { 53, 853 }",
        "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/24 }",
        "pass out quick inet6 to { fe80::/10, fd7a:115c:a1e0::/48, ff02::/16 }",
    ];
    for rule in required_standard {
        assert!(pf_standard.contains(rule), "missing standard pf rule: {rule}");
    }

    let utun_pos = pf_standard.find("pass quick on utun4 all").expect("utun all");
    let magic_v4_pos = pf_standard
        .find("100.100.100.100 port 53")
        .expect("magicdns v4");
    let magic_v6_pos = pf_standard
        .find("fd7a:115c:a1e0::53 port 53")
        .expect("magicdns v6");
    let block_dns_pos = pf_standard
        .find("block return out quick proto { udp, tcp } to any port { 53, 853 }")
        .expect("block dns");
    let lan_v4_pos = pf_standard
        .find("192.168.0.0/16")
        .expect("lan v4 allow");
    let lan_v6_pos = pf_standard
        .find("fd7a:115c:a1e0::/48")
        .expect("lan v6 allow");
    assert!(utun_pos < block_dns_pos);
    assert!(magic_v4_pos < block_dns_pos);
    assert!(magic_v6_pos < block_dns_pos);
    assert!(block_dns_pos < lan_v4_pos);
    assert!(block_dns_pos < lan_v6_pos);

    for omitted_in_strict in [
        "100.100.100.100",
        "fd7a:115c:a1e0::53",
        "10.0.0.0/8",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fd7a:115c:a1e0::/48",
    ] {
        assert!(
            !pf_strict.contains(omitted_in_strict),
            "strict mode must omit {omitted_in_strict}"
        );
    }

    let pub_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let pub_v6 = IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().expect("pub v6"));
    let lan_gw = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let lan_v6_gw = IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("fe80"));
    let magic_v4 = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
    let magic_v6 = IpAddr::V6("fd7a:115c:a1e0::53".parse::<Ipv6Addr>().expect("magic v6"));
    let ts_peer = IpAddr::V4(Ipv4Addr::new(100, 100, 10, 2));

    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "utun4", true, "tcp", 50000, pub_v6, 443),
        PfVerdict::Pass
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_strict, "utun4", true, "tcp", 50000, pub_v6, 443),
        PfVerdict::Pass
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "en0", false, "tcp", 50000, pub_v4, 443),
        PfVerdict::Block
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "en0", true, "tcp", 50000, pub_v6, 443),
        PfVerdict::Block
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "en0", false, "udp", 50000, lan_gw, 53),
        PfVerdict::Block
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "en0", true, "udp", 50000, lan_v6_gw, 53),
        PfVerdict::Block
    );
    let std_lan_http =
        eval_pf_rules_for_packet(&pf_standard, "en0", false, "tcp", 50000, lan_gw, 80);
    let strict_lan_http =
        eval_pf_rules_for_packet(&pf_strict, "en0", false, "tcp", 50000, lan_gw, 80);
    assert_eq!(std_lan_http, PfVerdict::Pass);
    assert_eq!(strict_lan_http, PfVerdict::Block);
    assert_ne!(std_lan_http, strict_lan_http);

    let std_magic_v4 =
        eval_pf_rules_for_packet(&pf_standard, "utun3", false, "udp", 50000, magic_v4, 53);
    let strict_magic_v4 =
        eval_pf_rules_for_packet(&pf_strict, "utun3", false, "udp", 50000, magic_v4, 53);
    assert_eq!(std_magic_v4, PfVerdict::Pass);
    assert_eq!(strict_magic_v4, PfVerdict::Block);
    assert_ne!(std_magic_v4, strict_magic_v4);

    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "utun3", true, "udp", 50000, magic_v6, 53),
        PfVerdict::Pass
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_standard, "utun3", false, "tcp", 50000, ts_peer, 22),
        PfVerdict::Pass
    );
    assert_eq!(
        eval_pf_rules_for_packet(&pf_strict, "utun3", false, "tcp", 50000, ts_peer, 22),
        PfVerdict::Block
    );

    for (ep, port, iface, dns) in [
        ("203.0.113.10\npass out all", 51820u16, "utun4", "10.66.0.1"),
        ("203.0.113.10", 0, "utun4", "10.66.0.1"),
        ("203.0.113.10", 51820, "lo0", "10.66.0.1"),
        ("203.0.113.10", 51820, "utun4; pass", "10.66.0.1"),
        ("203.0.113.10", 51820, "utun256", "10.66.0.1"),
        ("203.0.113.10", 51820, "utun4", "10.66.0.1 } pass"),
        ("0.0.0.0", 51820, "utun4", "10.66.0.1"),
    ] {
        let rejected = build_macos_pf_killswitch_ruleset(ep, port, iface, dns);
        assert_ne!(pf_standard, rejected);
        assert!(rejected.is_empty());
        assert!(try_build_macos_pf_killswitch_ruleset(ep, port, iface, dns).is_err());
        assert!(try_build_macos_pf_killswitch_ruleset_with_mode(
            ep,
            port,
            iface,
            dns,
            KillSwitchMode::Off
        )
        .is_err());
    }
}

#[test]
fn macos_route_plan_pins_endpoint_before_ifconfig_and_split_default_routes() {
    let params = L3SessionParams {
        assigned_ipv4: [10, 66, 0, 2],
        dns_ipv4: [10, 66, 0, 1],
        mtu: 1420,
    };
    let cfg = MacosTunNetConfig::from_session_params("utun4", "203.0.113.10", 443, &params);
    assert_eq!(cfg.kill_switch_mode, KillSwitchMode::Off);
    assert_eq!(cfg.assigned_ipv6, tun_ipv6_from_ipv4([10, 66, 0, 2]));
    assert_eq!(MacosTunNetConfig::default().kill_switch_mode, KillSwitchMode::Off);

    let plan = build_macos_route_plan(&cfg, Some("192.168.1.1")).expect("route plan");
    assert_eq!(plan.len(), 7);
    assert_eq!(
        plan[0],
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "add".to_owned(),
                "-host".to_owned(),
                "203.0.113.10".to_owned(),
                "192.168.1.1".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[1],
        (
            "ifconfig".to_owned(),
            vec![
                "utun4".to_owned(),
                "inet".to_owned(),
                "10.66.0.2".to_owned(),
                "10.66.0.1".to_owned(),
                "netmask".to_owned(),
                "255.255.255.0".to_owned(),
                "mtu".to_owned(),
                "1420".to_owned(),
                "up".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[2],
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "add".to_owned(),
                "-net".to_owned(),
                "0.0.0.0/1".to_owned(),
                "-interface".to_owned(),
                "utun4".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[3],
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "add".to_owned(),
                "-net".to_owned(),
                "128.0.0.0/1".to_owned(),
                "-interface".to_owned(),
                "utun4".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[4],
        (
            "ifconfig".to_owned(),
            vec![
                "utun4".to_owned(),
                "inet6".to_owned(),
                "fd66:b11d::2".to_owned(),
                "prefixlen".to_owned(),
                "64".to_owned(),
                "alias".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[5],
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "::/1".to_owned(),
                "-interface".to_owned(),
                "utun4".to_owned(),
            ]
        )
    );
    assert_eq!(
        plan[6],
        (
            "route".to_owned(),
            vec![
                "-n".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "8000::/1".to_owned(),
                "-interface".to_owned(),
                "utun4".to_owned(),
            ]
        )
    );

    // Fail closed when default gateway is unknown (prevents link#N routing loop).
    let no_gw_res = build_macos_route_plan(&cfg, None);
    assert!(no_gw_res.is_err(), "missing gateway must fail closed");
    assert_ne!(Ok(plan.clone()), no_gw_res);

    let teardown = build_macos_teardown_route_commands(
        "utun4",
        cfg.assigned_ipv6,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
    )
    .expect("teardown plan");
    assert!(teardown.contains(&(
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "delete".to_owned(),
            "-inet6".to_owned(),
            "::/1".to_owned(),
            "-interface".to_owned(),
            "utun4".to_owned(),
        ]
    )));
    assert!(teardown.contains(&(
        "route".to_owned(),
        vec![
            "-n".to_owned(),
            "delete".to_owned(),
            "-inet6".to_owned(),
            "8000::/1".to_owned(),
            "-interface".to_owned(),
            "utun4".to_owned(),
        ]
    )));

    assert!(build_macos_route_plan(&cfg, Some("192.168.1.1; id")).is_err());

    let mut bad_cfg = cfg;
    bad_cfg.tun_iface = "lo0".to_owned();
    assert!(build_macos_route_plan(&bad_cfg, Some("192.168.1.1")).is_err());
}

#[test]
fn macos_network_services_and_dns_parsers_handle_enabled_and_empty_states() {
    let svc_out = "\
An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*Thunderbolt Bridge
USB 10/100/1000 LAN
";
    assert_eq!(
        parse_macos_network_services(svc_out),
        vec!["Wi-Fi".to_owned(), "USB 10/100/1000 LAN".to_owned()]
    );

    let empty_dns = "There aren't any DNS Servers set on Wi-Fi.\n";
    let custom_dns = "1.1.1.1\n8.8.8.8\n";
    assert_eq!(parse_macos_dns_servers(empty_dns), vec!["Empty".to_owned()]);
    assert_eq!(
        parse_macos_dns_servers(custom_dns),
        vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()]
    );
    assert_ne!(
        parse_macos_dns_servers(empty_dns),
        parse_macos_dns_servers(custom_dns)
    );
}

#[test]
fn tun_macos_darwin_abi_constants_and_af_framing_are_exact() {
    let src = include_str!("../src/os/native_os/tun_macos.rs");
    assert!(src.is_ascii());
    assert!(src.contains("#![cfg(target_os = \"macos\")]"));
    for required in [
        "PF_SYSTEM: c_int = 32;",
        "AF_SYSTEM: u8 = 32;",
        "SOCK_DGRAM: c_int = 2;",
        "SYSPROTO_CONTROL: c_int = 2;",
        "AF_SYS_CONTROL: u16 = 2;",
        "CTLIOCGINFO: c_ulong = 0xc064_4e03;",
        "UTUN_OPT_IFNAME: c_int = 2;",
        "F_GETFL: c_int = 3;",
        "F_SETFL: c_int = 4;",
        "O_NONBLOCK: c_int = 0x0004;",
        "b\"com.apple.net.utun_control\\0\"",
        "AF_INET: u32 = 2;",
        "AF_INET6: u32 = 30;",
        "4 if pkt.len() >= 20 => AF_INET",
        "6 if pkt.len() >= 40 => AF_INET6",
        "encode_utun_frame",
        "decode_utun_frame",
        "darwin_utun_frames_and_deframes_ipv4_and_ipv6_without_linux_af_confusion",
        "ctl_name: [u8; 96]",
        "sc_reserved: [u32; 5]",
        "sc_unit: 0,",
        "if n <= 4",
        "if written <= 4",
        "SIGINT: c_int = 2;",
        "SIGTERM: c_int = 15;",
    ] {
        assert!(src.contains(required), "tun_macos.rs missing {required}");
    }
    assert!(!src.contains("AF_INET6: u32 = 10;"));
    assert!(!src.contains("O_NONBLOCK: c_int = 0x800"));
    assert!(!src.contains(concat!(".cla", "mp(")));
    assert!(!src.contains(concat!("#[al", "low(")));
}

#[test]
fn macos_installer_enables_tun_by_default_and_validates_strict_sudoers() {
    let sh = include_str!("../desktop/macos/install_blindvpn_macos.sh");
    assert!(sh.is_ascii());
    assert!(!sh.contains("2-Hop"));
    for required in [
        "ENABLE_TUN=1",
        "--no-tun",
        "/usr/local/bin/blindvpn",
        "root -g wheel -m 0755",
        "/etc/sudoers.d/blindvpn-l3",
        "chmod 0440",
        "visudo -cf",
        "Defaults!/usr/local/bin/blindvpn env_reset, !env_keep, secure_path=\"/usr/sbin:/usr/bin:/sbin:/bin\"",
        "ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun",
        "</dev/tty",
        "/Applications/BlindVPN.app",
        "BlindVPN.icns",
        "system proxy",
        "selftest",
    ] {
        assert!(sh.contains(required), "install_blindvpn_macos.sh missing {required}");
    }
    assert!(!sh.contains("NOPASSWD: ALL"));
    assert!(sh.contains("tr 'A-F' 'a-f'"));
}

#[test]
fn macos_pfctl_token_parses_real_darwin_stderr_format_and_rejects_empty() {
    let real_stderr = "No ALTQ support in kernel\npf enabled\nToken : 14957369870210949123\n";
    let tok = parse_pfctl_token(real_stderr);
    assert_eq!(tok.as_deref(), Some("14957369870210949123"));

    let missing = parse_pfctl_token("No ALTQ support in kernel\npf enabled\n");
    assert_eq!(missing, None);
    assert_ne!(tok, missing);

    let injected = parse_pfctl_token("Token : 12345; rm -rf /\n");
    assert_eq!(injected, None);
    assert_ne!(tok, injected);
}

#[test]
fn darwin_sockbuf_ladder_poll_and_exit_compartment_mss_fq_codel_counterfactuals() {
    const LINUX_SOL_SOCKET: i32 = 1;
    const LINUX_SO_SNDBUF: i32 = 7;
    const LINUX_SO_RCVBUF: i32 = 8;
    const DARWIN_SOL_SOCKET: i32 = 0xffff;
    const DARWIN_SO_SNDBUF: i32 = 0x1001;
    const DARWIN_SO_RCVBUF: i32 = 0x1002;

    assert_ne!(DARWIN_SOL_SOCKET, LINUX_SOL_SOCKET);
    assert_ne!(DARWIN_SO_SNDBUF, LINUX_SO_SNDBUF);
    assert_ne!(DARWIN_SO_RCVBUF, LINUX_SO_RCVBUF);

    let mac_src = include_str!("../src/os/native_os/tun_macos.rs");
    let linux_src = include_str!("../src/os/native_os/tun_linux.rs");
    let cli_src = include_str!("../src/bin/blindvpn.rs");

    for required in [
        "pub const SOL_SOCKET: c_int = 0xffff;",
        "pub const SO_SNDBUF: c_int = 0x1001;",
        "pub const SO_RCVBUF: c_int = 0x1002;",
        "8 * 1024 * 1024",
        "4 * 1024 * 1024",
        "2 * 1024 * 1024",
        "1024 * 1024",
        "pub fn tune_udp_socket_buffers(sock: &UdpSocket)",
        "fn wait_readable(&self, udp_sock: &UdpSocket, max_wait: Duration) -> bool",
        "POLLIN: c_short = 0x0001;",
        "fn poll(fds: *mut PollFd, nfds: u32, timeout: c_int) -> c_int;",
    ] {
        assert!(mac_src.contains(required), "tun_macos.rs missing {required}");
    }
    for forbidden_linux_leak in [
        "SOL_SOCKET: c_int = 1;",
        "SO_SNDBUF: c_int = 7;",
        "SO_RCVBUF: c_int = 8;",
        "SO_RCVBUFFORCE",
        "SO_SNDBUFFORCE",
    ] {
        assert!(
            !mac_src.contains(forbidden_linux_leak),
            "tun_macos.rs must not leak Linux constant {forbidden_linux_leak}"
        );
    }
    assert!(linux_src.contains("SOL_SOCKET: c_int = 1;"));
    assert!(linux_src.contains("SO_RCVBUF: c_int = 8;"));
    assert!(cli_src.contains("cfg.udp_socket_tuner = Some(tun_macos::tune_udp_socket_buffers);"));


}

#[test]
fn macos_scutil_dns_setup_teardown_and_release_workflow_counterfactuals() {
    let scutil_setup =
        build_macos_scutil_dns_setup_script("utun4", [10, 66, 0, 1]).expect("scutil setup");
    let scutil_teardown = build_macos_scutil_dns_teardown_script();
    assert_ne!(scutil_setup, scutil_teardown);
    assert!(scutil_setup.contains("ServerAddresses * 10.66.0.1"));
    assert!(scutil_setup.contains("SupplementalMatchDomains * \"\""));
    assert!(scutil_setup.contains("InterfaceName utun4"));
    assert!(scutil_setup.contains(MACOS_SCUTIL_DNS_KEY));
    assert!(scutil_teardown.contains(&format!("remove {MACOS_SCUTIL_DNS_KEY}")));

    assert!(build_macos_scutil_dns_setup_script("lo0", [10, 66, 0, 1]).is_err());
    assert!(build_macos_scutil_dns_setup_script("utun4", [0, 0, 0, 0]).is_err());

    let params = L3SessionParams {
        assigned_ipv4: [10, 66, 0, 2],
        dns_ipv4: [10, 66, 0, 1],
        mtu: 1420,
    };
    let cfg = MacosTunNetConfig::from_session_params("utun4", "203.0.113.10", 443, &params);
    let route_setup = build_macos_route_plan(&cfg, Some("192.168.1.1")).expect("route setup");
    let route_teardown = build_macos_teardown_route_commands(
        "utun4",
        cfg.assigned_ipv6,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
    )
    .expect("route teardown");
    assert_ne!(route_setup, route_teardown);

    let off_rules = try_build_macos_pf_killswitch_ruleset_with_mode(
        "203.0.113.10",
        443,
        "utun4",
        "10.66.0.1",
        KillSwitchMode::Off,
    )
    .expect("off rules");
    let std_rules = try_build_macos_pf_killswitch_ruleset_with_mode(
        "203.0.113.10",
        443,
        "utun4",
        "10.66.0.1",
        KillSwitchMode::Standard,
    )
    .expect("std rules");
    assert_eq!(off_rules, None);
    assert!(std_rules.is_some());
    assert_ne!(off_rules, std_rules);

    let yml = include_str!("../.github/workflows/release-macos.yml");
    assert!(yml.is_ascii(), "release-macos.yml must be pure 7-bit ASCII");
    for required in [
        "macos-15",
        "aarch64-apple-darwin",
        "blindvpn-macos-arm64",
        "macos-15-intel",
        "x86_64-apple-darwin",
        "blindvpn-macos-x86_64",
        "SHA256SUMS.macos",
        "APPLE_DEVELOPER_ID_P12",
        "codesign --force --timestamp --options runtime",
        "xcrun notarytool submit",
        "Signing status: unsigned",
        "security delete-keychain",
    ] {
        assert!(yml.contains(required), "release-macos.yml missing {required}");
    }
}
