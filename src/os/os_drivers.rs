//! All-7-OS Native Tunnel & Kill-Switch Config Compiler.

use crate::os_drivers_mobile::{
    build_android_json, build_blindos_zpkg, build_bsd_pf, build_ios_mobileconfig,
};
use crate::VpnError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsPlatform {
    LinuxTunNft,
    MacOsUtunPf,
    WindowsWintunWfp,
    BsdTunPf,
    IosNePacketTunnel,
    AndroidVpnService,
    BlindOsCosmicZpkg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelProfile {
    pub interface_name: String,
    pub tunnel_ipv4: String,
    pub dns_ipv4: String,
    pub entry_endpoint_ip: String,
    pub entry_endpoint_port: u16,
    pub exit_node_name: String,
    pub mtu: u16,
    pub kill_switch: bool,
    pub block_ipv6: bool,
    pub split_cidrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledOsConfig {
    pub platform: OsPlatform,
    pub filename: String,
    pub mime_type: String,
    pub config_body: String,
    pub activation_hint: String,
}

#[inline(never)]
pub(crate) fn render_tpl(tpl: &str, p: &TunnelProfile, ks: &str, v6: &str, split: &str) -> String {
    let (mut mb, mut pb) = ([0u8; 5], [0u8; 5]);
    let (mtu, port) = (fmt_u16(p.mtu, &mut mb), fmt_u16(p.entry_endpoint_port, &mut pb));
    let mut out = String::with_capacity(tpl.len() + 128);
    let b = tpl.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 1 < b.len() {
            let sub = match b[i + 1] {
                b'I' => p.interface_name.as_str(),
                b'T' => p.tunnel_ipv4.as_str(),
                b'D' => p.dns_ipv4.as_str(),
                b'E' => p.entry_endpoint_ip.as_str(),
                b'P' => port,
                b'X' => p.exit_node_name.as_str(),
                b'M' => mtu,
                b'K' => ks,
                b'V' => v6,
                b'S' => split,
                _ => "",
            };
            out.push_str(sub);
            i += 2;
        } else {
            out.push(char::from(b[i]));
            i += 1;
        }
    }
    out
}

#[inline(never)]
pub(crate) fn mk_cfg(
    platform: OsPlatform,
    filename: &str,
    mime_type: &str,
    config_body: String,
    activation_hint: &str,
) -> CompiledOsConfig {
    CompiledOsConfig {
        platform,
        filename: String::from(filename),
        mime_type: String::from(mime_type),
        config_body,
        activation_hint: String::from(activation_hint),
    }
}

#[inline(never)]
pub(crate) fn fmt_u16(mut v: u16, buf: &mut [u8; 5]) -> &str {
    if v == 0 {
        if let Some(slot) = buf.get_mut(4) {
            *slot = b'0';
        }
        return buf
            .get(4..5)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("0");
    }
    let mut i = 5usize;
    while v > 0 && i > 0 {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + ((v % 10) as u8);
        }
        v /= 10;
    }
    buf.get(i..5)
        .and_then(|s| core::str::from_utf8(s).ok())
        .unwrap_or("0")
}

pub fn all_platforms() -> [OsPlatform; 7] {
    [
        OsPlatform::LinuxTunNft,
        OsPlatform::MacOsUtunPf,
        OsPlatform::WindowsWintunWfp,
        OsPlatform::BsdTunPf,
        OsPlatform::IosNePacketTunnel,
        OsPlatform::AndroidVpnService,
        OsPlatform::BlindOsCosmicZpkg,
    ]
}

pub fn parse_platform(name: &str) -> Result<OsPlatform, VpnError> {
    match name.to_ascii_lowercase().as_str() {
        "linux" | "linux-nft" | "linux_tun_nft" => Ok(OsPlatform::LinuxTunNft),
        "macos" | "darwin" | "macos-pf" | "macos_utun_pf" => Ok(OsPlatform::MacOsUtunPf),
        "windows" | "win11" | "windows-wfp" | "windows_wintun_wfp" => {
            Ok(OsPlatform::WindowsWintunWfp)
        }
        "bsd" | "freebsd" | "openbsd" | "bsd_tun_pf" => Ok(OsPlatform::BsdTunPf),
        "ios" | "iphone" | "ios_ne_packet_tunnel" => Ok(OsPlatform::IosNePacketTunnel),
        "android" | "android_vpn_service" => Ok(OsPlatform::AndroidVpnService),
        "blindos" | "cosmic" | "blindos_cosmic_zpkg" => Ok(OsPlatform::BlindOsCosmicZpkg),
        _ => Err(VpnError::UnsupportedPlatform),
    }
}

fn validate_safe_token(s: &str) -> Result<(), VpnError> {
    if s.is_empty() || s.len() > 64 {
        return Err(VpnError::InvalidInput);
    }
    for b in s.bytes() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b'-' | b'_');
        if !ok {
            return Err(VpnError::InvalidInput);
        }
    }
    Ok(())
}

pub fn compile_os_config(
    platform: OsPlatform,
    p: &TunnelProfile,
) -> Result<CompiledOsConfig, VpnError> {
    validate_safe_token(&p.interface_name)?;
    validate_safe_token(&p.tunnel_ipv4)?;
    validate_safe_token(&p.dns_ipv4)?;
    validate_safe_token(&p.entry_endpoint_ip)?;
    validate_safe_token(&p.exit_node_name)?;
    if p.mtu < 576 || p.mtu > 9000 || p.entry_endpoint_port == 0 {
        return Err(VpnError::InvalidInput);
    }
    for cidr in &p.split_cidrs {
        validate_safe_token(cidr)?;
    }

    let cfg = match platform {
        OsPlatform::LinuxTunNft => build_linux_nft(p),
        OsPlatform::MacOsUtunPf => build_macos_pf(p),
        OsPlatform::WindowsWintunWfp => build_windows_wfp(p),
        OsPlatform::BsdTunPf => build_bsd_pf(p),
        OsPlatform::IosNePacketTunnel => build_ios_mobileconfig(p),
        OsPlatform::AndroidVpnService => build_android_json(p),
        OsPlatform::BlindOsCosmicZpkg => build_blindos_zpkg(p),
    };
    Ok(cfg)
}

fn build_linux_nft(p: &TunnelProfile) -> CompiledOsConfig {
    let ks = if p.kill_switch { "drop" } else { "accept" };
    let v6 = if p.block_ipv6 { "    meta nfproto ipv6 drop\n" } else { "" };
    let mut split = String::new();
    for c in &p.split_cidrs {
        split.push_str("    ip daddr ");
        split.push_str(c);
        split.push_str(" accept\n");
    }
    let body = render_tpl(
        "#!/usr/sbin/nft -f\n# BlindVPN BVPN0001 Linux TUN + nftables Kill Switch (Exit: %X)\n\
         # ip tuntap add dev %I mode tun && ip addr add %T/24 dev %I && ip link set %I mtu %M up\n\
         # ip route replace default dev %I table 51820\n\
         table inet blindvpn_ks {\n  chain output {\n    type filter hook output priority 0; policy %K;\n\
         \x20   oifname \"lo\" accept\n    oifname \"%I\" accept\n\
         \x20   ip daddr %E udp dport %P accept\n    ip daddr %E tcp dport 443 accept\n%S%V\
         \x20   udp dport { 53, 3478, 5349 } drop\n    tcp dport { 53, 853, 3478, 5349 } drop\n  }\n}\n",
        p, ks, v6, &split,
    );
    mk_cfg(
        OsPlatform::LinuxTunNft,
        "blindvpn-linux-killswitch.nft",
        "text/plain",
        body,
        "sudo nft -f blindvpn-linux-killswitch.nft",
    )
}

fn build_macos_pf(p: &TunnelProfile) -> CompiledOsConfig {
    let v6 = if p.block_ipv6 { "block drop out quick inet6 all\n" } else { "" };
    let ks = if p.kill_switch { "block drop out all\n" } else { "pass out all\n" };
    let body = render_tpl(
        "# BlindVPN BVPN0001 macOS utun + pf.conf (Exit: %X)\n\
         # networksetup -setdnsservers Wi-Fi %D\n# ifconfig %I inet %T %T mtu %M up\n\
         set block-policy drop\nset skip on lo0\n%K%Vpass out quick on %I all\n\
         pass out quick proto udp to %E port %P\npass out quick proto tcp to %E port 443\n\
         block drop out quick proto { udp tcp } to any port { 53 853 3478 5349 }\n",
        p, ks, v6, "",
    );
    mk_cfg(
        OsPlatform::MacOsUtunPf,
        "blindvpn-macos-pf.conf",
        "text/plain",
        body,
        "sudo pfctl -ef blindvpn-macos-pf.conf",
    )
}

fn build_windows_wfp(p: &TunnelProfile) -> CompiledOsConfig {
    let ks = if p.kill_switch { "True" } else { "False" };
    let body = render_tpl(
        "# BlindVPN BVPN0001 Windows 10/11 WinTun + WFP PowerShell Kill Switch\n\
         $Adapter = \"%I\"\n\
         New-NetIPAddress -InterfaceAlias $Adapter -IPAddress \"%T\" -PrefixLength 24 -ErrorAction SilentlyContinue\n\
         Set-DnsClientServerAddress -InterfaceAlias $Adapter -ServerAddresses (\"%D\")\n\
         Set-NetIPInterface -InterfaceAlias $Adapter -NlMtuBytes %M\n\
         New-NetFirewallRule -DisplayName \"BlindVPN-Allow-Endpoint-UDP\" -Direction Outbound -Action Allow -Protocol UDP -RemoteAddress \"%E\" -RemotePort %P\n\
         New-NetFirewallRule -DisplayName \"BlindVPN-Allow-Endpoint-WSS\" -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress \"%E\" -RemotePort 443\n\
         New-NetFirewallRule -DisplayName \"BlindVPN-Block-DNS-WebRTC\" -Direction Outbound -Action Block -Protocol UDP -RemotePort 53,3478,5349\n\
         New-NetFirewallRule -DisplayName \"BlindVPN-KillSwitch-BlockAll\" -Direction Outbound -Action Block -Profile Any -Enabled %K\n",
        p, ks, "", "",
    );
    mk_cfg(
        OsPlatform::WindowsWintunWfp,
        "blindvpn-windows-wfp.ps1",
        "text/plain",
        body,
        "powershell -ExecutionPolicy Bypass -File blindvpn-windows-wfp.ps1",
    )
}
