//! BSD, Mobile & BlindOS drivers (`FreeBSD/OpenBSD pf`, `iOS NEPacketTunnelProvider`,
//! `Android VpnService`, `BlindOS COSMIC ZPKG0001`).

use crate::os_drivers::{mk_cfg, render_tpl, CompiledOsConfig, OsPlatform, TunnelProfile};

pub(crate) fn build_bsd_pf(p: &TunnelProfile) -> CompiledOsConfig {
    let body = render_tpl(
        "# BlindVPN BVPN0001 FreeBSD/OpenBSD tun0 + pf.conf (Exit: %X)\n\
         # ifconfig %I create && ifconfig %I inet %T/24 mtu %M up\n\
         set block-policy drop\nset skip on lo0\nblock drop out all\n\
         pass out quick on %I all keep state\npass out quick proto udp to %E port %P keep state\n\
         pass out quick proto tcp to %E port 443 keep state\n\
         block drop out quick proto { udp tcp } to any port { 53 3478 5349 }\n",
        p, "", "", "",
    );
    mk_cfg(
        OsPlatform::BsdTunPf,
        "blindvpn-bsd-pf.conf",
        "text/plain",
        body,
        "doas pfctl -f blindvpn-bsd-pf.conf && doas pfctl -e",
    )
}

pub(crate) fn build_ios_mobileconfig(p: &TunnelProfile) -> CompiledOsConfig {
    let ks = if p.kill_switch { "true" } else { "false" };
    let v6 = if p.block_ipv6 { "true" } else { "false" };
    let body = render_tpl(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n\
         \x20 <key>PayloadType</key><string>Configuration</string>\n\
         \x20 <key>PayloadDisplayName</key><string>BlindVPN %X</string>\n\
         \x20 <key>VPNSubType</key><string>ai.blindlabs.blindvpn.nepackettunnel</string>\n\
         \x20 <key>RemoteAddress</key><string>%E:%P</string>\n\
         \x20 <key>TunnelIPv4</key><string>%T</string>\n\
         \x20 <key>DNS</key><string>%D</string>\n\
         \x20 <key>MTU</key><integer>%M</integer>\n\
         \x20 <key>IncludeAllNetworks</key><%K/>\n\
         \x20 <key>BlockIPv6</key><%V/>\n</dict></plist>\n",
        p, ks, v6, "",
    );
    mk_cfg(
        OsPlatform::IosNePacketTunnel,
        "blindvpn-ios.mobileconfig",
        "application/x-apple-aspen-config",
        body,
        "Install profile via iOS Settings > VPN & Device Management",
    )
}

pub(crate) fn build_android_json(p: &TunnelProfile) -> CompiledOsConfig {
    let ks = if p.kill_switch { "true" } else { "false" };
    let v6 = if p.block_ipv6 { "true" } else { "false" };
    let body = render_tpl(
        "{\n  \"protocol\": \"BVPN0001\",\n  \"driver\": \"AndroidVpnService\",\n\
         \x20 \"interface\": \"%I\",\n  \"tunnel_ipv4\": \"%T/24\",\n  \"dns_ipv4\": \"%D\",\n\
         \x20 \"entry_endpoint\": \"%E:%P\",\n  \"exit_node\": \"%X\",\n  \"mtu\": %M,\n\
         \x20 \"always_on_lockdown\": %K,\n  \"block_ipv6\": %V,\n  \"disallow_bypass\": true\n}\n",
        p, ks, v6, "",
    );
    mk_cfg(
        OsPlatform::AndroidVpnService,
        "blindvpn-android-vpnservice.json",
        "application/json",
        body,
        "Import JSON in BlindVPN Android app and enable Always-On Lockdown",
    )
}

pub(crate) fn build_blindos_zpkg(p: &TunnelProfile) -> CompiledOsConfig {
    let ks = if p.kill_switch { "true" } else { "false" };
    let v6 = if p.block_ipv6 { "true" } else { "false" };
    let body = render_tpl(
        "ZPKG0001\npackage = \"blindvpn-daemon\"\ndesktop = \"COSMIC-Wayland\"\n\
         protocol = \"BVPN0001\"\ninterface = \"%I\"\ntunnel_ipv4 = \"%T/24\"\n\
         dns_ipv4 = \"%D\"\nentry_endpoint = \"%E:%P\"\nexit_node = \"%X\"\n\
         mtu = %M\nkill_switch_nft = %K\nblock_ipv6 = %V\nsocks5_bind = \"127.0.0.1:1080\"\n",
        p, ks, v6, "",
    );
    mk_cfg(
        OsPlatform::BlindOsCosmicZpkg,
        "blindvpn-blindos.zpkg.toml",
        "text/plain",
        body,
        "zpkg enable blindvpn-blindos.zpkg.toml",
    )
}
