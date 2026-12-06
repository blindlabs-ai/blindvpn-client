//! Fail-closed packet-level Kill Switch & DNS/WebRTC/IPv6 Leak Firewall
//! with per-CIDR and per-application Split-Tunnel evaluation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProto {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAddrKind {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPacket {
    pub dst_ip: IpAddrKind,
    pub dst_port: u16,
    pub proto: IpProto,
    pub via_tunnel: bool,
    pub app_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitTunnelRule {
    pub cidr_prefix: [u8; 4],
    pub prefix_len: u8,
    pub app_id: Option<String>,
}

impl SplitTunnelRule {
    pub fn matches(&self, pkt: &EgressPacket) -> bool {
        let ip = match pkt.dst_ip {
            IpAddrKind::V4(v4) => v4,
            IpAddrKind::V6(_) => return false,
        };
        if let Some(ref req_app) = self.app_id {
            if req_app != &pkt.app_id {
                return false;
            }
        }
        ipv4_in_cidr(ip, self.cidr_prefix, self.prefix_len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchPolicy {
    pub kill_switch_armed: bool,
    pub tunnel_up: bool,
    pub vpn_endpoint_v4: [u8; 4],
    pub vpn_endpoint_port: u16,
    pub block_dns_leaks: bool,
    pub block_webrtc_leaks: bool,
    pub block_ipv6_leaks: bool,
    pub split_rules: Vec<SplitTunnelRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallVerdict {
    AllowTunnel,
    AllowVpnEndpoint,
    AllowSplitTunnel,
    DropKillSwitchArmed,
    DropDnsLeak,
    DropWebRtcLeak,
    DropIpv6Leak,
}

pub fn ipv4_in_cidr(ip: [u8; 4], prefix: [u8; 4], prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 32 {
        return false;
    }
    let mask = if prefix_len == 32 {
        u32::MAX
    } else {
        !0u32 << (32 - u32::from(prefix_len))
    };
    let ip_u = u32::from_be_bytes(ip);
    let pre_u = u32::from_be_bytes(prefix);
    (ip_u & mask) == (pre_u & mask)
}

/// Evaluates an egress packet against the fail-closed Kill Switch, leak
/// shields, and Split-Tunnel policy.
pub fn evaluate_egress_packet(policy: &KillSwitchPolicy, pkt: &EgressPacket) -> FirewallVerdict {
    if pkt.dst_ip == IpAddrKind::V4(policy.vpn_endpoint_v4)
        && pkt.dst_port == policy.vpn_endpoint_port
    {
        return FirewallVerdict::AllowVpnEndpoint;
    }

    if policy.kill_switch_armed && !policy.tunnel_up {
        return FirewallVerdict::DropKillSwitchArmed;
    }

    if pkt.via_tunnel {
        return FirewallVerdict::AllowTunnel;
    }

    if policy.block_ipv6_leaks && matches!(pkt.dst_ip, IpAddrKind::V6(_)) {
        return FirewallVerdict::DropIpv6Leak;
    }

    if policy.block_dns_leaks
        && (pkt.dst_port == 53 || pkt.dst_port == 853)
        && matches!(pkt.proto, IpProto::Udp | IpProto::Tcp)
    {
        return FirewallVerdict::DropDnsLeak;
    }

    if policy.block_webrtc_leaks
        && (pkt.dst_port == 3478 || pkt.dst_port == 5349)
        && matches!(pkt.proto, IpProto::Udp | IpProto::Tcp)
    {
        return FirewallVerdict::DropWebRtcLeak;
    }

    for rule in &policy.split_rules {
        if rule.matches(pkt) {
            return FirewallVerdict::AllowSplitTunnel;
        }
    }

    if policy.kill_switch_armed {
        return FirewallVerdict::DropKillSwitchArmed;
    }

    FirewallVerdict::AllowSplitTunnel
}

pub fn is_allowed(verdict: &FirewallVerdict) -> bool {
    matches!(
        verdict,
        FirewallVerdict::AllowTunnel
            | FirewallVerdict::AllowVpnEndpoint
            | FirewallVerdict::AllowSplitTunnel
    )
}
