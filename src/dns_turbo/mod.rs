#![forbid(unsafe_code)]

//! Zero-Allocation RFC 1035 DNS Wire Parser, Tracker/Ad Sinkhole & 64B-Aligned Zero-Log Cache.
//!
//! BlindTurbo Phase 1 Engine 2: eliminates 30-55% of third-party tracker/ad HTTPS handshakes
//! before a single TCP SYN or TLS ClientHello leaves the NIC, with zero heap allocations on hot
//! parse/classify/cache/reply paths, zero user IP or query-string logging, and strict
//! compression-pointer loop guards.

pub mod blocklist;
pub mod cache;
pub mod consts;
pub mod wire_io;

#[cfg(test)]
mod tests;

pub use blocklist::{fnv1a64_lower, is_tracker_domain, lower_ascii_byte};
pub use cache::{
    cache_slot_index, run_dns_turbo_self_bench, run_dns_turbo_telemetry, DnsBenchSummary,
    DnsCacheEntry, DnsCacheLookup, DnsTurboCache, DnsTurboConfig, DnsTurboReport, DnsVerdict,
};
pub use consts::{
    ALLOWLIST_DOMAIN_HASHES, DNS_CACHE_ALIGN_BYTES, DNS_CACHE_CAPACITY, DNS_DEFAULT_TTL_SECS,
    DNS_HEADER_LEN, DNS_MAX_LABEL_LEN, DNS_MAX_NAME_LEN, DNS_MAX_POINTER_HOPS,
    DNS_MAX_WIRE_NAME_LEN, DNS_MAX_WIRE_REPLY_LEN, DNS_MIN_QUERY_LEN, DNS_QCLASS_IN,
    DNS_QTYPE_A, DNS_QTYPE_AAAA, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, TRACKER_DOMAIN_HASHES,
};
pub use wire_io::{
    build_sample_dns_query, build_sinkhole_reply, parse_dns_qname, parse_dns_query, read_u16_be,
    write_dns_question_header, write_u16_be, write_u32_be, write_wire_qname, DnsQuery,
};
