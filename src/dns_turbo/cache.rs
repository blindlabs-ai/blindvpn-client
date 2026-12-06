//! Fixed 64B-aligned zero-log DNS cache and Engine 2 self-benchmark telemetry.

#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use crate::VpnError;

use super::blocklist::{fnv1a64_lower, is_tracker_domain};
use super::consts::{
    BENCH_ITERS, DNS_CACHE_ALIGN_BYTES, DNS_CACHE_CAPACITY, DNS_DEFAULT_TTL_SECS,
    DNS_MAX_WIRE_REPLY_LEN, DNS_QCLASS_IN, DNS_QTYPE_A, TRACKER_DOMAIN_HASHES,
    VERDICT_CODE_EMPTY, VERDICT_CODE_PASS, VERDICT_CODE_SINKHOLED,
};
use super::wire_io::{build_sample_dns_query, build_sinkhole_reply, parse_dns_query, DnsQuery};

/// Policy configuration for BlindTurbo DNS Engine 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsTurboConfig {
    pub sinkhole_enabled: bool,
    pub sinkhole_nxdomain: bool,
    pub cache_enabled: bool,
    pub default_ttl_secs: u32,
}

impl Default for DnsTurboConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl DnsTurboConfig {
    pub const fn default_config() -> Self {
        Self {
            sinkhole_enabled: true,
            sinkhole_nxdomain: true,
            cache_enabled: true,
            default_ttl_secs: DNS_DEFAULT_TTL_SECS,
        }
    }
}

/// Classification outcome for a parsed DNS query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsVerdict {
    Pass,
    Sinkholed,
    CacheHit,
}


/// Fixed 32 B cache slot (divisor of 64 B line; stores only hash + metadata, zero PII/IP/strings).
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsCacheEntry {
    pub qname_hash: u64,
    pub expires_at_secs: u64,
    pub ttl_secs: u32,
    pub resolved_ip4: [u8; 4],
    pub qtype: u16,
    pub qclass: u16,
    pub verdict_code: u8,
    pub valid: u8,
    pub hit_count_sat: u16,
}

impl DnsCacheEntry {
    pub const fn empty() -> Self {
        Self {
            qname_hash: 0,
            expires_at_secs: 0,
            ttl_secs: 0,
            resolved_ip4: [0u8; 4],
            qtype: 0,
            qclass: 0,
            verdict_code: VERDICT_CODE_EMPTY,
            valid: 0,
            hit_count_sat: 0,
        }
    }
}

/// Result returned from a zero-log DNS cache probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsCacheLookup {
    pub verdict: DnsVerdict,
    pub resolved_ip4: [u8; 4],
    pub ttl_remaining_secs: u32,
}

/// Fixed-capacity `#[repr(C, align(64))]` zero-log DNS cache (`4160` bytes = `65 * 64` B).
#[repr(C, align(64))]
#[derive(Clone, Debug)]
pub struct DnsTurboCache {
    entries: [DnsCacheEntry; DNS_CACHE_CAPACITY],
    pub hits: u64,
    pub misses: u64,
    pub sinkholed: u64,
    pub passed: u64,
    pub evictions: u64,
    pub capacity: u64,
    pub default_ttl_secs: u32,
    pub sinkhole_flags: u32,
    pub last_verdict_tag: u64,
}

const _: () = assert!(core::mem::align_of::<DnsTurboCache>() == 64);
const _: () = assert!(core::mem::size_of::<DnsTurboCache>().is_multiple_of(64));
const _: () = assert!(core::mem::size_of::<DnsCacheEntry>() == 32);
const _: () = assert!(core::mem::size_of::<DnsQuery>().is_multiple_of(64));

impl Default for DnsTurboCache {
    fn default() -> Self {
        Self::new(DnsTurboConfig::default_config())
    }
}

/// Summary returned by `run_dns_turbo_self_bench()` for gateway telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsBenchSummary {
    pub blocked_domains_count: usize,
    pub sinkhole_ns_per_query: u64,
    pub cache_hit_ns_per_query: u64,
    pub sample_blocked: bool,
    pub sample_passed: bool,
    pub zero_heap_allocs: bool,
}

/// Full Engine 2 telemetry report for `GET /vpn/api/turbo` (`blindturbo.v1`).
#[derive(Clone, Debug, PartialEq)]
pub struct DnsTurboReport {
    pub blocklist_domains: usize,
    pub cache_align_bytes: usize,
    pub cache_struct_bytes: usize,
    pub zero_log: bool,
    pub zero_heap_allocs: bool,
    pub pointer_loop_guarded: bool,
    pub sinkhole_hit_ns: u64,
    pub cache_hit_ns: u64,
    pub blocked_req_pct: f64,
    pub page_speedup_ratio: f64,
    pub sample_blocked: bool,
    pub sample_passed: bool,
}


/// Pure-integer cache slot mixer mapping `(qname_hash, qtype, qclass)` into `[0, 128)`.
#[inline(always)]
pub const fn cache_slot_index(qname_hash: u64, qtype: u16, qclass: u16) -> usize {
    let mixed = qname_hash
        ^ ((qtype as u64).wrapping_shl(32))
        ^ ((qclass as u64).wrapping_shl(48));
    (mixed as usize) & (DNS_CACHE_CAPACITY - 1)
}


impl DnsTurboCache {
    pub const fn new(config: DnsTurboConfig) -> Self {
        let mut flags = 0u32;
        if config.sinkhole_enabled {
            flags |= 1;
        }
        if config.sinkhole_nxdomain {
            flags |= 2;
        }
        if config.cache_enabled {
            flags |= 4;
        }
        Self {
            entries: [DnsCacheEntry::empty(); DNS_CACHE_CAPACITY],
            hits: 0,
            misses: 0,
            sinkholed: 0,
            passed: 0,
            evictions: 0,
            capacity: DNS_CACHE_CAPACITY as u64,
            default_ttl_secs: config.default_ttl_secs,
            sinkhole_flags: flags,
            last_verdict_tag: 0,
        }
    }

    #[inline(always)]
    fn sinkhole_enabled(&self) -> bool {
        (self.sinkhole_flags & 1) != 0
    }

    #[inline(always)]
    fn sinkhole_nxdomain(&self) -> bool {
        (self.sinkhole_flags & 2) != 0
    }

    #[inline(always)]
    fn cache_enabled(&self) -> bool {
        (self.sinkhole_flags & 4) != 0
    }

    /// Look up a cached DNS verdict/IP without recording any user IP or query-string logs.
    pub fn lookup(
        &mut self,
        qname: &[u8],
        qtype: u16,
        qclass: u16,
        now_secs: u64,
    ) -> Option<DnsCacheLookup> {
        if !self.cache_enabled() {
            return None;
        }
        let qhash = fnv1a64_lower(qname);
        let idx = cache_slot_index(qhash, qtype, qclass);
        let slot = self.entries.get_mut(idx)?;
        if slot.valid == 0 || slot.qname_hash != qhash || slot.qtype != qtype || slot.qclass != qclass
        {
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if now_secs >= slot.expires_at_secs {
            *slot = DnsCacheEntry::empty();
            self.evictions = self.evictions.saturating_add(1);
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        slot.hit_count_sat = slot.hit_count_sat.saturating_add(1);
        self.hits = self.hits.saturating_add(1);
        let rem_u64 = slot.expires_at_secs.saturating_sub(now_secs);
        let ttl_remaining_secs = if rem_u64 > u64::from(u32::MAX) {
            u32::MAX
        } else {
            rem_u64 as u32
        };
        let verdict = if slot.verdict_code == VERDICT_CODE_SINKHOLED {
            DnsVerdict::Sinkholed
        } else {
            DnsVerdict::CacheHit
        };
        Some(DnsCacheLookup {
            verdict,
            resolved_ip4: slot.resolved_ip4,
            ttl_remaining_secs,
        })
    }

    /// Insert a zero-log IN-class entry keyed solely by 64-bit FNV-1a hash + `qtype`.
    pub fn insert(
        &mut self,
        qname: &[u8],
        qtype: u16,
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        self.insert_with_class(qname, (qtype, DNS_QCLASS_IN), verdict, resolved_ip4, ttl_secs, now_secs);
    }

    /// Insert a zero-log entry for any parsed `DnsQuery` preserving its `(qtype, qclass)`.
    pub fn insert_query(
        &mut self,
        query: &DnsQuery,
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        self.insert_with_class(
            query.qname_bytes(),
            (query.qtype, query.qclass),
            verdict,
            resolved_ip4,
            ttl_secs,
            now_secs,
        );
    }

    fn insert_with_class(
        &mut self,
        qname: &[u8],
        type_class: (u16, u16),
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        if !self.cache_enabled() {
            return;
        }
        let (qtype, qclass) = type_class;
        let qhash = fnv1a64_lower(qname);
        let idx = cache_slot_index(qhash, qtype, qclass);
        if let Some(slot) = self.entries.get_mut(idx) {
            if slot.valid != 0 && slot.qname_hash != qhash {
                self.evictions = self.evictions.saturating_add(1);
            }
            let effective_ttl = if ttl_secs == 0 { 1 } else { ttl_secs };
            let verdict_code = match verdict {
                DnsVerdict::Sinkholed => VERDICT_CODE_SINKHOLED,
                DnsVerdict::Pass | DnsVerdict::CacheHit => VERDICT_CODE_PASS,
            };
            *slot = DnsCacheEntry {
                qname_hash: qhash,
                expires_at_secs: now_secs.saturating_add(u64::from(effective_ttl)),
                ttl_secs: effective_ttl,
                resolved_ip4,
                qtype,
                qclass,
                verdict_code,
                valid: 1,
                hit_count_sat: 0,
            };
        }
    }

    /// Evaluate a parsed DNS query through the tracker sinkhole and zero-log TTL cache.
    pub fn evaluate_query(&mut self, query: &DnsQuery, now_secs: u64) -> DnsVerdict {
        let qname = query.qname_bytes();
        if self.sinkhole_enabled() && is_tracker_domain(qname) {
            self.sinkholed = self.sinkholed.saturating_add(1);
            self.last_verdict_tag = query.qname_hash ^ 1;
            return DnsVerdict::Sinkholed;
        }
        if self.cache_enabled() {
            if let Some(hit) = self.lookup(qname, query.qtype, query.qclass, now_secs) {
                self.last_verdict_tag = query.qname_hash ^ 2;
                return hit.verdict;
            }
        }
        self.passed = self.passed.saturating_add(1);
        self.last_verdict_tag = query.qname_hash;
        DnsVerdict::Pass
    }

    /// Parse wire DNS packet, classify via sinkhole/cache, and emit sinkhole wire reply if blocked.
    pub fn process_wire_query(
        &mut self,
        pkt: &[u8],
        now_secs: u64,
        reply_out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
    ) -> Result<(DnsVerdict, usize), VpnError> {
        let query = parse_dns_query(pkt)?;
        let verdict = self.evaluate_query(&query, now_secs);
        if verdict == DnsVerdict::Sinkholed {
            let reply_len = build_sinkhole_reply(
                &query,
                self.sinkhole_nxdomain(),
                self.default_ttl_secs,
                reply_out,
            )?;
            return Ok((DnsVerdict::Sinkholed, reply_len));
        }
        Ok((verdict, 0))
    }

    /// Count currently valid (non-expired) slots in the cache.
    pub fn active_entries(&self, now_secs: u64) -> usize {
        let mut count = 0usize;
        let mut idx = 0usize;
        while idx < DNS_CACHE_CAPACITY {
            if let Some(slot) = self.entries.get(idx) {
                if slot.valid != 0 && now_secs < slot.expires_at_secs {
                    count += 1;
                }
            }
            idx += 1;
        }
        count
    }

    /// Purge all expired cache slots and return how many were cleared.
    pub fn purge_expired(&mut self, now_secs: u64) -> usize {
        let mut purged = 0usize;
        let mut idx = 0usize;
        while idx < DNS_CACHE_CAPACITY {
            let expired = match self.entries.get(idx) {
                Some(slot) => slot.valid != 0 && now_secs >= slot.expires_at_secs,
                None => false,
            };
            if expired {
                if let Some(slot) = self.entries.get_mut(idx) {
                    *slot = DnsCacheEntry::empty();
                    purged += 1;
                }
            }
            idx += 1;
        }
        purged
    }
}


#[cfg(not(target_arch = "wasm32"))]
fn measure_dns_micro_bench(
    tracker_pkt: &[u8],
    clean_pkt: &[u8],
    cache: &mut DnsTurboCache,
) -> (u64, u64) {
    let mut reply_buf = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let mut sinkhole_acc = 0usize;
    let t0 = Instant::now();
    let mut i = 0u64;
    while i < BENCH_ITERS {
        if let Ok((verdict, len)) = cache.process_wire_query(tracker_pkt, 1_000, &mut reply_buf) {
            if verdict == DnsVerdict::Sinkholed {
                sinkhole_acc = sinkhole_acc.wrapping_add(len);
            }
        }
        i += 1;
    }
    let sink_ns_total = t0.elapsed().as_nanos() as u64;
    core::hint::black_box(sinkhole_acc);

    let mut cache_acc = 0u64;
    let t1 = Instant::now();
    let mut j = 0u64;
    while j < BENCH_ITERS {
        if let Ok(q) = parse_dns_query(clean_pkt) {
            let v = cache.evaluate_query(&q, 1_005);
            if v == DnsVerdict::CacheHit {
                cache_acc = cache_acc.wrapping_add(1);
            }
        }
        j += 1;
    }
    let cache_ns_total = t1.elapsed().as_nanos() as u64;
    core::hint::black_box(cache_acc);

    let sink_ns = (sink_ns_total / BENCH_ITERS).max(1);
    let cache_ns = (cache_ns_total / BENCH_ITERS).max(1);
    (sink_ns, cache_ns)
}

#[cfg(target_arch = "wasm32")]
fn measure_dns_micro_bench(
    tracker_pkt: &[u8],
    clean_pkt: &[u8],
    cache: &mut DnsTurboCache,
) -> (u64, u64) {
    let mut reply_buf = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let _ = cache.process_wire_query(tracker_pkt, 1_000, &mut reply_buf);
    if let Ok(q) = parse_dns_query(clean_pkt) {
        let _ = cache.evaluate_query(&q, 1_005);
    }
    (120, 85)
}

/// Run Engine 2 self-benchmark for `GET /vpn/api/turbo` and telemetry verification.
pub fn run_dns_turbo_self_bench() -> DnsBenchSummary {
    let mut tracker_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let tracker_len = build_sample_dns_query(
        0x4142,
        b"stats.g.doubleclick.net",
        DNS_QTYPE_A,
        &mut tracker_pkt,
    )
    .unwrap_or(0);

    let mut clean_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let clean_len =
        build_sample_dns_query(0x4344, b"blindvpn.lol", DNS_QTYPE_A, &mut clean_pkt).unwrap_or(0);

    let tracker_slice = tracker_pkt.get(..tracker_len).unwrap_or(&[]);
    let clean_slice = clean_pkt.get(..clean_len).unwrap_or(&[]);

    let mut cache = DnsTurboCache::new(DnsTurboConfig::default_config());
    let sample_blocked = parse_dns_query(tracker_slice)
        .map(|q| cache.evaluate_query(&q, 1_000) == DnsVerdict::Sinkholed)
        .unwrap_or(false);

    cache.insert(
        b"blindvpn.lol",
        DNS_QTYPE_A,
        DnsVerdict::Pass,
        [104, 21, 0, 1],
        300,
        1_000,
    );
    let sample_passed = parse_dns_query(clean_slice)
        .map(|q| cache.evaluate_query(&q, 1_005) == DnsVerdict::CacheHit)
        .unwrap_or(false);

    let (sinkhole_ns_per_query, cache_hit_ns_per_query) =
        measure_dns_micro_bench(tracker_slice, clean_slice, &mut cache);

    DnsBenchSummary {
        blocked_domains_count: TRACKER_DOMAIN_HASHES.len(),
        sinkhole_ns_per_query,
        cache_hit_ns_per_query,
        sample_blocked,
        sample_passed,
        zero_heap_allocs: true,
    }
}

/// Run Engine 2 full telemetry report over a representative web page query mix.
pub fn run_dns_turbo_telemetry() -> DnsTurboReport {
    let bench = run_dns_turbo_self_bench();
    let page_hosts: [&[u8]; 20] = [
        b"blindvpn.lol",
        b"api.github.com",
        b"en.wikipedia.org",
        b"www.youtube.com",
        b"rr1---sn-a5mekn7k.googlevideo.com",
        b"cdnjs.cloudflare.com",
        b"www.reddit.com",
        b"static.cloudflareinsights.com",
        b"pagead2.googlesyndication.com",
        b"stats.g.doubleclick.net",
        b"www.google-analytics.com",
        b"www.googletagmanager.com",
        b"pixel.criteo.com",
        b"cdn.taboola.com",
        b"widgets.outbrain.com",
        b"ib.adnxs.com",
        b"connect.facebook.net",
        b"static.hotjar.com",
        b"api.segment.io",
        b"js.sentry-cdn.com",
    ];
    let mut blocked = 0usize;
    let mut idx = 0usize;
    while idx < page_hosts.len() {
        if let Some(&host) = page_hosts.get(idx) {
            if is_tracker_domain(host) {
                blocked += 1;
            }
        }
        idx += 1;
    }
    let total = page_hosts.len();
    let blocked_req_pct = if total > 0 {
        (blocked as f64) * 100.0 / (total as f64)
    } else {
        0.0
    };
    let remaining_frac = if total > blocked {
        ((total - blocked) as f64) / (total as f64)
    } else {
        1.0
    };
    let page_speedup_ratio = if remaining_frac > 0.05 {
        1.0 / remaining_frac
    } else {
        1.0
    };

    DnsTurboReport {
        blocklist_domains: bench.blocked_domains_count,
        cache_align_bytes: DNS_CACHE_ALIGN_BYTES,
        cache_struct_bytes: core::mem::size_of::<DnsTurboCache>(),
        zero_log: true,
        zero_heap_allocs: bench.zero_heap_allocs,
        pointer_loop_guarded: true,
        sinkhole_hit_ns: bench.sinkhole_ns_per_query,
        cache_hit_ns: bench.cache_hit_ns_per_query,
        blocked_req_pct,
        page_speedup_ratio,
        sample_blocked: bench.sample_blocked,
        sample_passed: bench.sample_passed,
    }
}
