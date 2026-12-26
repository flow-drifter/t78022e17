//! The DNS data path's view of one config: profiles with their forward zones, listeners, managed
//! listener names,
//! limits and cache settings. Built off the hot path at each config activation and published in
//! the active state, so a query reads the config, its tables and `versions` from one load
//! (edge.md §11 Versions).
//!
//! Core is untrusted as the edge sees it (README §2): every number is clamped into a range, and a
//! malformed item (a listener bind, a range, a zone) is skipped and reported, never trusted.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;

use picket_api::duration::DurationStr;
use picket_api::edge_config::{
    CacheSettings, EdgeConfig, Limits, ListenerProto, LookupAttachment, LookupTiming, Profile,
};
use picket_wire::{NameRef, WireName};

use super::zones::{ZoneMatch, ZoneTrie};

/// Bounds the edge applies to config numbers and lists (the spec gives defaults; the ranges are
/// ours). Most are shared with core's validation (`picket_api::edge_limits`, decision record
/// 0130), so core refuses what the edge would cut or lower; the edge still applies them to
/// whatever arrives and warns ([`limit_warnings`]).
pub mod bounds {
    use std::ops::RangeInclusive;

    use picket_api::edge_limits as shared;

    pub const MAX_LISTENERS: usize = shared::LISTENERS;
    pub const MAX_CORE_NAMES: usize = shared::CORE_NAMES;
    pub const MAX_PROFILES: usize = shared::PROFILES;
    pub const MAX_ZONES_PER_PROFILE: usize = shared::PROFILE_FORWARD_ZONES;
    pub const MAX_ATTACHMENTS: usize = shared::PROFILE_SYNC_ATTACHMENTS;
    pub const CACHE_MIB: RangeInclusive<u32> = shared::CACHE_SIZE_MIB;
    pub const STALE_TTL_S: RangeInclusive<u32> = shared::CACHE_STALE_TTL_S;
    pub const STALE_MAX_S: u32 = shared::TTL_MAX_S;
    pub const PREFETCH_HITS: RangeInclusive<u32> = shared::CACHE_PREFETCH_MIN_HITS;
    /// Core refuses above 10 s; this only bounds what an untrusted config could ask for.
    pub const SYNC_LOOKUP_BUDGET_MS: u32 = 60_000;
    /// The longest block TTL the edge serves ([`picket_api::edge_config::MAX_BLOCK_TTL_S`]): 900 s
    /// − 5 s hold slack (`picket_api::edge_config::BLOCK_HOLD_SLACK_S`) − 5 s reload margin
    /// (`bypass::RETRY_BEFORE_EXPIRY_S`), so a 15 min allow (the extension's shortest choice)
    /// made right after the block still reloads after the cached answer expired; shorter allows
    /// that wouldn't are refused (`bypass::earliest_end`, #50). Longer configured TTLs are
    /// lowered to this (#15, #34); core warns about them at save time.
    pub const BLOCK_TTL_S: u32 = picket_api::edge_config::MAX_BLOCK_TTL_S;
    pub const CLIENT_QPS: RangeInclusive<u32> = shared::CLIENT_QPS;
    pub const CLIENT_INFLIGHT: RangeInclusive<u32> = shared::CLIENT_INFLIGHT;
    /// Shortest non-zero `temporary_allows.max_duration` (1 minute; 0 denies temporary allows).
    pub const BYPASS_MIN_DURATION_S: u64 = shared::BYPASS_MIN_DURATION_S;
    /// Longest `temporary_allows.max_duration` (72 hours).
    pub const BYPASS_MAX_DURATION_S: u64 = shared::BYPASS_MAX_DURATION_S;
}

/// What the edge cuts or lowers of `cfg` to fit its bounds ([`bounds`] and the shared
/// `picket_api::edge_limits`), one warning each, for the journal. Core refuses such a
/// configuration at save time, so this is empty for anything core published from a valid
/// configuration (#172). Ids and names come from core, which the edge doesn't trust: they are
/// quoted and escaped (`{:?}`), so none can write control characters to the journal.
pub fn limit_warnings(cfg: &EdgeConfig) -> Vec<String> {
    use picket_api::edge_limits as shared;
    let mut w = Vec::new();
    let mut count = |what: String, n: usize, max: usize| {
        if n > max {
            w.push(format!("{what}: {n} listed, using the first {max}"));
        }
    };
    count("listeners".into(), cfg.listeners.len(), bounds::MAX_LISTENERS);
    count("core names".into(), cfg.core.names.len(), bounds::MAX_CORE_NAMES);
    count(
        "core addresses".into(),
        cfg.core.addresses.len(),
        bounds::MAX_CORE_NAMES,
    );
    for (id, p) in &cfg.profiles {
        count(
            format!("profile {id:?} forward_zones"),
            p.forward_zones.len(),
            bounds::MAX_ZONES_PER_PROFILE,
        );
        let sync = p
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
            .count();
        count(
            format!("profile {id:?} sync lookup providers"),
            sync,
            bounds::MAX_ATTACHMENTS,
        );
    }
    count("upstreams".into(), cfg.upstreams.len(), shared::UPSTREAMS);
    for (id, g) in &cfg.upstream_groups {
        count(
            format!("upstream group {id:?}"),
            g.upstreams.len(),
            shared::GROUP_UPSTREAMS,
        );
    }
    let mut range = |what: &str, v: u64, r: RangeInclusive<u64>| {
        if !r.contains(&v) {
            let to = v.clamp(*r.start(), *r.end());
            w.push(format!(
                "{what} {v} is outside {}–{}; using {to}",
                r.start(),
                r.end()
            ));
        }
    };
    let wide = |r: RangeInclusive<u32>| u64::from(*r.start())..=u64::from(*r.end());
    let c = &cfg.cache;
    range("cache.size_mib", u64::from(c.size_mib), wide(bounds::CACHE_MIB));
    range(
        "cache.stale_ttl_s",
        u64::from(c.stale_ttl_s),
        wide(bounds::STALE_TTL_S),
    );
    range(
        "cache.stale_max_s",
        u64::from(c.stale_max_s),
        0..=u64::from(bounds::STALE_MAX_S),
    );
    range(
        "cache.prefetch_min_hits",
        u64::from(c.prefetch_min_hits),
        wide(bounds::PREFETCH_HITS),
    );
    range(
        "limits.client_qps",
        u64::from(cfg.limits.client_qps),
        wide(bounds::CLIENT_QPS),
    );
    range(
        "limits.client_inflight",
        u64::from(cfg.limits.client_inflight),
        wide(bounds::CLIENT_INFLIGHT),
    );
    let mut extra = Vec::new();
    for (id, p) in &cfg.profiles {
        range(
            &format!("profile {id:?} ttl.max"),
            u64::from(p.ttl.max),
            0..=u64::from(bounds::STALE_MAX_S),
        );
        range(
            &format!("profile {id:?} before_answer_budget_ms"),
            u64::from(p.before_answer_budget_ms),
            0..=u64::from(bounds::SYNC_LOOKUP_BUDGET_MS),
        );
        let ta_s = p.temporary_allows.max_duration.as_secs();
        if ta_s > 0 && ta_s < bounds::BYPASS_MIN_DURATION_S {
            extra.push(format!(
                "profile {id:?} temporary_allows.max_duration (seconds): {ta_s} is below minimum {} (treating as 0 / denied)",
                bounds::BYPASS_MIN_DURATION_S
            ));
        } else {
            range(
                &format!("profile {id:?} temporary_allows.max_duration (seconds)"),
                ta_s,
                0..=bounds::BYPASS_MAX_DURATION_S,
            );
        }
    }
    drop(range);
    w.extend(extra);
    w
}

/// One sync lookup attachment of a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncAttachment {
    pub provider: Arc<str>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

/// A profile as the pipeline runs it.
#[derive(Debug)]
pub struct ProfileRt {
    pub id: Arc<str>,
    /// The DNS label that names this profile in DoH paths and DoT server names.
    pub dns_name: Arc<str>,
    /// `$ctag` for the queries it answers ([`picket_api::unifi::profile_ctag`]).
    pub ctag: Box<str>,
    pub cfg: Profile,
    pub zones: ZoneTrie,
    /// The profile's upstream group.
    pub group: Arc<str>,
    pub sync: Vec<SyncAttachment>,
    /// What core checks after the answer when `query_log` keeps no record (`EdgeConfig.checks`): the
    /// queries the edge sends `check` records for (edge.md §11; decision record 0042).
    pub checks: crate::logs::CheckRules,
    /// Ready trial bundles observed for this profile (`EdgeConfig.trials`), at most 64.
    pub trials: Vec<Arc<str>>,
}

/// One listener from the config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerSpec {
    pub id: Arc<str>,
    pub proto: ListenerProto,
    /// `None` when the bind text isn't an `ip:port`.
    pub bind: Option<SocketAddr>,
    /// The bind text, for `status` and the journal.
    pub bind_text: String,
    /// Its TLS name (DoT and DoH), lowercase and without a trailing dot.
    pub name: Option<String>,
}

impl ListenerSpec {
    /// True when the sockets of `self` can serve `other` without rebinding.
    pub fn same_sockets(&self, other: &ListenerSpec) -> bool {
        self.bind == other.bind && self.proto == other.proto
    }

    /// Spec for a retained plain DNS listener restored from `state.json` after a restart.
    pub fn retained(id: &str, bind_text: &str, local: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            id: Arc::from(id),
            proto: ListenerProto::Dns,
            bind: Some(local),
            bind_text: bind_text.to_owned(),
            name: None,
        })
    }
}

/// The compiled config.
#[derive(Debug)]
pub struct DnsRuntime {
    pub config: Arc<EdgeConfig>,
    pub profiles: HashMap<String, Arc<ProfileRt>>,
    /// Lowercase profile DNS label → profile id (excludes invalid or colliding DNS names).
    dns_names: HashMap<String, Arc<str>>,
    pub listeners: Vec<Arc<ListenerSpec>>,
    /// The edge's own names, which it answers itself: its DoT and DoH listeners'.
    pub names: Vec<WireName>,
    /// Core's names, answered with `core_addresses`.
    core_names: Vec<WireName>,
    core_addresses: Vec<std::net::IpAddr>,
    pub limits: Limits,
    pub cache: CacheSettings,
    /// What was skipped while building (for the journal and `status`).
    pub warnings: Vec<String>,
}

fn clamp_u32(v: u32, r: RangeInclusive<u32>) -> u32 {
    v.clamp(*r.start(), *r.end())
}

/// The cache settings, clamped into range.
pub fn sane_cache(c: &CacheSettings) -> CacheSettings {
    CacheSettings {
        size_mib: clamp_u32(c.size_mib, bounds::CACHE_MIB),
        stale_ttl_s: clamp_u32(c.stale_ttl_s, bounds::STALE_TTL_S),
        stale_max_s: c.stale_max_s.min(bounds::STALE_MAX_S),
        prefetch_min_hits: clamp_u32(c.prefetch_min_hits, bounds::PREFETCH_HITS),
    }
}

fn sane_profile(p: &Profile) -> Profile {
    let mut p = p.clone();
    p.before_answer_budget_ms = p.before_answer_budget_ms.min(bounds::SYNC_LOOKUP_BUDGET_MS);
    p.block_response.ttl = p.block_response.ttl.min(bounds::BLOCK_TTL_S);
    p.ttl.max = p.ttl.max.min(bounds::STALE_MAX_S);
    p.ttl.min = p.ttl.min.min(p.ttl.max);
    let ta_s = p.temporary_allows.max_duration.as_secs();
    p.temporary_allows.max_duration = DurationStr::secs(if ta_s < bounds::BYPASS_MIN_DURATION_S {
        0
    } else {
        ta_s.min(bounds::BYPASS_MAX_DURATION_S)
    });
    p
}

/// A profile's effective `before_answer` attachments, as the runtime uses them: the first
/// [`bounds::MAX_ATTACHMENTS`] in `before_answer` mode.
pub fn sync_attachments(p: &Profile) -> impl Iterator<Item = &LookupAttachment> {
    p.lookup_providers
        .iter()
        .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        .take(bounds::MAX_ATTACHMENTS)
}

/// The lookup providers some profile's effective `before_answer` attachment names: the only ones the edge
/// runs (#44). Every profile counts, used or not: a DoH path or DoT name can select any of them.
pub fn required_providers(cfg: &EdgeConfig) -> BTreeSet<&str> {
    cfg.profiles
        .values()
        .flat_map(sync_attachments)
        .map(|a| a.provider.as_str())
        .collect()
}

/// Drops the lookup providers and verdict sets that [`required_providers`] doesn't name (#44):
/// core sends only those already, and an extra one would cost a client, its RAM tier and its
/// verdict set for nothing. Returns the provider ids dropped (from either map), sorted.
pub fn keep_required_providers(cfg: &mut crate::desired::Desired) -> Vec<String> {
    let required: BTreeSet<String> = required_providers(cfg).into_iter().map(str::to_owned).collect();
    let mut dropped = BTreeSet::new();
    // The config is shared with what was served: copied only when something goes.
    if cfg.lookup_providers.keys().any(|id| !required.contains(id)) {
        cfg.lookup_providers.retain(|id, _| {
            required.contains(id) || {
                dropped.insert(id.clone());
                false
            }
        });
    }
    cfg.verdict_sets.retain(|id, _| {
        required.contains(id) || {
            dropped.insert(id.clone());
            false
        }
    });
    dropped.into_iter().collect()
}

/// The transitional runtime's allow lists (#153 §3.9): each profile of `running` whose allow
/// list the same profile of `target` extends, as the running list followed by the bundles only
/// the target's lists. Empty when no list grows, the transitional runtime then being the running
/// one. A profile only `target` has isn't served before the config swap, and one `target` drops
/// keeps its list.
pub fn transitional_allows(running: &EdgeConfig, target: &EdgeConfig) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (id, p) in &running.profiles {
        let Some(t) = target.profiles.get(id) else {
            continue;
        };
        let mut allow = p.allow.clone();
        for b in &t.allow {
            if !allow.contains(b) {
                allow.push(b.clone());
            }
        }
        if allow.len() > p.allow.len() {
            out.insert(id.clone(), allow);
        }
    }
    out
}

/// The allow lists `rt` serves where they differ from `config`'s (#153 §3.9, §6.8): the
/// transitional runtime's, which `versions.transitional` records. Empty for the config's own
/// runtime.
pub fn served_allows(rt: &DnsRuntime, config: &EdgeConfig) -> BTreeMap<String, Vec<String>> {
    if std::ptr::eq(&*rt.config, config) {
        return BTreeMap::new();
    }
    rt.config
        .profiles
        .iter()
        .filter(|(id, p)| config.profiles.get(*id).is_some_and(|c| c.allow != p.allow))
        .map(|(id, p)| (id.clone(), p.allow.clone()))
        .collect()
}

pub enum NameRoute<'a> {
    /// One of the edge's own names: the addresses the client reaches it at
    /// ([`super::assigned::Resolved::edge_ips`]).
    Edge,
    /// One of core's names: where the LAN reaches core.
    Core(&'a [std::net::IpAddr]),
    /// Some addresses (possibly empty) for an existing name, or NXDOMAIN.
    Local(Option<&'a [IpAddr]>),
    /// The selected zone and whether its default fallback is effective.
    Zone(&'a ZoneMatch, bool),
    Default,
}

impl DnsRuntime {
    /// The degraded transition's transitional runtime (#153 §3.9): `running`'s, each profile
    /// `allows` names allowing by the list it gives ([`transitional_allows`]). Fails only when
    /// `running` can't run at all.
    pub fn transitional(
        running: &EdgeConfig,
        allows: &BTreeMap<String, Vec<String>>,
    ) -> Result<DnsRuntime, String> {
        let mut cfg = running.clone();
        for (id, allow) in allows {
            if let Some(p) = cfg.profiles.get_mut(id) {
                p.allow.clone_from(allow);
            }
        }
        DnsRuntime::build(Arc::new(cfg))
    }

    /// Builds the runtime. Fails only when the config can't run at all.
    pub fn build(config: Arc<EdgeConfig>) -> Result<DnsRuntime, String> {
        let cfg = &*config;
        let mut warnings = limit_warnings(cfg);
        if cfg.profiles.len() > bounds::MAX_PROFILES {
            return Err(format!(
                "{} profiles (at most {})",
                cfg.profiles.len(),
                bounds::MAX_PROFILES
            ));
        }
        let mut profiles = HashMap::new();
        let mut dns_names: HashMap<String, Option<Arc<str>>> = HashMap::new();
        for (id, p) in &cfg.profiles {
            let pid: Arc<str> = id.as_str().into();
            let raw_dns = p.effective_dns_name(id);
            let dns_name: Arc<str> = raw_dns.into();
            if !picket_api::edge_config::is_dns_label(raw_dns) {
                warnings.push(format!(
                    "profile {id:?}: invalid dns_name {raw_dns:?}; skipping named lookup"
                ));
            } else {
                match dns_names.get_mut(raw_dns) {
                    None => {
                        dns_names.insert(raw_dns.to_owned(), Some(Arc::clone(&pid)));
                    }
                    Some(slot) => {
                        if let Some(other) = slot.take() {
                            warnings.push(format!(
                                "profile {id:?}: dns_name {raw_dns:?} collides with profile {other:?}; refusing named lookup for both"
                            ));
                        } else {
                            warnings.push(format!(
                                "profile {id:?}: dns_name {raw_dns:?} collides with another profile; refusing named lookup"
                            ));
                        }
                    }
                }
            }
            let mut zones = ZoneTrie::default();
            for z in p.forward_zones.iter().take(bounds::MAX_ZONES_PER_PROFILE) {
                let Some(fz) = cfg.forward_zones.get(z) else {
                    warnings.push(format!("profile {id}: forward zone {z:?} isn't defined"));
                    continue;
                };
                let Ok(name) = WireName::from_text(&fz.zone) else {
                    warnings.push(format!("forward zone {z:?}: bad zone name"));
                    continue;
                };
                let labels: Vec<&[u8]> = name.as_name().labels().collect();
                zones.insert(
                    &labels,
                    ZoneMatch {
                        id: z.as_str().into(),
                        group: fz.group.as_str().into(),
                        fallback: fz.fallback,
                        root: labels.is_empty(),
                    },
                );
            }
            let sync = sync_attachments(p)
                .map(|a| SyncAttachment {
                    provider: a.provider.as_str().into(),
                    include: a.include_bundles.clone(),
                    exclude: a.exclude_bundles.clone(),
                })
                .collect();
            profiles.insert(
                id.clone(),
                Arc::new(ProfileRt {
                    id: pid,
                    dns_name,
                    ctag: picket_api::unifi::profile_ctag(id).into(),
                    cfg: sane_profile(p),
                    zones,
                    group: p.upstream_group.as_str().into(),
                    sync,
                    checks: cfg
                        .checks
                        .get(id)
                        .map(crate::logs::CheckRules::new)
                        .unwrap_or_default(),
                    trials: {
                        let mut seen = BTreeSet::new();
                        cfg.trials
                            .get(id)
                            .into_iter()
                            .flatten()
                            .filter(|b| seen.insert(b.as_str()))
                            .take(64)
                            .map(|b| Arc::<str>::from(b.as_str()))
                            .collect()
                    },
                }),
            );
        }
        let dns_names: HashMap<String, Arc<str>> = dns_names
            .into_iter()
            .filter_map(|(k, v)| v.map(|id| (k, id)))
            .collect();

        let mut listeners = vec![];
        let mut names: Vec<WireName> = vec![];
        for l in cfg.listeners.iter().take(bounds::MAX_LISTENERS) {
            let bind = l.bind.parse::<SocketAddr>().ok();
            if bind.is_none() {
                warnings.push(format!("listener {}: bind {:?} isn't ip:port", l.id, l.bind));
            }
            let name = l.name.as_deref().and_then(|n| match WireName::from_text(n) {
                Ok(w) if !w.as_name().is_root() => {
                    if !names.contains(&w) {
                        names.push(w);
                    }
                    Some(n.trim_end_matches('.').to_ascii_lowercase())
                }
                _ => {
                    warnings.push(format!("listener {}: bad TLS name", l.id));
                    None
                }
            });
            listeners.push(Arc::new(ListenerSpec {
                id: l.id.as_str().into(),
                proto: l.proto,
                bind,
                bind_text: l.bind.clone(),
                name,
            }));
        }
        let core_names = cfg
            .core
            .names
            .iter()
            .take(bounds::MAX_CORE_NAMES)
            .filter_map(|n| WireName::from_text(n).ok())
            .collect();
        let limits = Limits {
            client_qps: clamp_u32(cfg.limits.client_qps, bounds::CLIENT_QPS),
            client_inflight: clamp_u32(cfg.limits.client_inflight, bounds::CLIENT_INFLIGHT),
            // Read by the upstream pool (`UpstreamPool::configure`), not the query path.
            max_rrset_records: cfg.limits.max_rrset_records,
        };
        Ok(DnsRuntime {
            profiles,
            dns_names,
            listeners,
            names,
            core_names,
            core_addresses: cfg
                .core
                .addresses
                .iter()
                .copied()
                .take(bounds::MAX_CORE_NAMES)
                .collect(),
            limits,
            cache: sane_cache(&cfg.cache),
            warnings,
            config,
        })
    }

    pub fn profile(&self, id: &str) -> Option<&Arc<ProfileRt>> {
        self.profiles.get(id)
    }

    /// The profile id whose DNS name (DoH path segment / DoT label) is `dns_name`.
    pub fn profile_by_dns_name(&self, dns_name: &str) -> Option<&str> {
        self.dns_names.get(dns_name).map(AsRef::as_ref)
    }

    /// Select the same local or private route for a question and a rewrite target.
    pub fn route<'a>(&'a self, profile: &'a ProfileRt, name: NameRef<'_>, qclass: u16) -> NameRoute<'a> {
        use picket_wire::special::SpecialName;
        let special = SpecialName::of(name);
        if qclass == picket_wire::types::class::IN
            && let Some(answer) = special.fixed()
        {
            return NameRoute::Local(answer);
        }
        if self.is_own_name(name) {
            return NameRoute::Edge;
        }
        if qclass == picket_wire::types::class::IN && self.core_names.iter().any(|n| n.as_name() == name) {
            return NameRoute::Core(&self.core_addresses);
        }
        let private = special.private_route(
            name,
            qclass,
            profile.cfg.private_reverse == picket_api::edge_config::PrivateReverse::Nxdomain,
        );
        if let Some(zone) = profile.zones.longest_match(name)
            && !(private && zone.root)
        {
            return NameRoute::Zone(
                zone,
                zone.fallback == picket_api::edge_config::ZoneFallback::Default && !private,
            );
        }
        if private {
            return NameRoute::Local(None);
        }
        NameRoute::Default
    }

    /// Whether `name` is one of the edge's own, or a direct child of one (`*.name`: a profile's
    /// DNS name under it).
    pub fn is_own_name(&self, name: NameRef<'_>) -> bool {
        self.names.iter().any(|n| {
            let own = n.as_name();
            name == own || name.parent().is_some_and(|p| p == own)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_clamps_and_skips_bad_items() {
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "listeners": [
                {"id": "lan-dns", "proto": "dns", "bind": "[::]:5335"},
                {"id": "lan-doh", "proto": "doh", "bind": "192.168.1.1:9853", "name": "DNS.home.arpa."},
                {"id": "bad", "proto": "dns", "bind": "nowhere"}
            ],
            "profiles": {"kids": {"forward_zones": ["localdomain", "missing"]}},
            "forward_zones": {"localdomain": {"zone": "localdomain", "group": "local"}},
            "cache": {"size_mib": 0, "stale_ttl_s": 0}
        }))
        .unwrap();
        let rt = DnsRuntime::build(Arc::new(cfg)).unwrap();
        assert_eq!(rt.listeners.len(), 3);
        assert_eq!(rt.listeners[1].name.as_deref(), Some("dns.home.arpa"));
        assert!(rt.listeners[2].bind.is_none());
        assert_eq!(rt.cache.size_mib, 1);
        assert_eq!(rt.names.len(), 1);
        let n = WireName::from_text("strict.dns.home.arpa").unwrap();
        assert!(rt.is_own_name(n.as_name()), "*.name");
        let n = WireName::from_text("a.strict.dns.home.arpa").unwrap();
        assert!(!rt.is_own_name(n.as_name()));
        let kids = rt.profile("kids").unwrap();
        assert_eq!(kids.zones.len(), 1);
        assert!(rt.warnings.iter().any(|w| w.contains("missing")));
        assert!(rt.warnings.iter().any(|w| w.contains("nowhere")));
        // What it lowered is said too (#172).
        for w in [
            "cache.size_mib 0 is outside 1–1024; using 1",
            "cache.stale_ttl_s 0 is outside 1–3600; using 1",
        ] {
            assert!(rt.warnings.iter().any(|x| x == w), "{w}: {:?}", rt.warnings);
        }
    }

    /// #172: everything the edge cuts to fit its bounds is in the journal, one warning per list
    /// and number, and a configuration within them gets none.
    #[test]
    fn what_is_cut_to_fit_is_said() {
        use picket_api::edge_limits as shared;
        let zones: Vec<String> = (0..=shared::PROFILE_FORWARD_ZONES)
            .map(|i| format!("z{i}"))
            .collect();
        let sync: Vec<serde_json::Value> = (0..=shared::PROFILE_SYNC_ATTACHMENTS)
            .map(|i| serde_json::json!({"provider": format!("p{i}"), "timing": "before_answer"}))
            .collect();
        let listeners: Vec<serde_json::Value> = (0..=shared::LISTENERS)
            .map(|i| {
                serde_json::json!({"id": format!("l{i}"), "proto": "dns", "bind": format!("192.0.2.1:{}", 5000 + i)})
            })
            .collect();
        let upstreams: serde_json::Map<String, serde_json::Value> = (0..=shared::UPSTREAMS)
            .map(|i| {
                (
                    format!("u{i:02}"),
                    serde_json::json!({"protocol": "udp", "ip": "192.0.2.53"}),
                )
            })
            .collect();
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "listeners": listeners,
            "profiles": {"p": {"forward_zones": zones, "lookup_providers": sync,
                "temporary_allows": {"max_duration": "30d"}}},
            "upstreams": upstreams,
            "upstream_groups": {"g": {"upstreams": vec!["u00"; shared::GROUP_UPSTREAMS + 1]}},
            "limits": {"client_qps": 0, "client_inflight": 100_000},
        }))
        .unwrap();
        let w = limit_warnings(&cfg);
        for want in [
            "listeners: 65 listed, using the first 64",
            "profile \"p\" forward_zones: 257 listed, using the first 256",
            "profile \"p\" sync lookup providers: 33 listed, using the first 32",
            "upstreams: 65 listed, using the first 64",
            "upstream group \"g\": 17 listed, using the first 16",
            "limits.client_qps 0 is outside 1–100000; using 1",
            "limits.client_inflight 100000 is outside 1–4096; using 4096",
            "profile \"p\" temporary_allows.max_duration (seconds) 2592000 is outside 0–259200; using 259200",
        ] {
            assert!(w.iter().any(|x| x == want), "{want}: {w:?}");
        }
        assert_eq!(w.len(), 8, "{w:?}");
        let rt = DnsRuntime::build(Arc::new(cfg)).unwrap();
        assert!(rt.warnings.starts_with(&w));
        assert_eq!(rt.listeners.len(), shared::LISTENERS);
        assert!(limit_warnings(&EdgeConfig::default()).is_empty());
    }

    /// #44: the providers kept are those of the effective sync attachments, counted as the
    /// runtime counts them (the first 32 sync ones per profile), across every profile.
    #[test]
    fn only_effective_sync_attachments_keep_a_provider() {
        let mut first: Vec<serde_json::Value> = (0..bounds::MAX_ATTACHMENTS)
            .map(|i| serde_json::json!({"provider": format!("p{i}"), "timing": "before_answer"}))
            .collect();
        first.insert(
            1,
            serde_json::json!({"provider": "asy", "timing": "after_answer"}),
        );
        first.push(serde_json::json!({"provider": "over", "timing": "before_answer"}));
        let provider = serde_json::json!({"module": "dns", "config": {}, "cache_generation": "0123456789abcdef",
            "before_answer_timeout_ms": 300, "after_answer_timeout_ms": 600, "fail_mode": "open",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]}});
        let mut providers = serde_json::Map::new();
        let mut sets = serde_json::Map::new();
        for id in (0..bounds::MAX_ATTACHMENTS)
            .map(|i| format!("p{i}"))
            .chain(["asy", "over", "other", "unused"].map(String::from))
        {
            providers.insert(id.clone(), provider.clone());
            sets.insert(id, "0".repeat(64).into());
        }
        let policy: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "t"},
            "profiles": {
                "a": {"upstream_group": "g", "lookup_providers": first, "block_response": {"type": "nxdomain", "ttl": 10}},
                "b": {"upstream_group": "g", "lookup_providers": [{"provider": "other", "timing": "before_answer"}],
                    "block_response": {"type": "nxdomain", "ttl": 10}},
            },
            "lookup_providers": providers,
        }))
        .unwrap();
        let mut cfg = crate::desired::Desired::from_policy(policy);
        cfg.verdict_sets = serde_json::from_value(serde_json::Value::Object(sets)).unwrap();
        let dropped = keep_required_providers(&mut cfg);
        assert_eq!(dropped, ["asy", "over", "unused"]);
        assert_eq!(cfg.lookup_providers.len(), bounds::MAX_ATTACHMENTS + 1);
        assert!(cfg.lookup_providers.contains_key("other") && cfg.lookup_providers.contains_key("p31"));
        assert_eq!(
            cfg.verdict_sets.keys().collect::<Vec<_>>(),
            cfg.lookup_providers.keys().collect::<Vec<_>>()
        );
        assert!(keep_required_providers(&mut cfg).is_empty(), "idempotent");
    }

    /// #153 §3.9: the transitional runtime allows each profile by its running list, then by the
    /// bundles only the target's same profile lists; a list that keeps or loses bundles, and a
    /// profile one config lacks, keep the running runtime's. Everything else is the running one.
    #[test]
    fn the_transitional_runtime_allows_by_both_lists() {
        let cfg = |home: &[&str], kids: &[&str], extra: bool| -> EdgeConfig {
            let mut profiles = serde_json::json!({
                "home": {"upstream_group": "g", "allow": home, "block": ["ads"]},
                "kids": {"upstream_group": "g", "allow": kids},
            });
            if extra {
                profiles["guest"] = serde_json::json!({"upstream_group": "g", "allow": ["w"]});
            }
            serde_json::from_value(serde_json::json!({
                "profiles": profiles,
            }))
            .unwrap()
        };
        let running = cfg(&["w", "x"], &["w"], false);
        let target = cfg(&["y", "x"], &[], true);
        let allows = transitional_allows(&running, &target);
        assert_eq!(
            allows,
            BTreeMap::from([(
                "home".to_owned(),
                vec!["w".to_owned(), "x".to_owned(), "y".to_owned()]
            )])
        );
        let rt = DnsRuntime::transitional(&running, &allows).unwrap();
        assert_eq!(rt.profiles["home"].cfg.allow, ["w", "x", "y"]);
        assert_eq!(rt.profiles["home"].cfg.block, ["ads"]);
        assert_eq!(rt.profiles["kids"].cfg.allow, ["w"]);
        assert!(!rt.profiles.contains_key("guest"));
        assert!(transitional_allows(&target, &running).contains_key("kids"));
        assert!(transitional_allows(&running, &running).is_empty());
    }

    #[test]
    fn profile_dns_name_lookup_and_collision_handling() {
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "profiles": {
                "kids": {"dns_name": "children"},
                "home": {},
                "bad": {"dns_name": "Not_Valid"},
                "a": {"dns_name": "clash"},
                "b": {"dns_name": "clash"},
            }
        }))
        .unwrap();
        let rt = DnsRuntime::build(Arc::new(cfg)).unwrap();
        assert_eq!(rt.profile_by_dns_name("children"), Some("kids"));
        assert_eq!(rt.profile_by_dns_name("kids"), None);
        assert_eq!(rt.profile("kids").unwrap().dns_name.as_ref(), "children");
        assert_eq!(rt.profile_by_dns_name("home"), Some("home"));
        assert_eq!(rt.profile_by_dns_name("Not_Valid"), None);
        assert_eq!(rt.profile_by_dns_name("bad"), None);
        assert_eq!(rt.profile_by_dns_name("clash"), None);
        assert!(rt.warnings.iter().any(|w| w.contains("invalid dns_name")));
        assert!(rt.warnings.iter().any(|w| w.contains("collides")));
    }
}
