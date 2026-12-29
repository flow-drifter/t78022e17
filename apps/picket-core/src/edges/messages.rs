//! Decoding the edge's session messages (api.md §3): `hello` and `heartbeat` from an untrusted
//! edge, checked for size, syntax and range before use (README §2, Untrusted input).
//!
//! A message is refused only when what core keys on is malformed (the `boot`); everything else
//! is bounded instead: lists are cut to their caps, ids that aren't ids are left out, strings
//! past their bound are cut at a character boundary, and timestamps are clamped to core's clock
//! by the caller. Map keys that become metric labels are restricted to printable text.
//!
//! Pure functions of their input: fuzzed (`fuzz/core`, `session_message`).

use std::collections::BTreeMap;

use picket_api::edge_limits::ShapeError;
use picket_api::session::{
    ActivationFailure, ActivationStatus, Applied, ColdMetrics, Condition, DiagDestination, FwStats, Have,
    Heartbeat, Hello, InProgress, LogsInfo, LookupMetrics, Metrics, NotLoadedPart, SessionMessage,
    UpdateOutcome, UpstreamMetrics,
};

pub use picket_api::session::{MAX_MESSAGE, MESSAGE_SHAPE};

/// Bounds on what one message may carry (README §2, Bounded).
pub const MAX_HAVE_IDS: usize = 8;
pub const MAX_HAVE_TARGETS: usize = 512;
pub const MAX_FLUSH_LOOKUPS: usize = 256;
/// Upstreams an edge reports, a member of a routed group as `<upstream>@<group>` (#66).
pub const MAX_UPSTREAMS: usize = picket_api::edge_limits::UPSTREAMS + picket_api::edge_limits::ROUTED_MEMBERS;
pub const MAX_LOOKUP_PROVIDERS: usize = picket_api::session::MAX_LOOKUP_PROVIDERS;
pub const MAX_COLD_BUNDLES: usize = 256;
pub const MAX_REASONS: usize = 32;
/// Timed firewall sets one heartbeat may report (`fw.sets`).
pub const MAX_FW_SETS: usize = 16;
/// Listeners whose certificate's root one message may report (`cert_roots`).
pub const MAX_CERT_ROOTS: usize = 256;
/// A label's longest key: `<upstream>@<group>`, two ids of at most 64 and the `@` (#66).
const MAX_KEY: usize = 129;
const MAX_DETAIL: usize = 4096;

/// A decoded message from the edge.
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    Hello(Box<Hello>),
    Heartbeat(Box<Heartbeat>),
    /// The page a `diag_request` asked for (#418), bounded ([`sanitize_diag_reply`]).
    DiagReply(Box<picket_api::diag::Reply>),
    /// Outcome of an on-demand proxy connectivity probe on this edge.
    ProxyProbeReply(picket_api::session::ProxyProbeReply),
    /// A message core doesn't act on (`welcome`, `changed`, or a type a newer edge sends).
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    #[error("the message is over {MAX_MESSAGE} bytes")]
    TooLarge,
    #[error("the message holds {0}")]
    Shape(ShapeError),
    #[error("the message isn't a session message")]
    Malformed,
    #[error("the message's boot id is malformed")]
    BadBoot,
}

/// Decodes and bounds one text frame.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn decode(text: &str) -> Result<Incoming, MessageError> {
    if text.len() > MAX_MESSAGE {
        return Err(MessageError::TooLarge);
    }
    MESSAGE_SHAPE
        .check(text.as_bytes())
        .map_err(MessageError::Shape)?;
    let msg: SessionMessage = serde_json::from_str(text).map_err(|_| MessageError::Malformed)?;
    Ok(match msg {
        SessionMessage::Hello(mut h) => {
            sanitize_hello(&mut h)?;
            Incoming::Hello(h)
        }
        SessionMessage::Heartbeat(mut hb) => {
            sanitize_heartbeat(&mut hb)?;
            Incoming::Heartbeat(hb)
        }
        SessionMessage::DiagReply(mut r) => {
            sanitize_diag_reply(&mut r);
            Incoming::DiagReply(r)
        }
        SessionMessage::ProxyProbeReply(mut r) => {
            sanitize_proxy_probe_reply(&mut r);
            Incoming::ProxyProbeReply(r)
        }
        SessionMessage::Welcome(_)
        | SessionMessage::Changed(_)
        | SessionMessage::DiagRequest(_)
        | SessionMessage::ProxyProbeRequest(_)
        | SessionMessage::AckNatRepairs(_)
        | SessionMessage::Unknown => Incoming::Other,
    })
}

/// The longest line id and cursor core passes on from an edge: the edge's are far shorter.
const MAX_DIAG_TOKEN: usize = 256;

/// Bounds a `diag_reply`: at most a page of lines, each cut to the edge's longest line, with ids
/// and a cursor of bounded length (a longer cursor is left out: no older page to ask for).
fn sanitize_diag_reply(r: &mut picket_api::diag::Reply) {
    if let Some(p) = &mut r.page {
        p.items.truncate(picket_api::diag::PAGE_RECORDS);
        for l in &mut p.items {
            cut(&mut l.id, MAX_DIAG_TOKEN);
            cut(&mut l.text, picket_api::diag::MAX_LINE);
        }
        if p.next_cursor.as_ref().is_some_and(|c| c.len() > MAX_DIAG_TOKEN) {
            p.next_cursor = None;
        }
        let mut unique = Vec::new();
        for g in p.gaps.drain(..) {
            if !unique.contains(&g) {
                unique.push(g);
            }
        }
        p.gaps = unique;
    }
}

fn sanitize_proxy_probe_reply(r: &mut picket_api::session::ProxyProbeReply) {
    if let Some(reason) = &mut r.reason {
        *reason = crate::util::sanitize_for_message(reason, 300);
    }
}

/// Cuts `s` to at most `max` bytes at a character boundary.
pub fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

fn cut_to(s: &str, max: usize) -> String {
    let mut s = s.to_owned();
    cut(&mut s, max);
    s
}

fn cut_opt(s: &mut Option<String>, max: usize) {
    if let Some(v) = s {
        cut(v, max);
    }
}

/// True when `s` may become a metric label value or a map key core stores: 1–128 bytes of
/// printable text without quotes or backslashes.
pub fn is_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_KEY
        && s.bytes()
            .all(|b| (0x21..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

fn ids(list: &mut Vec<String>) {
    list.retain(|i| picket_api::ids::is_object_id(i));
    list.truncate(MAX_HAVE_IDS);
}

fn id_map(m: &mut BTreeMap<String, Vec<String>>) {
    let mut out = BTreeMap::new();
    for (k, mut v) in std::mem::take(m) {
        if out.len() >= MAX_HAVE_TARGETS || !is_label(&k) {
            continue;
        }
        ids(&mut v);
        out.insert(k, v);
    }
    *m = out;
}

/// Bounds a `have` report: only well-formed object ids, at most a few per target.
pub fn sanitize_have(h: &mut Have) {
    let Have {
        config,
        bundles,
        verdict_sets,
        release,
        in_progress,
        fetched,
        release_receipt: _,
        activation,
        unfinished_attempt: _,
        secrets,
        secrets_key,
        assignment,
    } = h;
    if assignment.as_ref().is_some_and(|l| {
        !picket_api::ids::is_object_id(&l.id)
            || l.observed_at < 0
            || l.expires_at < l.observed_at
            || l.read_id
                .as_deref()
                .is_some_and(|r| !picket_api::unifi::is_object_id(r))
    }) {
        *assignment = None;
    }
    ids(config);
    ids(secrets);
    id_map(bundles);
    id_map(verdict_sets);
    cut_opt(release, 64);
    // A key core can't check is no key (core seals only to one whose public half gives its id).
    if secrets_key
        .as_ref()
        .is_some_and(|k| picket_api::envelope::reported_public(k).is_none())
    {
        *secrets_key = None;
    }
    let InProgress {
        config,
        bundles,
        verdict_sets,
        secrets,
    } = in_progress;
    for id in [&mut *config, &mut *secrets] {
        if id.as_deref().is_some_and(|c| !picket_api::ids::is_object_id(c)) {
            *id = None;
        }
    }
    id_map(bundles);
    id_map(verdict_sets);
    if fetched
        .as_deref()
        .is_some_and(|f| !picket_api::ids::is_object_id(f))
    {
        *fetched = None;
    }
    if let Some(a) = activation {
        sanitize_activation(a);
    }
}

/// Most entries of `have.activation.not_loaded` core keeps.
pub const MAX_NOT_LOADED: usize = 64;
/// Longest failure text core keeps.
const MAX_REASON: usize = 512;

/// Bounds `have.activation` (#119): ids that are ids, names that could be labels, known
/// component names, text cut. What doesn't pass is dropped, never a reason to refuse the message.
fn sanitize_activation(a: &mut ActivationStatus) {
    const COMPONENTS: [&str; 5] = ["config", "bundle", "verdict_set", "firewall", "assignment"];
    let ActivationStatus {
        target,
        state: _,
        since: _,
        steps: _,
        failure,
        not_loaded,
    } = a;
    if target
        .as_deref()
        .is_some_and(|t| !picket_api::ids::is_object_id(t))
    {
        *target = None;
    }
    if let Some(ActivationFailure {
        component,
        id,
        head,
        part,
        stage,
        reason,
        attempts: _,
        since: _,
        at: _,
        retry_at: _,
    }) = failure
    {
        if !COMPONENTS.contains(&component.as_str()) {
            *component = "config".into();
            *id = None;
        }
        if id.as_deref().is_some_and(|i| !is_label(i)) {
            *id = None;
        }
        if head.as_deref().is_some_and(|h| !picket_api::ids::is_object_id(h)) {
            *head = None;
        }
        if part.as_deref().is_some_and(|p| !is_label(p) || p.len() > 64) {
            *part = None;
        }
        if !stage.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') || stage.len() > 32 {
            *stage = "unknown".into();
        }
        *reason = reason.capped(MAX_REASON, cut_to);
    }
    not_loaded.retain(|p| matches!(p.component.as_str(), "bundle" | "verdict_set") && is_label(&p.id));
    not_loaded.truncate(MAX_NOT_LOADED);
    for NotLoadedPart {
        component: _,
        id: _,
        reason,
    } in not_loaded
    {
        *reason = reason.capped(MAX_REASON, cut_to);
    }
}

/// Bounds each condition. The list itself is cut where its alerts are applied
/// ([`super::status::cut_conditions`]), which must know what was cut.
fn sanitize_conditions(list: &mut Vec<Condition>) {
    list.retain(|c| crate::logs::decode::is_kind(&c.kind));
    for Condition {
        kind: _,
        key,
        since: _,
        detail,
    } in list.iter_mut()
    {
        cut_opt(key, MAX_KEY);
        if detail
            .as_ref()
            .is_some_and(|d| serde_json::to_vec(d).map(|b| b.len()).unwrap_or(usize::MAX) > MAX_DETAIL)
        {
            *detail = Some(serde_json::json!({"truncated": true}));
        }
    }
    // One entry per (kind, key): a repeated one would raise and resolve the same alert twice.
    let mut seen = std::collections::BTreeSet::new();
    list.retain(|c| seen.insert((c.kind.clone(), c.key.clone())));
}

fn sanitize_external_health(list: &mut Vec<picket_api::session::ExternalHealthEntry>) {
    list.truncate(picket_api::session::MAX_EXTERNAL_HEALTH);
    let mut seen = std::collections::BTreeSet::new();
    list.retain_mut(|e| {
        cut(&mut e.name, 64);
        cut_opt(&mut e.version, 64);
        cut_opt(&mut e.summary, 256);
        !e.name.is_empty() && seen.insert(e.name.clone())
    });
}

fn sanitize_applied(a: &mut Applied) {
    let Applied {
        flush_dns,
        flush_lookups,
        install_now,
        revoked_allows,
        grants,
        controller_writes,
        controller_refresh,
        controller_nat,
        controller_nat_rules,
        ap_guard,
    } = a;
    let id = |o: &mut Option<String>| {
        if o.as_deref().is_some_and(|i| !picket_api::ids::is_id64(i)) {
            *o = None;
        }
    };
    id(flush_dns);
    id(install_now);
    id(revoked_allows);
    let mut out = BTreeMap::new();
    for (k, v) in std::mem::take(flush_lookups) {
        if out.len() < MAX_FLUSH_LOOKUPS && is_label(&k) && picket_api::ids::is_id64(&v) {
            out.insert(k, v);
        }
    }
    *flush_lookups = out;
    // Grants (A-26): ids as core makes them, values as short codes, at most as many as an
    // object carries.
    let mut bounded_grants = BTreeMap::new();
    for (k, v) in std::mem::take(grants) {
        if bounded_grants.len() < picket_api::edge_config::MAX_GRANTED_ALLOWS
            && !k.is_empty()
            && k.len() <= 64
            && is_label(&v)
            && v.len() <= 32
        {
            bounded_grants.insert(k, v);
        }
    }
    *grants = bounded_grants;
    // Controller writes (#729): ids as core makes them, bounded text.
    let mut writes = BTreeMap::new();
    for (k, mut v) in std::mem::take(controller_writes) {
        if writes.len() >= picket_api::unifi::MAX_CONTROLLER_WRITES || k.is_empty() || k.len() > 64 {
            continue;
        }
        if let Some(e) = &mut v.error {
            cut(&mut e.code, 64);
            cut(&mut e.detail, 512);
        }
        if v.created
            .as_deref()
            .is_some_and(|c| !picket_api::unifi::is_object_id(c))
        {
            v.created = None;
        }
        writes.insert(k, v);
    }
    *controller_writes = writes;
    if controller_refresh.as_deref().is_some_and(|r| r.len() > 64) {
        *controller_refresh = None;
    }
    sanitize_nat(controller_nat, controller_nat_rules);
    let mut bounded_ap_guard = BTreeMap::new();
    for (mac, mut res) in std::mem::take(ap_guard) {
        if bounded_ap_guard.len() >= picket_api::edge_config::MAX_AP_GUARD_TARGETS
            || !picket_api::unifi::is_mac(&mac)
        {
            continue;
        }
        cut(&mut res.version, 64);
        if !picket_api::ids::is_object_id(&res.blake3) {
            res.blake3.clear();
        }
        cut_opt(&mut res.error, 512);
        bounded_ap_guard.insert(mac, res);
    }
    *ap_guard = bounded_ap_guard;
}

pub(crate) fn sanitize_nat(
    controller_nat: &mut BTreeMap<String, picket_api::unifi_nat::NatResult>,
    controller_nat_rules: &mut BTreeMap<String, picket_api::unifi_nat::NatRule>,
) {
    // Bound NAT results and rules to the expected keys and markers, controller
    // ids, bounded text.
    let id_ok = |o: &Option<String>| o.as_deref().is_none_or(picket_api::unifi::is_object_id);
    let mut nat = BTreeMap::new();
    for (k, mut v) in std::mem::take(controller_nat) {
        if nat.len() >= picket_api::unifi_nat::MAX_NAT_RESULTS || !picket_api::unifi::is_object_id(&k) {
            continue;
        }
        if !id_ok(&v.rule_id) {
            v.rule_id = None;
        }
        if v.marker
            .as_deref()
            .is_some_and(|m| !picket_api::unifi_nat::is_marker(m))
        {
            v.marker = None;
        }
        cut(&mut v.key, 64);
        cut(&mut v.generation, 64);
        cut_opt(&mut v.network, 64);
        cut_opt(&mut v.rule_description, 64);
        if let Some(rep) = &mut v.repaired {
            cut(&mut rep.detected_at, 64);
            cut_opt(&mut rep.verified_at, 64);
            cut_opt(&mut rep.unprotected_from, 64);
            cut_opt(&mut rep.protected_at, 64);
        }
        v.conflicts.retain(|c| picket_api::unifi::is_object_id(c));
        v.conflicts.truncate(picket_api::unifi_nat::MAX_NAT_CONFLICTS);
        if let Some(e) = &mut v.error {
            cut(&mut e.code, 64);
            cut(&mut e.detail, 512);
        }
        nat.insert(k, v);
    }
    *controller_nat = nat;
    let mut rules = BTreeMap::new();
    // Past the bound the rules that are gone come first, as they make room, and those only planned
    // last: the edge plans one beside a full set, and what it says of the others mustn't be lost.
    let place = |v: &picket_api::unifi_nat::NatRule| match (v.state, &v.rule_id) {
        (picket_api::unifi_nat::RuleState::Removed, _) => 0,
        (picket_api::unifi_nat::RuleState::Creating, None) => 2,
        _ => 1,
    };
    let mut reported: Vec<_> = std::mem::take(controller_nat_rules).into_iter().collect();
    reported.sort_by_key(|(_, v)| place(v));
    for (k, mut v) in reported {
        if rules.len() >= picket_api::unifi_nat::MAX_NAT_RULES
            || !picket_api::unifi_nat::is_marker(&k)
            || !id_ok(&v.rule_id)
            || ![&v.key, &v.edge, &v.network, &v.generation]
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 64)
        {
            continue;
        }
        if let Some(e) = &mut v.error {
            cut(&mut e.code, 64);
            cut(&mut e.detail, 512);
        }
        rules.insert(k, v);
    }
    *controller_nat_rules = rules;
}

/// `unifi_networks` (#729): at most one entry per network an edge's config names, ids as the
/// controller makes them, two families each, bounded text.
fn sanitize_networks(list: &mut Vec<picket_api::unifi_nat::NetworkStatus>) {
    let mut seen = std::collections::BTreeSet::new();
    list.retain(|n| picket_api::unifi::is_object_id(&n.network) && seen.insert(n.network.clone()));
    list.truncate(picket_api::unifi_nat::MAX_APPLIED_NETWORKS);
    for n in list.iter_mut() {
        cut(&mut n.generation, 64);
        if let Some(i) = &mut n.interface {
            cut(i, 32);
        }
        if let Some(r) = &mut n.ingress_reason {
            cut(r, 256);
        }
        let mut fams = std::collections::BTreeSet::new();
        n.families.retain(|f| fams.insert(f.family));
        for f in &mut n.families {
            for r in [&mut f.dns_reason, &mut f.destination_reason]
                .into_iter()
                .flatten()
            {
                cut(r, 256);
            }
        }
    }
}

/// `cert_roots` (api.md §3; core.md §11): listener ids that are labels, roots that are
/// certificate fingerprints, at most [`MAX_CERT_ROOTS`].
fn sanitize_cert_roots(m: &mut BTreeMap<String, String>) {
    let mut out = BTreeMap::new();
    for (k, v) in std::mem::take(m) {
        if out.len() < MAX_CERT_ROOTS && is_label(&k) && picket_api::ids::is_cert_fingerprint(&v) {
            out.insert(k, v);
        }
    }
    *m = out;
}

fn sanitize_update(u: &mut Option<UpdateOutcome>) {
    if let Some(UpdateOutcome {
        result_id,
        outcome: _,
        version,
        stage,
        at: _,
    }) = u
    {
        if result_id.is_empty() || result_id.len() > 64 {
            *u = None;
            return;
        }
        cut(version, 64);
        if let Some(stage) = stage {
            cut(stage, 64);
        }
    }
}

fn bounded_map<V>(m: &mut BTreeMap<String, V>, max: usize) {
    let mut out = BTreeMap::new();
    for (k, v) in std::mem::take(m) {
        if out.len() < max && is_label(&k) {
            out.insert(k, v);
        }
    }
    *m = out;
}

fn sanitize_hist(h: &mut picket_api::Histogram) {
    h.buckets.truncate(picket_api::histogram::BUCKETS);
}

/// Bounds the metrics block: map keys become metric labels.
///
/// Destructures every struct exhaustively (no `..`) so adding a new map, histogram, or string
/// field to `picket_api::session::Metrics` fails to compile until bounded here.
pub fn sanitize_metrics(m: &mut Metrics) {
    let Metrics {
        queries: _,
        by_decision: _,
        rejected: _,
        refused: _,
        cache_hits: _,
        cache_misses: _,
        stale_served: _,
        latency_us,
        panics: _,
        fw_ack_late: _,
        fw_servfail,
        upstream,
        lookups,
        cold,
    } = m;
    sanitize_hist(latency_us);
    bounded_map(fw_servfail, MAX_REASONS);
    bounded_map(upstream, MAX_UPSTREAMS);
    for UpstreamMetrics {
        queries: _,
        hedges: _,
        rtt_ms,
        errors: _,
        invalid,
        scrubbed,
        skipped_reason,
    } in upstream.values_mut()
    {
        sanitize_hist(rtt_ms);
        bounded_map(invalid, MAX_REASONS);
        bounded_map(scrubbed, MAX_REASONS);
        cut_opt(skipped_reason, 128);
    }
    bounded_map(lookups, MAX_LOOKUP_PROVIDERS);
    const MAX_RETRY_AFTER_S: u64 = 7 * 24 * 3600;
    for LookupMetrics {
        calls: _,
        call_ms,
        timeouts: _,
        late: _,
        errors: _,
        rejected: _,
        refused: _,
        auth_errors: _,
        breaker_open: _,
        paused: _,
        state: _,
        retry_after_s,
        cache_generation,
        cache_hits: _,
        set_hits: _,
        cache_misses: _,
        evictions: _,
        entries: _,
        bytes: _,
        inflight: _,
    } in lookups.values_mut()
    {
        sanitize_hist(call_ms);
        if let Some(secs) = retry_after_s {
            *secs = (*secs).min(MAX_RETRY_AFTER_S);
        }
        if cache_generation
            .as_deref()
            .is_some_and(|g| !picket_api::ids::is_id64(g))
        {
            *cache_generation = None;
        }
    }
    bounded_map(cold, MAX_COLD_BUNDLES);
    for ColdMetrics {
        blocks: _,
        unchecked: _,
        page_reads: _,
        slow: _,
    } in cold.values_mut()
    {}
}

fn check_boot(boot: &str) -> Result<(), MessageError> {
    if crate::logs::decode::is_boot_id(boot) {
        Ok(())
    } else {
        Err(MessageError::BadBoot)
    }
}

/// Bounds a `hello`; refuses one whose boot is malformed.
pub fn sanitize_hello(h: &mut Hello) -> Result<(), MessageError> {
    let Hello {
        ts: _,
        edge_version,
        arch,
        os,
        kernel,
        firmware,
        mem_total: _,
        mem_available: _,
        lookup_modules,
        updates_enabled: _,
        have,
        boot,
        starts: _,
        conditions,
        external_health,
        applied,
        update,
        blocked_release,
        cert_roots,
        interfaces,
    } = h;
    check_boot(boot)?;
    cut(edge_version, 64);
    cut(arch, 32);
    cut(os, 128);
    cut(kernel, 128);
    // At most 128 bytes (api.md §3); a longer value is cut, so it reads as what it starts with.
    cut_opt(firmware, 128);
    lookup_modules.retain(|m| is_label(m));
    lookup_modules.truncate(MAX_LOOKUP_PROVIDERS);
    sanitize_have(have);
    sanitize_conditions(conditions);
    sanitize_external_health(external_health);
    sanitize_applied(applied);
    sanitize_update(update);
    cut_opt(blocked_release, 64);
    sanitize_cert_roots(cert_roots);
    if let Some(r) = interfaces {
        crate::edges::interfaces::sanitize(r);
    }
    Ok(())
}

/// Bounds a `heartbeat`; refuses one whose boot is malformed.
pub fn sanitize_heartbeat(hb: &mut Heartbeat) -> Result<(), MessageError> {
    let Heartbeat {
        ts: _,
        boot,
        up_ms: _,
        metrics,
        spool: _,
        logs: LogsInfo { dropped },
        rss: _,
        bundle_mem: _,
        mem_available: _,
        cpu_ms: _,
        cgroup_mem: _,
        disk: _,
        fw,
        versions,
        ready_version,
        have,
        conditions,
        external_health,
        applied,
        update,
        blocked_release,
        cert_roots,
        interfaces,
        host: _,
        diag_log,
        unifi_networks,
        guard,
        dns_endpoints,
        sensor,
        name_reader,
    } = hb;
    check_boot(boot)?;
    if let Some(s) = sensor {
        bounded_map(&mut s.uncertain, MAX_REASONS);
    }
    if let Some(r) = name_reader {
        cut_opt(&mut r.reason, 256);
    }
    sanitize_networks(unifi_networks);
    if let Some(g) = guard {
        cut_opt(&mut g.mode, 32);
        cut_opt(&mut g.version, 64);
        cut_opt(&mut g.checked_at, 64);
        cut_opt(&mut g.summary, 256);
        cut_opt(&mut g.last_repair_at, 64);
        g.repaired_issues.truncate(8);
        for item in &mut g.repaired_issues {
            cut(item, 200);
        }
        g.failures.truncate(8);
        for item in &mut g.failures {
            cut(item, 200);
        }
    }
    dns_endpoints.truncate(64);
    for ep in dns_endpoints.iter_mut() {
        cut(&mut ep.id, 64);
        cut(&mut ep.bind, 128);
        ep.addresses.truncate(16);
        for addr in &mut ep.addresses {
            cut(addr, 128);
        }
    }
    sanitize_metrics(metrics);
    bounded_map(dropped, MAX_REASONS);
    if let Some(FwStats {
        sets,
        rejects: _,
        mon_rejects: _,
    }) = fw
    {
        bounded_map(sets, MAX_FW_SETS);
    }
    if let Some(v) = versions
        && crate::logs::decode::check_versions(v).is_none()
    {
        *versions = None;
    }
    cut_opt(ready_version, 64);
    sanitize_have(have);
    sanitize_conditions(conditions);
    sanitize_external_health(external_health);
    sanitize_applied(applied);
    sanitize_update(update);
    cut_opt(blocked_release, 64);
    sanitize_cert_roots(cert_roots);
    if let Some(r) = interfaces {
        crate::edges::interfaces::sanitize(r);
    }
    if let Some(d) = diag_log {
        // A reason is a short code (`picket_api::session::DiagLog`); anything else isn't kept.
        // and only the journal has one.
        if d.destination == DiagDestination::Ssd
            || d.reason.as_deref().is_some_and(|r| r.len() > 32 || !is_label(r))
        {
            d.reason = None;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An edge can't send less than it has to report, so a message with every list at the most core
    /// keeps of it must be within the bound. Each struct is written out: a new field that holds a list
    /// has to be counted here.
    #[test]
    fn a_message_with_every_list_full_is_within_the_bound() {
        use picket_api::Histogram;
        use picket_api::logs::{BundleParts, BundleVersion, NotLoaded, Versions};
        use picket_api::session as s;
        use picket_api::unifi::{ControllerError, WriteResult};
        use picket_api::unifi_nat as nat;

        fn map<V>(n: usize, v: impl Fn() -> V) -> BTreeMap<String, V> {
            (0..n).map(|i| (format!("k{i}"), v())).collect()
        }
        fn list<V: Clone>(n: usize, v: V) -> Vec<V> {
            vec![v; n]
        }
        let id = || "0123456789abcdef".to_owned();
        let some = || Some(id());
        let now = picket_api::time::Timestamp::UNIX_EPOCH;
        let hist = || Histogram {
            buckets: list(picket_api::histogram::BUCKETS, 1),
            sum: 1,
            count: 1,
        };
        let error = || {
            Some(ControllerError {
                code: id(),
                detail: id(),
            })
        };
        let target = || Some("192.0.2.1:53".parse().unwrap());
        let have = || Have {
            config: list(MAX_HAVE_IDS, id()),
            bundles: map(MAX_HAVE_TARGETS, || list(MAX_HAVE_IDS, id())),
            verdict_sets: map(MAX_HAVE_TARGETS, || list(MAX_HAVE_IDS, id())),
            release: some(),
            in_progress: InProgress {
                config: some(),
                bundles: map(MAX_HAVE_TARGETS, || list(MAX_HAVE_IDS, id())),
                verdict_sets: map(MAX_HAVE_TARGETS, || list(MAX_HAVE_IDS, id())),
                secrets: some(),
            },
            fetched: some(),
            release_receipt: Some(1),
            activation: Some(ActivationStatus {
                target: some(),
                state: s::ActivationState::Retrying,
                since: now,
                steps: Some(s::ActivationSteps::default()),
                failure: Some(ActivationFailure {
                    id: some(),
                    head: some(),
                    part: some(),
                    retry_at: Some(now),
                    ..Default::default()
                }),
                not_loaded: list(MAX_NOT_LOADED, NotLoadedPart::default()),
            }),
            unfinished_attempt: true,
            secrets: list(MAX_HAVE_IDS, id()),
            secrets_key: Some(s::EdgeSecretsKey::default()),
            assignment: Some(picket_api::unifi::AssignmentLease {
                read_id: some(),
                ..Default::default()
            }),
        };
        let conditions = || {
            // As much detail as any condition carries.
            let blocked = serde_json::json!({"networks": ["a", "b"], "ports": [53], "zone": "z", "why": "w"});
            let detail = serde_json::json!({"count": 9, "blocked": vec![blocked; 3]});
            list(
                s::MAX_CONDITIONS,
                Condition {
                    kind: id(),
                    key: some(),
                    since: now,
                    detail: Some(detail),
                },
            )
        };
        let applied = || Applied {
            flush_dns: some(),
            flush_lookups: map(MAX_FLUSH_LOOKUPS, id),
            install_now: some(),
            revoked_allows: some(),
            grants: map(picket_api::edge_config::MAX_GRANTED_ALLOWS, id),
            controller_writes: map(picket_api::unifi::MAX_CONTROLLER_WRITES, || WriteResult {
                error: error(),
                created: some(),
                ..Default::default()
            }),
            controller_refresh: some(),
            controller_nat: map(nat::MAX_NAT_RESULTS, || nat::NatResult {
                target: target(),
                state: nat::NatState::Conflict,
                key: id(),
                generation: id(),
                family: nat::Family::Ipv4,
                network: some(),
                rule_description: some(),
                rule_id: some(),
                marker: some(),
                conflicts: list(nat::MAX_NAT_CONFLICTS, id()),
                drift: true,
                repaired: Some(nat::NatRepair {
                    generation: id(),
                    detected_at: id(),
                    verified_at: some(),
                    unprotected_from: some(),
                    protected_at: some(),
                    uninterrupted_protection: true,
                    fully_verified: true,
                }),
                error: error(),
                at: 1,
            }),
            controller_nat_rules: map(nat::MAX_NAT_RULES, || nat::NatRule {
                marker: id(),
                key: id(),
                generation: id(),
                edge: id(),
                network: id(),
                family: nat::Family::Ipv4,
                rule_id: some(),
                target: target(),
                remove: true,
                state: nat::RuleState::Owned,
                error: error(),
                at: 1,
            }),
            ap_guard: map(picket_api::edge_config::MAX_AP_GUARD_TARGETS, || {
                picket_api::session::ApGuardResult {
                    error: some(),
                    ..Default::default()
                }
            }),
        };
        let interfaces = || {
            let addresses = s::MAX_REPORT_ADDRESSES / s::MAX_INTERFACES;
            Some(s::InterfaceReport {
                since: now,
                available: true,
                items: list(
                    s::MAX_INTERFACES,
                    s::Interface {
                        name: id(),
                        index: 1,
                        up: true,
                        carrier: true,
                        kind: id(),
                        mac: some(),
                        addresses: list(addresses, id()),
                    },
                ),
                truncated: true,
            })
        };
        let external_health = || {
            list(
                s::MAX_EXTERNAL_HEALTH,
                s::ExternalHealthEntry {
                    version: some(),
                    summary: some(),
                    max_age_secs: Some(1),
                    ..Default::default()
                },
            )
        };
        let update = || {
            Some(UpdateOutcome {
                stage: some(),
                ..Default::default()
            })
        };
        let hello = SessionMessage::Hello(Box::new(Hello {
            ts: now,
            edge_version: id(),
            arch: id(),
            os: id(),
            kernel: id(),
            firmware: some(),
            mem_total: Some(1),
            mem_available: Some(1),
            lookup_modules: list(MAX_LOOKUP_PROVIDERS, id()),
            updates_enabled: true,
            have: have(),
            boot: id(),
            starts: 1,
            conditions: conditions(),
            applied: applied(),
            update: update(),
            blocked_release: some(),
            cert_roots: map(MAX_CERT_ROOTS, id),
            interfaces: interfaces(),
            external_health: external_health(),
        }));
        let heartbeat = SessionMessage::Heartbeat(Box::new(Heartbeat {
            ts: now,
            boot: id(),
            up_ms: 1,
            metrics: Metrics {
                latency_us: hist(),
                fw_servfail: map(MAX_REASONS, || 1),
                upstream: map(MAX_UPSTREAMS, || UpstreamMetrics {
                    queries: 1,
                    hedges: 1,
                    rtt_ms: hist(),
                    errors: 1,
                    invalid: map(MAX_REASONS, || 1),
                    scrubbed: map(MAX_REASONS, || 1),
                    skipped_reason: some(),
                }),
                lookups: map(MAX_LOOKUP_PROVIDERS, || LookupMetrics {
                    call_ms: hist(),
                    inflight: Some(1),
                    retry_after_s: Some(1),
                    cache_generation: some(),
                    ..Default::default()
                }),
                cold: map(MAX_COLD_BUNDLES, ColdMetrics::default),
                ..Default::default()
            },
            spool: s::SpoolInfo {
                bytes: 1,
                oldest_ts: Some(now),
            },
            logs: LogsInfo {
                dropped: map(MAX_REASONS, || 1),
            },
            rss: Some(1),
            bundle_mem: Some(1),
            mem_available: Some(1),
            cpu_ms: s::CpuMs::default(),
            cgroup_mem: s::CgroupMem::default(),
            disk: s::Disk {
                data_dir: Some(s::DiskUse::default()),
                ssd_dir: Some(s::DiskUse::default()),
                ssd_parts: Some(s::SsdParts::default()),
            },
            fw: Some(FwStats {
                sets: map(MAX_FW_SETS, s::FwSetStats::default),
                rejects: 1,
                mon_rejects: 1,
            }),
            // Core takes versions of at most 256 KiB, with some 25 bytes to a part.
            versions: Some(Versions {
                config: id(),
                bundles: map(512, || {
                    BundleVersion::Parts(BundleParts {
                        head: id(),
                        shards: map(20, id),
                        ..Default::default()
                    })
                }),
                not_loaded: NotLoaded {
                    cold: list(512, id()),
                    verdict_sets: list(512, id()),
                },
                transitional: BTreeMap::new(),
            }),
            ready_version: some(),
            have: have(),
            conditions: conditions(),
            applied: applied(),
            update: update(),
            blocked_release: some(),
            cert_roots: map(MAX_CERT_ROOTS, id),
            interfaces: interfaces(),
            host: Some(s::HostInfo::default()),
            diag_log: Some(s::DiagLog::default()),
            unifi_networks: list(
                nat::MAX_APPLIED_NETWORKS,
                nat::NetworkStatus {
                    interface: some(),
                    ingress_reason: some(),
                    families: list(
                        2,
                        nat::FamilyStatus {
                            dns_reason: some(),
                            target: target(),
                            destination_reason: some(),
                            ..Default::default()
                        },
                    ),
                    ..Default::default()
                },
            ),
            external_health: external_health(),
            guard: Some(s::GuardStatus {
                repaired_issues: list(8, id()),
                failures: list(8, id()),
                ..Default::default()
            }),
            dns_endpoints: list(
                64,
                s::DnsEndpoint {
                    id: id(),
                    proto: picket_api::edge_config::ListenerProto::default(),
                    bind: id(),
                    addresses: list(16, id()),
                    bound: true,
                },
            ),
            sensor: Some(s::SensorStats {
                uncertain: map(MAX_REASONS, || 1),
                ..Default::default()
            }),
            name_reader: Some(s::NameReaderStatus::default()),
        }));
        for (what, message) in [("hello", hello), ("heartbeat", heartbeat)] {
            let json = serde_json::to_vec(&message).unwrap();
            let held = MESSAGE_SHAPE.check(&json);
            eprintln!("{what}: {held:?} in {} bytes", json.len());
            assert!(held.is_ok(), "{what}: {held:?}");
        }
    }

    /// The most numerous conditions are those of devices whose groups disagree. However many of them a
    /// message has, it passes its size before it passes the shape.
    #[test]
    fn a_message_full_of_conflicts_is_within_the_bound() {
        let conflict = serde_json::json!({
            "kind": "unifi_assignment_conflict", "key": "group:aa:bb:cc:dd:ee:01",
            "since": "2026-11-13T10:22:01.123456Z",
            "detail": {"assignment": "0".repeat(64), "profiles": vec!["ab"; 16], "profile_count": 250},
        })
        .to_string();
        let n = MAX_MESSAGE / (conflict.len() + 1) - 1;
        let list = vec![conflict; n].join(",");
        let message = format!(r#"{{"type":"heartbeat","data":{{"boot":"b1","conditions":[{list}]}}}}"#);
        assert!(matches!(decode(&message), Ok(Incoming::Heartbeat(_))));
    }

    /// What takes far more memory than its text is refused before it is parsed.
    #[test]
    fn a_message_is_refused_by_its_shape() {
        let head = r#"{"type":"heartbeat","data":{"boot":"b1","versions":{"bundles":{"b":"#;
        let nested = |n: usize| {
            format!(
                "{head}{}\"x\"{}}}}}}}}}",
                r#"{"previous":"#.repeat(n),
                "}".repeat(n)
            )
        };
        assert!(matches!(decode(&nested(4)), Ok(Incoming::Heartbeat(_))));
        assert_eq!(
            decode(&nested(40)),
            Err(MessageError::Shape(ShapeError::Depth(16)))
        );
        let conditions = |n: usize| {
            format!(
                r#"{{"type":"heartbeat","data":{{"boot":"b1","conditions":[],"x":[0{}]}}}}"#,
                ",0".repeat(n)
            )
        };
        assert!(decode(&conditions(1000)).is_ok());
        let e = decode(&conditions(MESSAGE_SHAPE.values)).unwrap_err();
        assert_eq!(e.to_string(), "the message holds more than 163840 values");
    }

    /// Every intent's result fits beside that of a removed one whose repair isn't acknowledged yet.
    #[test]
    fn a_removed_intents_repair_fits_beside_a_full_set_of_results() {
        use picket_api::unifi_nat::{Family, MAX_NAT_INTENTS, NatResult, nat_key};
        let mut results: BTreeMap<String, NatResult> = (0..=MAX_NAT_INTENTS)
            .map(|n| {
                (
                    nat_key("e1", &format!("n{n}"), Family::Ipv4),
                    NatResult::default(),
                )
            })
            .collect();
        sanitize_nat(&mut results, &mut BTreeMap::new());
        assert_eq!(results.len(), MAX_NAT_INTENTS + 1);
    }

    /// A full set with a rule waiting for room: that one is left out of the report, not what the edge
    /// says of the last rule, that it is gone or no longer Picket's.
    #[test]
    fn a_planned_rule_is_what_a_report_with_too_many_leaves_out() {
        use picket_api::unifi_nat::{MAX_NAT_RULES, NatRule, RuleState};
        let marker = |i: usize| format!("{i:016x}");
        for last in [RuleState::Removed, RuleState::Released] {
            let mut rules: BTreeMap<String, NatRule> = (0..=MAX_NAT_RULES)
                .map(|i| {
                    let state = match i {
                        0 => RuleState::Creating,
                        MAX_NAT_RULES => last,
                        _ => RuleState::Owned,
                    };
                    let rule = NatRule {
                        marker: marker(i),
                        key: "k".into(),
                        edge: "e1".into(),
                        network: "lan".into(),
                        generation: "g1".into(),
                        rule_id: (i > 0).then(|| format!("id{i}")),
                        state,
                        ..Default::default()
                    };
                    (marker(i), rule)
                })
                .collect();
            sanitize_nat(&mut BTreeMap::new(), &mut rules);
            assert_eq!(rules.len(), MAX_NAT_RULES);
            assert!(!rules.contains_key(&marker(0)) && rules.contains_key(&marker(MAX_NAT_RULES)));
        }
    }

    #[test]
    fn a_diag_log_keeps_only_a_short_reason_code() {
        use picket_api::session::DiagLog;
        let to = |destination: DiagDestination, reason: &str| {
            let mut hb = Heartbeat {
                boot: picket_api::ids::new_boot_id(),
                diag_log: Some(DiagLog {
                    destination,
                    reason: Some(reason.into()),
                    lost: 7,
                }),
                ..Heartbeat::default()
            };
            sanitize_heartbeat(&mut hb).unwrap();
            hb.diag_log.unwrap()
        };
        let with = |reason: &str| to(DiagDestination::Journal, reason);
        assert_eq!(with("dir_refused").reason.as_deref(), Some("dir_refused"));
        assert_eq!(with("dir_refused").lost, 7);
        assert_eq!(with("two words").reason, None);
        assert_eq!(with(&"x".repeat(33)).reason, None);
        // A reason is set exactly when the lines go to the journal.
        assert_eq!(to(DiagDestination::Ssd, "dir_refused").reason, None);
    }

    #[test]
    fn an_activation_status_is_bounded() {
        use picket_api::session::{ActivationFailure, NotLoadedPart};
        let id = "a".repeat(64);
        let mut h = Have {
            activation: Some(ActivationStatus {
                target: Some("not an id".into()),
                failure: Some(ActivationFailure {
                    component: "weird".into(),
                    id: Some("x".into()),
                    head: Some("nope".into()),
                    part: Some("a part".into()),
                    stage: "Bad Stage".into(),
                    reason: "r".repeat(4000).into(),
                    ..Default::default()
                }),
                not_loaded: (0..200)
                    .map(|i| NotLoadedPart {
                        component: if i == 0 { "other".into() } else { "bundle".into() },
                        id: format!("b{i}"),
                        reason: "p".repeat(4000).into(),
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sanitize_have(&mut h);
        let a = h.activation.as_ref().unwrap();
        assert_eq!(a.target, None);
        let f = a.failure.as_ref().unwrap();
        assert_eq!((f.component.as_str(), f.id.as_deref()), ("config", None));
        assert_eq!((f.head.as_deref(), f.part.as_deref()), (None, None));
        assert_eq!(f.stage, "unknown");
        assert_eq!(f.reason.to_string().len(), MAX_REASON);
        assert_eq!(a.not_loaded.len(), MAX_NOT_LOADED);
        assert_eq!(a.not_loaded[0].id, "b1");
        assert_eq!(a.not_loaded[0].reason.to_string().len(), MAX_REASON);

        // What is well-formed stays as sent.
        let good = ActivationStatus {
            target: Some(id.clone()),
            failure: Some(ActivationFailure {
                component: "bundle".into(),
                id: Some("ads".into()),
                head: Some(id.clone()),
                part: Some("cold_shards/3".into()),
                stage: "fetch".into(),
                reason: "no core".into(),
                attempts: 4,
                ..Default::default()
            }),
            not_loaded: vec![NotLoadedPart {
                component: "verdict_set".into(),
                id: "p1".into(),
                reason: "storage_unavailable".into(),
            }],
            ..Default::default()
        };
        let mut h = Have {
            activation: Some(good.clone()),
            ..Default::default()
        };
        sanitize_have(&mut h);
        assert_eq!(h.activation, Some(good));
    }

    #[test]
    fn hello_is_bounded_and_needs_a_boot() {
        let id = picket_api::ids::object_id(b"x");
        let mut bundles = serde_json::Map::new();
        for i in 0..600 {
            bundles.insert(
                format!("b{i}"),
                serde_json::json!([id, "not-an-id", id, id, id, id, id, id, id, id]),
            );
        }
        let msg = serde_json::json!({"type": "hello", "data": {
            "edge_version": "1.0.0", "arch": "x86_64", "boot": "7f3a91",
            "firmware": "x".repeat(300),
            "have": {"config": [id, "nope"], "bundles": bundles, "fetched": "zz"},
            "conditions": [{"kind": "memory_low", "since": "2026-11-13T10:00:00Z"},
                           {"kind": "memory_low", "since": "2026-11-13T10:00:00Z"},
                           {"kind": "Bad Kind", "since": "2026-11-13T10:00:00Z"}],
            "applied": {"flush_dns": "0123456789abcdef", "install_now": "nope"}
        }});
        let Incoming::Hello(h) = decode(&msg.to_string()).unwrap() else {
            panic!()
        };
        assert_eq!(h.firmware.as_deref().map(str::len), Some(128));
        assert_eq!(h.have.config, vec![id.clone()]);
        assert_eq!(h.have.bundles.len(), MAX_HAVE_TARGETS);
        assert!(h.have.bundles.values().all(|v| v.len() == MAX_HAVE_IDS));
        assert!(h.have.fetched.is_none());
        assert_eq!(h.conditions.len(), 1);
        assert_eq!(h.applied.flush_dns.as_deref(), Some("0123456789abcdef"));
        assert!(h.applied.install_now.is_none());

        // cert_roots (core.md §11): listener ids that are labels, roots that are certificate
        // fingerprints, bounded.
        let fp = picket_api::ids::cert_fingerprint(b"root");
        let mut roots = serde_json::Map::new();
        for i in 0..400 {
            roots.insert(format!("l{i:03}"), serde_json::json!(fp));
        }
        roots.insert("bad id".into(), serde_json::json!(fp));
        roots.insert("a-bad-root".into(), serde_json::json!("SHA256:nothex"));
        for kind in ["hello", "heartbeat"] {
            let msg = serde_json::json!({"type": kind, "data": {"boot": "7f3a91", "cert_roots": roots}});
            let got = match decode(&msg.to_string()).unwrap() {
                Incoming::Hello(h) => h.cert_roots,
                Incoming::Heartbeat(h) => h.cert_roots,
                Incoming::Other | Incoming::DiagReply(_) | Incoming::ProxyProbeReply(_) => panic!(),
            };
            assert_eq!(got.len(), MAX_CERT_ROOTS, "{kind}");
            assert!(got.values().all(|v| *v == fp), "{kind}");
            assert!(got.keys().all(|k| k.starts_with('l')), "{kind}");
        }

        // diag_reply (#418): a page at most, ids and lines cut, an overlong cursor left out.
        let line = |text: String| serde_json::json!({"id": "x".repeat(300), "at": "2026-12-10T10:00:00Z", "severity": "info", "text": text});
        let mut items = vec![line("y".repeat(picket_api::diag::MAX_LINE + 10))];
        items.extend((0..picket_api::diag::PAGE_RECORDS + 5).map(|_| line("z".into())));
        let msg = serde_json::json!({"type": "diag_reply",
                                     "data": {"id": 7, "page": {"items": items, "next_cursor": "c".repeat(300),
                                                                "gaps": ["dropped", "removed", "dropped", "restarted", "removed"]}}});
        let Ok(Incoming::DiagReply(r)) = decode(&msg.to_string()) else {
            panic!("a diag_reply");
        };
        let page = r.page.unwrap();
        assert_eq!(
            (r.id, page.items.len(), page.next_cursor),
            (7, picket_api::diag::PAGE_RECORDS, None)
        );
        assert_eq!(
            page.gaps,
            vec![
                picket_api::diag::Gap::Dropped,
                picket_api::diag::Gap::Removed,
                picket_api::diag::Gap::Restarted,
            ]
        );
        assert_eq!(page.items[0].text.len(), picket_api::diag::MAX_LINE);
        assert!(page.items.iter().all(|l| l.id.len() == MAX_DIAG_TOKEN));

        let bad = serde_json::json!({"type": "hello", "data": {"boot": "has space"}});
        assert_eq!(decode(&bad.to_string()), Err(MessageError::BadBoot));
        let none = serde_json::json!({"type": "hello", "data": {}});
        assert_eq!(decode(&none.to_string()), Err(MessageError::BadBoot));
        assert_eq!(decode("{"), Err(MessageError::Malformed));
        assert_eq!(
            decode(&serde_json::json!({"type": "later", "data": {}}).to_string()),
            Ok(Incoming::Other)
        );
    }

    /// What an edge says of its networks, health checks and last update is bounded and named once.
    #[test]
    fn networks_health_and_update_reports_are_bounded() {
        let long = "x".repeat(400);
        let family =
            |f: &str| serde_json::json!({"family": f, "dns_reason": long, "destination_reason": long});
        let network = |id: &str| {
            serde_json::json!({"network": id, "generation": long, "interface": long, "ingress_reason": long,
                "families": [family("ipv4"), family("ipv4"), family("ipv6")]})
        };
        let health = |name: &str, version: &str| serde_json::json!({"name": name, "status": "ok", "version": version, "summary": long});
        let update = |id: &str| {
            serde_json::json!({"result_id": id, "outcome": "failed", "version": long, "stage": long,
                "at": "2026-11-13T10:00:00Z"})
        };
        let decoded = |update: serde_json::Value| {
            let data = serde_json::json!({
                "boot": "b1",
                "unifi_networks": [network("n1"), network("not an id"), network("n1"), network("n2")],
                "external_health": [health("a", "1"), health("", "2"), health("a", "3"), health(&long, &long)],
                "update": update,
            });
            let beat = serde_json::json!({"type": "heartbeat", "data": data}).to_string();
            let Ok(Incoming::Heartbeat(h)) = decode(&beat) else {
                panic!("a heartbeat")
            };
            h
        };
        let h = decoded(update("r1"));
        let networks: Vec<_> = h.unifi_networks.iter().map(|n| n.network.as_str()).collect();
        assert_eq!(networks, ["n1", "n2"]);
        for n in &h.unifi_networks {
            assert_eq!(n.generation.len(), 64);
            assert_eq!(n.interface.as_ref().map(String::len), Some(32));
            assert_eq!(n.ingress_reason.as_ref().map(String::len), Some(256));
            assert_eq!(n.families.len(), 2, "one for each family");
            for f in &n.families {
                let reasons = [&f.dns_reason, &f.destination_reason];
                assert!(reasons.iter().all(|r| r.as_ref().is_some_and(|r| r.len() == 256)));
            }
        }
        let checks: Vec<_> = h
            .external_health
            .iter()
            .map(|e| (e.name.len(), e.version.as_deref()))
            .collect();
        assert_eq!(checks, [(1, Some("1")), (64, Some(&long[..64]))]);
        assert!(
            h.external_health
                .iter()
                .all(|e| e.summary.as_ref().is_some_and(|s| s.len() == 256))
        );
        let u = h.update.expect("a result with an id");
        assert_eq!((u.version.len(), u.stage.map(|s| s.len())), (64, Some(64)));
        for id in ["", &long] {
            assert!(decoded(update(id)).update.is_none());
        }
    }

    #[test]
    fn heartbeat_labels_are_safe() {
        let mut up = serde_json::Map::new();
        for i in 0..MAX_UPSTREAMS + 10 {
            up.insert(format!("u{i}"), serde_json::json!({"queries": 1}));
        }
        up.insert("bad\"label".into(), serde_json::json!({"queries": 1}));
        let reasons: serde_json::Map<String, serde_json::Value> = (0..40)
            .map(|i| (format!("r{i}"), serde_json::json!(1)))
            .chain([("bad reason".to_string(), serde_json::json!(1))])
            .collect();
        up.insert(
            "u0".into(),
            serde_json::json!({"queries": 1, "invalid": reasons, "scrubbed": reasons}),
        );
        let fw_sets: serde_json::Map<String, serde_json::Value> = (0..MAX_FW_SETS + 5)
            .map(|i| (format!("s{i}"), serde_json::json!({"entries": 1, "max": 100})))
            .chain([(
                "bad set".to_string(),
                serde_json::json!({"entries": 1, "max": 100}),
            )])
            .collect();
        let msg = serde_json::json!({"type": "heartbeat", "data": {
            "ts": "2026-11-13T10:00:00Z", "boot": "b1", "up_ms": 5,
            "metrics": {
                "upstream": up,
                "fw_servfail": reasons,
                "latency_us": {"buckets": vec![1u64; 80], "sum": 1, "count": 1}
            },
            "fw": {"sets": fw_sets, "rejects": 1, "mon_rejects": 2}
        }});
        let Incoming::Heartbeat(hb) = decode(&msg.to_string()).unwrap() else {
            panic!()
        };
        assert_eq!(hb.metrics.upstream.len(), MAX_UPSTREAMS);
        assert!(hb.metrics.upstream.keys().all(|k| is_label(k)));
        let fw = hb.fw.as_ref().expect("fw present");
        assert_eq!(fw.sets.len(), MAX_FW_SETS);
        assert!(fw.sets.keys().all(|k| is_label(k)));
        // A routed member's key (#66): the longest legal upstream and group ids.
        let routed = format!("{}@{}", "u".repeat(64), "g".repeat(64));
        assert!(is_label(&routed));
        assert!(!is_label(&format!("{routed}x")));
        assert_eq!(hb.metrics.fw_servfail.len(), MAX_REASONS);
        assert!(hb.metrics.fw_servfail.keys().all(|k| is_label(k)));
        let u0 = &hb.metrics.upstream["u0"];
        for m in [&u0.invalid, &u0.scrubbed] {
            assert_eq!(m.len(), MAX_REASONS);
            assert!(m.keys().all(|k| is_label(k)));
        }
        assert_eq!(
            hb.metrics.latency_us.buckets.len(),
            picket_api::histogram::BUCKETS
        );

        // Hello `lookup_modules` is also bounded and label-filtered.
        let mut mods: Vec<String> = (0..100).map(|i| format!("m{i}")).collect();
        mods.insert(0, "bad module".into());
        mods.insert(1, "x".repeat(200));
        let hello = serde_json::json!({
            "type": "hello",
            "data": {"boot": "7f3a91", "lookup_modules": mods}
        });
        let Incoming::Hello(h) = decode(&hello.to_string()).unwrap() else {
            panic!()
        };
        let got_mods = &h.lookup_modules;
        assert_eq!(got_mods.len(), MAX_LOOKUP_PROVIDERS);
        assert!(got_mods.iter().all(|m| is_label(m)));
    }
}
