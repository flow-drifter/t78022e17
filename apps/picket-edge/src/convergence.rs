//! Convergence on the manifest (edge.md §13, api.md §2, §4; decision record 0131).
//!
//! - The edge fetches its manifest `configs/<fp>.json` with `If-None-Match` on each `changed`,
//!   after every (re)connect and every 60 s. It names the config by id, the secrets envelope by
//!   id, the targets (bundle and verdict-set heads, the release offer) and the requests. Every
//!   object is verified before use: its id is the BLAKE3 of its bytes, which must equal the
//!   `ETag` when core sends one (and the id the manifest names). Core is untrusted (README §2):
//!   an object is bounded in bytes, values and depth before it is parsed, its logging settings
//!   are range-checked, and parse errors never quote its values.
//! - **Requests** (`flush_dns`, `flush_lookups`, `revoked_allows`, `granted_allows`,
//!   `install_now`) are read one by one, so one malformed entry costs only itself, and applied
//!   as soon as a manifest carrying them is fetched, whatever becomes of the config: one that
//!   can't be fetched, parsed or activated holds none back (#154). Ids are compared only for
//!   equality with the last applied one, recorded in `state.json`, reported as `applied`. A
//!   request that failed is retried on every later round, a 304 included; after a restart nothing
//!   is cached, so the first fetch carries no `If-None-Match`.
//! - **Secrets** go on their own ([`Convergence::apply_secrets`]): a new envelope is fetched
//!   (or read from `secrets/`), opened with the edge's key and its values handed to the lookup
//!   clients and the proxy routes (#66), before and apart from any activation, so a rotation never waits on a bundle.
//! - **The config** is fetched by id only when it changed (`config/<id>.json`, as
//!   served) and goes with the targets through the [`crate::hooks::Activator`] until the edge runs what the
//!   manifest names, retried with backoff. `config/<id>.json` is written only when the config
//!   changes; `state.json` then too, and around each attempt on targets the edge doesn't serve
//!   yet, which it marks as under way (#56, [`crate::oom`]).
//! - **Targets the edge didn't live through** (#56): an attempt on them waits after a restart,
//!   runs one step per publication, and after three is refused until core sends others
//!   ([`crate::oom`]); held back before their config is fetched or parsed.
//! - Grants (`granted_allows`, UI need A-26) carry no request id: each is acted on once, and
//!   `applied.grants` says what became of it (`made` or a refusal code) for as long as the
//!   manifest carries it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};

use picket_api::edge_api::keys;
use picket_api::edge_config::{
    ApGuardTarget, EdgeConfig, Flush, GrantedAllow, GuardReleaseOffer, InstallNow, MAX_AP_GUARD_TARGETS,
    ReleaseOffer, RevokedAllows, SecretsRef,
};
use picket_api::logs::event_kind;
use picket_api::reason::Reason;
use picket_api::session::{ActivationFailure, ActivationState, ActivationStatus, Applied};
use picket_api::time::Timestamp;

use crate::assignment::Now;
use crate::core_client::{ClientError, CoreClient, ObjectReply};
use crate::desired::Desired;
use crate::edge::{ActiveState, ConvergenceStatus, Edge};
use crate::fsutil::{self, WriteOpts};
use crate::hooks::{Activation, ActivationTarget, Component};
use crate::logs::fields;
use crate::paths::DataLayout;
use crate::starts;
use crate::state::{KEEP_CONFIGS, State, StoredConfig};
use crate::update::{InstallDecision, decide_install};

/// The bounds of a config, and of the manifest that names it (README §2 Bounded), shared with
/// core, which doesn't publish one past them (`picket_api::edge_limits`, decision record 0130):
/// bytes, JSON values and nesting, checked before anything is parsed.
pub use picket_api::edge_limits::{
    CONFIG_BYTES as MAX_CONFIG, CONFIG_DEPTH as MAX_CONFIG_DEPTH, CONFIG_VALUES as MAX_CONFIG_VALUES,
    check_shape,
};
/// Most `flush_lookups` requests acted on per manifest, and most ids kept in
/// `applied.flush_lookups` (README §2 Bounded).
pub const MAX_FLUSH_LOOKUPS: usize = 256;
/// Longest lookup provider id a flush request may name.
const MAX_PROVIDER_ID: usize = 128;

/// A serde_json error as text that never quotes the input (README §2 Secrets: a malformed
/// secret, or any config value, must not reach the journal or an `activation_failed` reason).
/// serde's messages embed the offending value (`invalid type: string "…", expected a map`), and
/// custom ones may too; this keeps the kind, the position and only what comes from the schema.
pub fn json_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let kind = match e.classify() {
        Category::Io => "unreadable",
        Category::Syntax => "malformed JSON",
        Category::Eof => "truncated JSON",
        Category::Data => "a value of the wrong type or out of range",
    };
    let mut out = format!("{kind} at line {} column {}", e.line(), e.column());
    if e.classify() == Category::Data {
        // Rendered bounded; a message cut short is trusted for nothing.
        let text = crate::diag::cap_to(e, 1024);
        let suffix = format!(" at line {} column {}", e.line(), e.column());
        if let Some(msg) = text.strip_suffix(suffix.as_str()) {
            if msg.starts_with("missing field `") || msg.starts_with("duplicate field `") {
                // Field names come from the schema.
                out.push_str(&format!(" ({msg})"));
            } else if [
                "invalid type: ",
                "invalid value: ",
                "invalid length ",
                "unknown variant ",
            ]
            .iter()
            .any(|p| msg.starts_with(p))
                && let Some((_, expected)) = msg.rsplit_once(", expected ")
            {
                // The schema's part follows the value, so the last ", expected " is the
                // schema's.
                out.push_str(&format!(" (expected {expected})"));
            }
        }
    }
    out
}

/// The bundle and verdict-set heads the edge activates with its configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Targets {
    pub bundles: BTreeMap<String, String>,
    pub verdict_sets: BTreeMap<String, String>,
}

/// A verified manifest, and the config it names once at hand.
#[derive(Clone, Debug)]
pub struct Fetched {
    /// The manifest's id (its BLAKE3 = ETag).
    pub id: String,
    /// The requests it carries, read field by field (edge.md §13: applied even when the rest
    /// doesn't parse or can't run).
    pub requests: Arc<Requests>,
    /// The id of the config it names (`config/<id>.json`).
    pub hash: String,
    /// The secrets envelope it names (`Err`: a reference that doesn't parse).
    pub secrets: Result<Option<SecretsRef>, String>,
    /// Its targets, checked (`Err`: one names a path trick or isn't an id).
    pub targets: Result<Targets, String>,
    /// The config with the targets: `None` until the config is at hand ([`Fetched::with_config`]),
    /// `Err` when it can't run (doesn't parse or validate).
    pub config: Option<Result<Arc<Desired>, String>>,
    /// The config's bytes as core served them (what `config/<id>.json` stores).
    pub canonical: Arc<Vec<u8>>,
    /// The UniFi assignment it leases (#729; `None` when it names none or the reference
    /// doesn't parse: the edge then holds none).
    pub assignment: Option<picket_api::unifi::AssignmentLease>,
}

/// Verifies `bytes` as the object `id` (when known) with `etag`, bounded and shape-checked.
fn verify(bytes: &[u8], id: Option<&str>, etag: Option<&str>, what: &str) -> Result<String> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG {
        return Err(anyhow!("{what} is over {MAX_CONFIG} bytes"));
    }
    let got = picket_api::ids::object_id(bytes);
    if let Some(e) = etag
        && e != got
    {
        return Err(anyhow!(
            "{what}'s ETag {:?} isn't its BLAKE3 {got}",
            crate::diag::truncate(e, 80)
        ));
    }
    if let Some(want) = id
        && want != got
    {
        return Err(anyhow!("{what} isn't the one the manifest names"));
    }
    check_shape(bytes).map_err(|e| anyhow!("{what} refused: {e}"))?;
    Ok(got)
}

enum Delivery {
    Policy(Box<Fetched>),
    UpdateOnly {
        id: String,
        release: Option<ReleaseOffer>,
        revocations: Option<Arc<Requests>>,
    },
}

impl Delivery {
    fn parse(bytes: &[u8], etag: Option<&str>) -> Result<Self> {
        let id = verify(bytes, None, etag, "manifest")?;
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| anyhow!("manifest isn't JSON: {}", json_error(&e)))?;
        if !value.is_object() {
            return Err(anyhow!("manifest isn't a JSON object"));
        }
        if value.get("config").is_some_and(serde_json::Value::is_null) && value.get("release").is_some() {
            let requests = requests_of(&value);
            return Ok(Self::UpdateOnly {
                id,
                release: requests.release,
                // A response without policy can revoke an allow, never grant one.
                revocations: requests.revoked_allows.map(|list| {
                    Arc::new(Requests {
                        revoked_allows: Some(list),
                        ..Default::default()
                    })
                }),
            });
        }
        Ok(Self::Policy(Box::new(Fetched::policy(id, &value)?)))
    }
}

impl Fetched {
    /// Reads a policy manifest. Release-only responses never enter activation.
    pub fn from_bytes(bytes: &[u8], etag: Option<&str>) -> Result<Self> {
        match Delivery::parse(bytes, etag)? {
            Delivery::Policy(policy) => Ok(*policy),
            Delivery::UpdateOnly { .. } => Err(anyhow!("manifest names no config")),
        }
    }

    fn policy(id: String, value: &serde_json::Value) -> Result<Self> {
        use serde::Deserialize;
        let hash = value
            .get("config")
            .and_then(serde_json::Value::as_str)
            .filter(|c| picket_api::ids::is_object_id(c))
            .ok_or_else(|| anyhow!("manifest names no config"))?
            .to_owned();
        let secrets = match value.get("secrets") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => SecretsRef::deserialize(v)
                .map_err(|e| json_error_of(&e))
                .and_then(|r| {
                    if picket_api::ids::is_object_id(&r.id) {
                        Ok(Some(r))
                    } else {
                        Err("the secrets envelope's id isn't an id".to_owned())
                    }
                }),
        };
        let requests = requests_of(value);
        let targets = targets_of(value);
        let assignment = value.get("assignment").and_then(|a| {
            Option::<picket_api::unifi::AssignmentLease>::deserialize(a)
                .ok()
                .flatten()
        });
        Ok(Self {
            id,
            requests: Arc::new(requests),
            hash,
            secrets,
            targets,
            config: None,
            canonical: Arc::new(Vec::new()),
            assignment,
        })
    }

    /// Takes the config's bytes (fetched, or read from `config/<id>.json`): verified against the
    /// id the manifest names, parsed, checked and joined with the targets. `Err` only for bytes
    /// that aren't that config; one that doesn't parse or run is recorded in `config`.
    pub fn with_config(&mut self, bytes: Vec<u8>, etag: Option<&str>) -> Result<()> {
        verify(&bytes, Some(&self.hash), etag, "config")?;
        let policy = serde_json::from_slice::<EdgeConfig>(&bytes)
            .map(Arc::new)
            .map_err(|e| json_error(&e));
        self.config = Some(self.assemble(policy));
        self.canonical = Arc::new(bytes);
        Ok(())
    }

    /// Takes the config of another manifest naming the same one (core sent new targets or
    /// requests): no fetch.
    pub fn same_config_as(&mut self, other: &Fetched) -> bool {
        let Some(Ok(c)) = other.config.as_ref().filter(|_| other.hash == self.hash) else {
            return false;
        };
        self.config = Some(self.assemble(Ok(Arc::clone(&c.policy))));
        self.canonical = Arc::clone(&other.canonical);
        true
    }

    fn assemble(
        &self,
        policy: std::result::Result<Arc<EdgeConfig>, String>,
    ) -> std::result::Result<Arc<Desired>, String> {
        let t = self.targets.clone()?;
        let d = Desired {
            policy: policy?,
            bundles: t.bundles,
            verdict_sets: t.verdict_sets,
        };
        validate(&d)?;
        Ok(effective(d))
    }
}

/// A serde error for a value inside a JSON tree, as text that never quotes it.
fn json_error_of(e: &serde_json::Error) -> String {
    let text = crate::diag::cap_to(e, 1024);
    match text.split_once(", expected ") {
        Some((_, expected)) => format!("a value of the wrong type (expected {expected})"),
        None => "a value of the wrong type".to_owned(),
    }
}

/// The targets a policy manifest names.
fn targets_of(v: &serde_json::Value) -> std::result::Result<Targets, String> {
    use serde::Deserialize;
    let map = |k: &str| -> std::result::Result<BTreeMap<String, String>, String> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(BTreeMap::new()),
            Some(m) => {
                BTreeMap::<String, String>::deserialize(m).map_err(|e| format!("{k}: {}", json_error_of(&e)))
            }
        }
    };
    Ok(Targets {
        bundles: map("bundles")?,
        verdict_sets: map("verdict_sets")?,
    })
}

/// The config the edge runs: without lookup providers and verdict sets no profile attaches
/// `before_answer` ([`crate::dns::runtime::keep_required_providers`], #44).
fn effective(mut c: Desired) -> Arc<Desired> {
    let dropped = crate::dns::runtime::keep_required_providers(&mut c);
    if !dropped.is_empty() {
        tracing::debug!(
            "lookup providers no profile attaches sync, not run: {}",
            crate::diag::truncate(&dropped.join(", "), 256)
        );
    }
    Arc::new(c)
}

/// Checks what the edge will use in paths and comparisons (README §2 Untrusted input: core is
/// untrusted as seen by the edge). Deeper checks of listeners, profiles and upstreams belong to
/// the modules that build them ([`crate::dns::runtime`], [`crate::dns::upstream`]).
pub fn validate(c: &Desired) -> std::result::Result<(), String> {
    let name_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    for (b, head) in &c.bundles {
        if !name_ok(b) || !picket_api::ids::is_object_id(head) {
            return Err(format!(
                "bad bundle head {:?} → {:?}",
                crate::diag::truncate(b, 64),
                crate::diag::truncate(head, 80)
            ));
        }
    }
    for (p, head) in &c.verdict_sets {
        if !name_ok(p) || !picket_api::ids::is_object_id(head) {
            return Err(format!("bad verdict-set head {:?}", crate::diag::truncate(p, 64)));
        }
    }
    for p in c.lookup_providers.keys() {
        if !name_ok(p) {
            return Err(format!(
                "bad lookup provider id {:?}",
                crate::diag::truncate(p, 64)
            ));
        }
    }
    for l in &c.listeners {
        if !name_ok(&l.id) {
            return Err(format!("bad listener id {:?}", crate::diag::truncate(&l.id, 64)));
        }
    }
    if let Some(problem) = crate::logs::logging_problem(&c.logging) {
        return Err(problem);
    }
    Ok(())
}

/// The requests a manifest carries (`requests`), read field by field from the JSON, so a
/// malformed entry costs only itself (edge.md §13).
#[derive(Clone, Debug, Default)]
pub struct Requests {
    pub flush: Flush,
    pub revoked_allows: Option<RevokedAllows>,
    /// Each grant that parses, at most [`picket_api::edge_config::MAX_GRANTED_ALLOWS`].
    pub granted_allows: Vec<GrantedAllow>,
    /// The release offer with `install_now` joined to it, when both parse whole.
    pub release: Option<ReleaseOffer>,
    /// Signed `picket-unifi-guard` release offered by core for AP deployments/updates.
    pub guard_release: Option<GuardReleaseOffer>,
    /// Tested AP-mode UniFi devices that core authorizes AP guard on (`None` when controller
    /// authority is unavailable or snapshot is expired/unverified).
    pub ap_guard_targets: Option<Vec<ApGuardTarget>>,
    /// The lookup providers the config runs, once it is at hand (`applied.flush_lookups` keeps
    /// their ids).
    pub lookup_providers: Vec<String>,
    /// Controller writes and refresh request (#729).
    pub controller: crate::controller::ControllerRequests,
}

pub fn requests_of(v: &serde_json::Value) -> Requests {
    use serde::Deserialize;
    let r = v.get("requests");
    // Each request on its own (api.md §4): one malformed entry costs only itself.
    let dns = r
        .and_then(|f| f.get("flush_dns"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let lookups = r
        .and_then(|f| f.get("flush_lookups"))
        .and_then(serde_json::Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(p, id)| Some((p.clone(), id.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    let revoked_allows = r
        .and_then(|f| f.get("revoked_allows"))
        .and_then(serde_json::Value::as_object)
        .map(|r| RevokedAllows {
            id: r
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            allows: r
                .get("allows")
                .and_then(serde_json::Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                .unwrap_or_default(),
        });
    let granted_allows = r
        .and_then(|f| f.get("granted_allows"))
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .take(picket_api::edge_config::MAX_GRANTED_ALLOWS)
                .filter_map(|g| GrantedAllow::deserialize(g).ok())
                .collect()
        })
        .unwrap_or_default();
    // An install is acted on only when its offer and the request parse whole; the offer is a
    // target, the request a command that names it (decision record 0131).
    let install_now = r
        .and_then(|f| f.get("install_now"))
        .and_then(|i| Option::<InstallNow>::deserialize(i).ok().flatten());
    let release = v
        .get("release")
        .and_then(|r| Option::<ReleaseOffer>::deserialize(r).ok().flatten())
        .map(|mut o| {
            o.install_now = install_now.filter(|i| i.version == o.version && i.blake3 == o.blake3);
            o
        });
    let guard_release = v
        .get("guard_release")
        .and_then(|g| Option::<GuardReleaseOffer>::deserialize(g).ok().flatten());
    let ap_guard_targets = r
        .and_then(|f| f.get("ap_guard_targets"))
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_AP_GUARD_TARGETS)
                .filter_map(|t| ApGuardTarget::deserialize(t).ok())
                .collect()
        });
    // Controller writes one by one, like grants: a malformed one costs only itself.
    let controller = crate::controller::ControllerRequests {
        writes: r
            .and_then(|f| f.get("controller_writes"))
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .take(picket_api::unifi::MAX_CONTROLLER_WRITES)
                    .filter_map(|w| picket_api::unifi::ControllerWrite::deserialize(w).ok())
                    .collect()
            })
            .unwrap_or_default(),
        refresh: r
            .and_then(|f| f.get("controller_refresh"))
            .and_then(serde_json::Value::as_str)
            .filter(|id| picket_api::unifi::is_object_id(id))
            .map(str::to_owned),
        // Missing or malformed: no right to write.
        authority: r
            .and_then(|f| f.get("controller_authority"))
            .and_then(|a| picket_api::unifi::ControllerAuthority::deserialize(a).ok()),
        nat: Vec::new(),
        nat_rules: Vec::new(),
    };
    // NAT intents and rules are desired state; one that doesn't parse is left out. Nothing is
    // removed for its absence: core asks for each removal by marker.
    let mut controller = controller;
    let list = |k: &str| {
        r.and_then(|f| f.get(k))
            .and_then(serde_json::Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    };
    for i in list("controller_nat")
        .iter()
        .take(picket_api::unifi_nat::MAX_NAT_INTENTS)
    {
        if let Ok(n) = picket_api::unifi_nat::NatIntent::deserialize(i)
            && picket_api::unifi::is_object_id(&n.key)
            && !n.generation.is_empty()
            && picket_api::unifi::is_object_id(&n.network)
        {
            controller.nat.push(n);
        }
    }
    for i in list("controller_nat_rules")
        .iter()
        .take(picket_api::unifi_nat::MAX_NAT_RULES)
    {
        if let Ok(n) = picket_api::unifi_nat::NatRule::deserialize(i)
            && picket_api::unifi_nat::is_marker(&n.marker)
            && picket_api::unifi::is_object_id(&n.network)
            && n.rule_id.as_deref().is_none_or(picket_api::unifi::is_object_id)
        {
            controller.nat_rules.push(n);
        }
    }
    Requests {
        flush: Flush { dns, lookups },
        revoked_allows,
        granted_allows,
        release,
        guard_release,
        ap_guard_targets,
        lookup_providers: Vec::new(),
        controller,
    }
}

/// Keeps `applied.flush_lookups` bounded: providers the manifest no longer names (requested, or
/// run by its config) lose their entry, and at most [`MAX_FLUSH_LOOKUPS`] stay.
pub fn prune_flush_lookups(applied: &mut std::collections::BTreeMap<String, String>, req: &Requests) {
    applied.retain(|p, _| req.flush.lookups.contains_key(p) || req.lookup_providers.contains(p));
    while applied.len() > MAX_FLUSH_LOOKUPS {
        let Some(k) = applied.keys().next_back().cloned() else {
            break;
        };
        applied.remove(&k);
    }
}

/// Writes `config/<id>.json`, the config's bytes as core served them, if it isn't there. 0600:
/// it holds no secret value (those travel sealed, apart), but it is the edge's own.
/// Note: `picket-unifi-guard` reads `state.json` (`configs[0].hash`) and `config/<hash>.json`
/// (`core_ui`) to auto-discover Picket Core's Web UI URL on UniFi gateways.
pub fn store_config_file(layout: &DataLayout, hash: &str, canonical: &[u8]) -> Result<()> {
    let dir = layout.config_dir();
    fsutil::create_dir_all_mode(&dir, 0o700)?;
    let path = dir.join(format!("{hash}.json"));
    if let Ok(b) = fsutil::read_nofollow_bounded(&path, MAX_CONFIG)
        && picket_api::ids::object_id(&b) == hash
    {
        // A previous write may have renamed this file but failed to sync
        // its directory. Finish that step before recording it in state.json.
        fsutil::fsync_dir(&dir)?;
        return Ok(());
    }
    fsutil::atomic_write(&path, canonical, WriteOpts::mode(0o600))?;
    Ok(())
}

/// Deletes `config/*.json` files `state.json` no longer lists (edge.md §2).
pub fn delete_unreferenced_configs(layout: &DataLayout, state: &State) {
    let Ok(rd) = std::fs::read_dir(layout.config_dir()) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(hash) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        if !state.configs.iter().any(|c| c.hash == hash) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Reads the stored config `sc`: its bytes are the ones its id names (BLAKE3) and parse.
fn read_stored(layout: &DataLayout, sc: &StoredConfig) -> std::io::Result<EdgeConfig> {
    use std::io::{Error, ErrorKind::InvalidData};
    let bytes =
        fsutil::read_nofollow_bounded(&layout.config_dir().join(format!("{}.json", sc.hash)), MAX_CONFIG)?;
    if picket_api::ids::object_id(&bytes) != sc.hash {
        return Err(Error::new(InvalidData, "it fails its BLAKE3 check"));
    }
    check_shape(&bytes).map_err(|e| Error::new(InvalidData, e.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::new(InvalidData, format!("it doesn't parse: {}", json_error(&e))))
}

/// The stored config, if there is one, without targets (`active.json` keeps the heads it ran with).
/// One that is missing, damaged or can't be read is an error. Another one is never run in its
/// place: the edge would refuse every client under it, and give the firewall helper rules the
/// newest config replaced (decision record 0340).
pub fn load_stored(
    layout: &DataLayout,
    state: &State,
) -> std::io::Result<Option<(StoredConfig, Arc<Desired>)>> {
    let Some(sc) = state.configs.first() else {
        return Ok(None);
    };
    let c = read_stored(layout, sc)?;
    Ok(Some((sc.clone(), effective(Desired::from_policy(c)))))
}

/// Records the config id as the stored one.
/// Note: `picket-unifi-guard` relies on `configs[0].hash` naming the newest `config/<hash>.json`.
pub(crate) fn push_config(s: &mut State, hash: &str) {
    s.configs.retain(|c| c.hash != hash);
    s.configs.insert(
        0,
        StoredConfig {
            hash: hash.to_owned(),
        },
    );
    s.configs.truncate(KEEP_CONFIGS);
}

/// Stand-ins for the installed activator and request handler.
#[cfg(feature = "testkit")]
mod stand_ins {
    use std::sync::Arc;

    use anyhow::Result;
    use async_trait::async_trait;

    use picket_api::edge_config::RevokedAllows;
    use picket_api::logs::Versions;

    use crate::edge::{ActiveState, Edge};
    use crate::hooks::{Activation, ActivationTarget, Activator, Component, RequestHandler};

    /// A minimal activator for tests (`service::start` installs `bundles::EdgeActivator`): config-only
    /// objects go live at once with a new `versions` block; the logging settings reach the shipper.
    pub struct ConfigActivator;

    #[async_trait]
    impl Activator for ConfigActivator {
        async fn activate(&self, edge: &Edge, t: &ActivationTarget) -> Activation {
            if !t.config.bundles.is_empty() || !t.config.verdict_sets.is_empty() {
                // A config goes live only once every bundle and verdict set it names is active.
                return Activation::Retry {
                    at: Box::new(Component::config()),
                    stage: "load".into(),
                    reason: "this activator doesn't activate bundles or verdict sets".into(),
                };
            }
            let versions = Versions {
                config: picket_api::ids::short_id(&t.config_version).to_owned(),
                ..Default::default()
            };
            let prev = edge.active();
            let assignment = crate::assignment::commit_for_activation(edge, t, &prev).await;
            edge.publish_active(Arc::new(ActiveState {
                object_id: Some(t.object_id.clone()),
                config_version: Some(t.config_version.clone()),
                config_hash: Some(t.config_hash.clone()),
                config: Some(Arc::clone(&t.config)),
                versions: Some(Arc::new(versions)),
                bundles: Arc::clone(&prev.bundles),
                dns: prev.dns.clone(),
                services: Arc::clone(&prev.services),
                attempt_id: None,
                undoable: false,
                publication_id: Some(edge.next_publication_id()),
                assignment: Some(assignment),
            }));
            edge.log_control.set_config(t.config.logging);
            Activation::Active
        }
    }

    /// A request handler for tests, without the DNS data path: flushes succeed at once (nothing is
    /// cached); revocations end the allows `allows.json` holds (and their firewall entries).
    pub struct DefaultRequests;

    #[async_trait]
    impl RequestHandler for DefaultRequests {
        async fn flush_dns(&self, _edge: &Edge) -> Result<()> {
            Ok(())
        }
        async fn flush_lookups(&self, _edge: &Edge, _provider: &str) -> Result<()> {
            Ok(())
        }
        async fn flush_all_lookups(&self, _edge: &Edge) -> Result<()> {
            Ok(())
        }
        async fn revoke_allows(&self, edge: &Edge, list: &RevokedAllows) -> Result<()> {
            // IP allows' set entries follow at once (edge.md §12).
            let b = Arc::clone(&edge.bypass);
            b.revoke(edge, &list.allows, "core").await.map(|_| ())
        }
    }
}
#[cfg(feature = "testkit")]
pub use stand_ins::{ConfigActivator, DefaultRequests};

/// Timing of the convergence loop; tests shorten it.
#[derive(Clone, Copy, Debug)]
pub struct Timings {
    pub every: Duration,
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// The wait, per attempt the edge didn't live through, before the next attempt on the same
    /// targets after a restart (#56, [`crate::oom`]).
    pub killed_wait: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            every: Duration::from_secs(60),
            retry_min: Duration::from_secs(1),
            retry_max: Duration::from_secs(300),
            killed_wait: Duration::from_secs(300),
        }
    }
}

/// The config the edge runs and would run after a restart (before one runs, the stored one): its id,
/// and the secrets it names. `None` when that can't be told, or when the two differ.
async fn running_secrets(edge: &Edge) -> Option<(Option<String>, BTreeSet<String>)> {
    if edge.bundles.has_pending_revert() {
        return None;
    }
    let (active, state) = (edge.active(), edge.state.get());
    let stored = state.configs.first().map(|c| c.hash.clone());
    if let (Some(hash), Some(c)) = (&active.config_hash, &active.config) {
        let same = stored.is_none_or(|s| s == *hash);
        return same.then(|| (Some(hash.clone()), c.policy.secret_names()));
    }
    // Reading it is what may have crashed the starts before (decision record 0340).
    if edge.closed {
        return None;
    }
    let layout = edge.layout.clone();
    let stored = tokio::task::spawn_blocking(move || load_stored(&layout, &state)).await;
    Some(match stored.ok()?.ok()? {
        Some((sc, c)) => (Some(sc.hash), c.policy.secret_names()),
        None => (None, BTreeSet::new()),
    })
}

/// Hands `held`'s values to what uses them, unless they are from the disk and core's are in use. Returns
/// whether it did.
fn use_secrets(edge: &Edge, held: crate::secrets::Held, from_core: bool) -> bool {
    let mut cores = edge
        .secrets
        .from_core
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *cores && !from_core {
        return false;
    }
    *cores = from_core;
    edge.dns.lookups.set_secrets(Arc::clone(&held.values));
    edge.dns.pool.routes.set_secrets(Arc::clone(&held.values));
    edge.secrets.install(held);
    true
}

/// Opens the stored envelopes `state.json` names, at start, so a start without core runs its
/// config with the values it had (decision record 0131). If the newest one can't open (a lost key),
/// `secrets_unavailable` is held.
pub async fn secrets_from_disk(edge: &Edge) {
    let stored = edge.state.get().secrets.clone();
    let mut opened = Vec::new();
    let mut unopened = false;
    for (i, envelope) in stored.iter().enumerate() {
        let id = &envelope.id;
        let layout = edge.layout.clone();
        let id2 = id.clone();
        let bytes = tokio::task::spawn_blocking(move || crate::secrets::load(&layout, &id2))
            .await
            .ok()
            .flatten();
        let held = match bytes.map(|b| edge.secrets.open(id, &b, None)) {
            Some(Ok(held)) => Some(held.as_stored(envelope.names.as_ref())),
            Some(Err(e)) => {
                tracing::warn!(
                    "the stored secrets envelope {} can't be opened: {}",
                    picket_api::ids::short_id(id),
                    crate::diag::cap_chain(&e)
                );
                unopened |= i == 0;
                None
            }
            None => {
                tracing::warn!(
                    "the stored secrets envelope {} is gone",
                    picket_api::ids::short_id(id)
                );
                None
            }
        };
        opened.push(held);
    }
    if opened.iter().any(Option::is_some) {
        let names = running_secrets(edge).await.map(|(_, names)| names);
        // From the oldest on, so that each name keeps its newest value.
        let held = opened.into_iter().rev().map(Option::unwrap_or_default);
        let held = held.reduce(|older, newer| newer.keeping(&older, names.as_ref()));
        if !use_secrets(edge, held.unwrap_or_default(), false) {
            return;
        }
    }
    if unopened && edge.secrets.reason().is_none() {
        edge.secrets.unavailable(crate::secrets::reason::UNOPENED);
    }
}

/// How long an ordinary start from disk waits for the SSD's first check and the first interface
/// read. Both finish well under a second on a healthy host, and DNS and the core session wait
/// with them.
const FIRST_SSD_CHECK: Duration = Duration::from_secs(2);

/// Runs the stored config and returns the running config's id. One that can't run leaves the edge
/// without any: it answers no DNS and the bundle follower tries again every few seconds.
/// Startup, the bundle follower and core can race to activate the first config.
pub async fn start_from_disk(edge: &Edge) -> Option<String> {
    // Neither a config nor its secrets are read.
    if edge.closed {
        starts::closed(edge).await;
        return None;
    }
    run_stored(edge).await
}

async fn run_stored(edge: &Edge) -> Option<String> {
    // An ordinary boot can load SSD files later through the follower. A trial
    // has only one offline load before deciding whether it can safely bind DNS.
    let limit = if edge.bundles.in_trial() && !edge.state.get().configs.is_empty() {
        picket_edge_update::update::READY_WAIT
    } else {
        FIRST_SSD_CHECK
    };
    let deadline = tokio::time::Instant::now() + limit;
    let (_, have_interfaces) = tokio::join!(
        edge.storage.first_check(limit),
        edge.dns.interfaces.first_read(limit),
    );
    if !have_interfaces {
        let active = edge.active();
        if active.config.is_some() {
            return active.config_hash.clone();
        }
        starts::cannot_run(edge, &"the network interfaces can't be read".into(), false).await;
        return None;
    }
    secrets_from_disk(edge).await;
    let layout = edge.layout.clone();
    let state = edge.state.get();
    let stored = tokio::task::spawn_blocking(move || load_stored(&layout, &state))
        .await
        .ok()?;
    let (sc, cfg) = match stored {
        Ok(stored) => stored?,
        Err(e) => {
            use std::io::ErrorKind::{InvalidData, NotFound};
            // Another error may pass.
            let for_good = matches!(e.kind(), NotFound | InvalidData);
            starts::cannot_run(
                edge,
                &format!("reading it: {}", crate::diag::cap(e)).into(),
                for_good,
            )
            .await;
            return None;
        }
    };
    loop {
        let target = ActivationTarget {
            object_id: sc.hash.clone(),
            config_version: sc.hash.clone(),
            config_hash: sc.hash.clone(),
            config: Arc::clone(&cfg),
            config_changed: true,
            from_disk: true,
            attempt_id: None,
            cautious: false,
            canonical: None,
            assignment: None,
        };
        let outcome = edge.hooks.activator().activate(edge, &target).await;
        let for_good = matches!(outcome, Activation::Failed { .. });
        let (Activation::Retry { reason, .. } | Activation::Failed { reason, .. }) = outcome else {
            if runs_older_lists(edge, &sc.hash) {
                tracing::warn!(
                    "started with an older configuration or older filter lists than core named last: until core is reached, an allow \
                     that was removed since may work again"
                );
            }
            return Some(sc.hash);
        };
        // Refused because a config already runs: nothing is wrong with this one, and there is
        // nothing left to start.
        let active = edge.active();
        if active.config.is_some() {
            return active.config_hash.clone();
        }
        if !for_good && !edge.dns.interfaces.has_fresh_complete_local_table() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !remaining.is_zero() && edge.dns.interfaces.first_read(remaining).await {
                continue;
            }
        }
        starts::cannot_run(edge, &reason, for_good).await;
        return None;
    }
}

/// Config `hash` with the list versions `bundles`.
fn lists_key(hash: &str, bundles: &BTreeMap<String, String>) -> String {
    crate::oom::target_key(hash, bundles, &BTreeMap::new())
}

/// Whether the stored config `hash` or its lists aren't those core named last: they didn't go live or
/// couldn't be saved.
pub fn runs_older_lists(edge: &Edge, hash: &str) -> bool {
    let record = edge.bundles.record();
    let ran = record.maps_for(hash).map(|m| lists_key(hash, &m.bundles));
    let wanted = edge.state.get().wanted.clone();
    ran.is_some() && wanted.is_some() && ran != wanted
}

/// When what began at `from` began by the clock as it is now. It stays as it was `told` before, unless the clock
/// was set since.
pub(crate) fn began(from: Instant, told: Option<Timestamp>) -> Timestamp {
    let now = Timestamp::now();
    let at = now.checked_sub(from.elapsed()).unwrap_or(now);
    let second = jiff::SignedDuration::from_secs(1);
    told.filter(|t| at.duration_since(*t).abs() < second)
        .unwrap_or(at)
}

/// The time `wait` after `now`, if it can be told.
fn after(now: Timestamp, wait: Duration) -> Option<Timestamp> {
    let wait = jiff::SignedDuration::try_from(wait).ok()?;
    now.checked_add(wait).ok()
}

/// What [`Convergence::stage_assignment`] has for an activation.
#[derive(Default)]
struct Staging<'a> {
    staged: Option<crate::assignment::Staged>,
    /// Why there is none, though the manifest names one.
    unstaged: Option<anyhow::Error>,
    /// An update waits meanwhile, as the edge has no pair to start it with.
    transition: Option<crate::assignment::TransitionGuard<'a>>,
}

/// The convergence loop.
pub struct Convergence {
    edge: Arc<Edge>,
    client: Arc<CoreClient>,
    timings: Timings,
    latest: Option<Fetched>,
    /// The lease the last manifest named, also once a release-only reply superseded that.
    offered: Option<picket_api::unifi::AssignmentLease>,
    /// A withdrawal can revoke temporary allows without replacing the policy.
    /// Keep the list for retry on a later round, including a 304.
    held_revocations: Option<Arc<Requests>>,
    /// The active config's exact bytes until both its file and state entry are durable.
    pending_write: Option<(String, Arc<Vec<u8>>)>,
    /// The disk lags the secrets in use: `state.json`, or the envelopes here, which came and aren't
    /// stored yet, by id.
    unstored_secrets: Option<BTreeMap<String, Vec<u8>>>,
    /// The files only the config stored before needed are still to go.
    clean_up: bool,
    /// The object whose contents fully run.
    converged: Option<String>,
    /// An object that can't be built: not retried until core sends another, or has a file it
    /// `lost` again.
    failed: Option<String>,
    /// The file core answered 404 for that `failed` needs: (the object, the file's key). Core is
    /// asked for it at `retry_at`, and the object attempted again once it is there.
    lost: Option<(String, String)>,
    last_failure: Option<(Option<String>, String, String, Reason)>,
    retry_at: Option<Instant>,
    backoff: Duration,
    fetch_backoff: Duration,
    /// The last fetch reached core, so what `latest` asks for still stands.
    current: bool,
    next_fetch: Instant,
    forbidden_logged: bool,
    /// `have.activation` (#119): changed only here, never by a fetch that brings nothing new.
    status: ActivationStatus,
    /// Core's newest object was refused at fetch: `latest` is an older one, and its being
    /// converged says nothing about the target.
    rejected: bool,
    /// The targets of a killed attempt this run waits on, and until when (#56).
    killed_until: Option<(String, Instant)>,
    /// The hold last reported for killed attempts (targets, kills, refused): another object
    /// with the same targets reports nothing new (#56).
    killed_reported: Option<(String, u32, bool)>,
    /// The attempt count the next [`Self::note_failure`] reports in place of its own: kills
    /// counted across restarts (#56).
    attempts_override: Option<u32>,
    /// When the failure in `status` began. The wall clock may be set meanwhile.
    failing_from: Option<Instant>,
    /// Since when, and how many times, no replacement for the UniFi assignment could be taken.
    assignment_failing: Option<(Instant, u32)>,
}

impl Convergence {
    pub fn new(edge: Arc<Edge>, client: Arc<CoreClient>, timings: Timings) -> Self {
        // Nothing is known of core's object before the first fetch.
        let status = ActivationStatus {
            state: ActivationState::Activating,
            since: Timestamp::now(),
            ..Default::default()
        };
        let mut st = ConvergenceStatus::clone(&edge.convergence.load());
        st.fetched = None;
        st.release_receipt = None;
        st.release = None;
        st.activation = Some(status.clone());
        edge.convergence.store(Arc::new(st));
        Self {
            edge,
            client,
            timings,
            latest: None,
            offered: None,
            held_revocations: None,
            pending_write: None,
            unstored_secrets: None,
            clean_up: false,
            converged: None,
            failed: None,
            lost: None,
            last_failure: None,
            retry_at: None,
            backoff: timings.retry_min,
            fetch_backoff: timings.retry_min,
            current: false,
            next_fetch: Instant::now(),
            forbidden_logged: false,
            status,
            rejected: false,
            killed_until: None,
            killed_reported: None,
            attempts_override: None,
            failing_from: None,
            assignment_failing: None,
        }
    }

    fn publish_status(&self) {
        let mut st = ConvergenceStatus::clone(&self.edge.convergence.load());
        st.activation = Some(self.status.clone());
        st.failing_from = self.failing_from;
        self.edge.convergence.store(Arc::new(st));
    }

    /// `target` is in `state` now. `since` moves only when one of them changed.
    fn set_state(&mut self, target: Option<&str>, state: ActivationState) {
        if self.status.target.as_deref() != target || self.status.state != state {
            self.status.since = Timestamp::now();
        }
        self.status.target = target.map(str::to_owned);
        self.status.state = state;
    }

    /// Records a failed attempt on `at`. The failure's age and count carry over from the last
    /// one while the same component at the same head keeps failing, whatever the object: its id
    /// changes with every flush request or release offer, and a bundle stuck across them is
    /// still the same stuck bundle.
    fn note_failure(
        &mut self,
        target: Option<&str>,
        at: Component,
        stage: &str,
        reason: &Reason,
        retry_in: Option<Duration>,
    ) {
        let (now, from) = (Timestamp::now(), Instant::now());
        if at.kind != "assignment" {
            self.assignment_failing = None;
        }
        let (from, attempts) = match &self.status.failure {
            // Whichever assignment it is: a new one may come with every change in UniFi.
            _ if at.kind == "assignment" => {
                let (from, n) = self.assignment_failing.unwrap_or((from, 0));
                self.assignment_failing = Some((from, n.saturating_add(1)));
                (from, n.saturating_add(1))
            }
            Some(f) if f.component == at.kind && f.id == at.id && f.head == at.head => {
                (self.failing_from.unwrap_or(from), f.attempts.saturating_add(1))
            }
            _ => (from, 1),
        };
        let told = self.status.failure.as_ref().map(|f| f.since);
        let since = began(from, told.filter(|_| self.failing_from == Some(from)));
        self.failing_from = Some(from);
        let attempts = self.attempts_override.take().unwrap_or(attempts);
        self.status.failure = Some(ActivationFailure {
            component: at.kind.to_owned(),
            id: at.id,
            head: at.head,
            part: at.part,
            stage: stage.to_owned(),
            reason: crate::diag::cap_reason(reason),
            attempts,
            since,
            at: now,
            retry_at: retry_in.and_then(|d| after(now, d)),
        });
        let state = if retry_in.is_some() {
            ActivationState::Retrying
        } else {
            ActivationState::Blocked
        };
        self.set_state(target, state);
        self.status.steps = None;
        self.publish_status();
    }

    pub async fn run(mut self) -> Result<()> {
        // A mark this process left is a convergence task's that ended mid-attempt (a panic; the
        // supervisor restarted this one): the start consumed any earlier run's already, and the
        // edge lives, so nothing killed it (#56).
        if self.edge.state.get().attempt.is_some()
            && let Err(e) = self.edge.state.update_async(|s| s.attempt = None).await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
        loop {
            let wake = self.retry_at.map_or(self.next_fetch, |r| r.min(self.next_fetch));
            tokio::select! {
                _ = self.edge.fetch_now.notified() => { self.next_fetch = Instant::now(); }
                _ = tokio::time::sleep_until(wake.into()) => {}
            }
            self.round().await;
        }
    }

    /// One round: fetch if due, then apply requests and converge on the latest object.
    pub async fn round(&mut self) {
        if Instant::now() >= self.next_fetch {
            let fetched = self.fetch().await;
            self.current = fetched.is_ok();
            match fetched {
                Ok(()) => {
                    self.fetch_backoff = self.timings.retry_min;
                    self.next_fetch = Instant::now() + self.timings.every;
                }
                Err(e) => {
                    self.set_error(Some(e.to_string()));
                    self.next_fetch = Instant::now() + self.fetch_backoff;
                    self.fetch_backoff = (self.fetch_backoff * 2).min(self.timings.every);
                }
            }
        }
        self.ensure_persisted().await;
        crate::assignment::end_again(&self.edge).await;
        self.store_secrets().await;
        if self.latest.is_none()
            && let Some(lease) = &self.offered
        {
            crate::assignment::store_again(&self.edge, lease).await;
        }
        if self.latest.is_none() && self.retry_at.is_none_or(|t| Instant::now() >= t) {
            self.resume_revert().await;
        }
        let current = self.edge.convergence.load_full();
        if let Some(offer) = current.release.as_ref()
            && let Err(e) = self.apply_release(offer).await
        {
            tracing::warn!("applying release offer: {}", crate::diag::cap_chain(&e));
        }
        let Some(f) = self.latest.clone() else {
            // Requests run even without a manifest (held revocations).
            if let Err(e) = self.apply_requests().await {
                tracing::warn!("applying requests: {}", crate::diag::cap_chain(&e));
            }
            // A release-only reply superseded the last manifest: no write under its grant.
            self.edge.controller.withdraw();
            self.edge.ap_guard.withdraw();
            return;
        };
        self.offered.clone_from(&f.assignment);
        self.apply_secrets(&f).await;
        self.edge.controller.set_requests(f.requests.controller.clone());
        self.edge.ap_guard.set_desired(crate::ap_guard::ApGuardDesired {
            guard_release: f.requests.guard_release.clone(),
            targets: f.requests.ap_guard_targets.clone(),
        });
        // Apply the assignment before requests and the config attempt so a renewed lease
        // arriving with a granted allow is already in place while requests (revocations,
        // flushes) still run before config activation (#154).
        // It is tried again, and reported, after the config.
        self.apply_assignment(&f).await.ok();
        if let Err(e) = self.apply_requests().await {
            tracing::warn!("applying requests: {}", crate::diag::cap_chain(&e));
        }
        let assign_before = self.edge.assignment.held();
        let config_before = self.edge.active().config_version.clone();
        let unstaged = self.converge_config(&f).await;
        // The values only the replaced config named go with it.
        if !self.edge.secrets.held().kept.is_empty() {
            self.apply_secrets(&f).await;
        }
        // After the activation attempt: the assignment is checked against the config that runs
        // now, whatever became of the one at hand. Skip an immediate duplicate fetch in the same
        // round if pre-staging already failed; the next round retries it.
        if let Some(e) = unstaged {
            self.edge.assignment.changed.notify_one();
            self.note_assignment(&f, Err(e));
        } else if let Some(f) = self.latest.clone() {
            let applied = self.apply_assignment(&f).await;
            self.note_assignment(&f, applied);
            let assign_after = self.edge.assignment.held();
            let assign_changed = match (&assign_before, &assign_after) {
                (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                (None, Some(_)) => true,
                _ => false,
            };
            let config_changed = self.edge.active().config_version != config_before;
            if (assign_changed || config_changed)
                && let Err(e) = self.apply_open_grants().await
            {
                tracing::warn!("applying granted allows: {}", crate::diag::cap_chain(&e));
            }
        }
    }

    /// Reports a replacement for the UniFi assignment that can't be taken as a failed activation, and its end.
    /// Every round tries again.
    fn note_assignment(&mut self, f: &Fetched, applied: Result<()>) {
        let named = f.assignment.as_ref().map(|l| l.id.as_str());
        let of_assignment = |x: &ActivationFailure| x.component == "assignment";
        let held = self.edge.assignment.held();
        let runs = self.edge.active().config_version.as_deref() == Some(f.hash.as_str());
        // One in use that can't be saved, or whose lease is newer than core's, is no failure to take it.
        if named.is_none() || held.as_ref().map(|h| h.lease.id.as_str()) == named {
            self.assignment_failing = None;
            if runs && self.status.failure.as_ref().is_some_and(of_assignment) {
                self.status.failure = None;
                self.set_state(Some(&f.id), ActivationState::Applied);
                self.publish_status();
            }
            return;
        }
        // While its config doesn't run, what that failed on is reported.
        if let Err(e) = applied
            && runs
            && !self.rejected
            && self.status.failure.as_ref().is_none_or(of_assignment)
        {
            let at = Component::assignment(named.unwrap_or_default());
            let wait = self.next_fetch.saturating_duration_since(Instant::now());
            self.note_failure(
                Some(&f.id),
                at,
                "fetch",
                &crate::diag::cap_chain(&e).into(),
                Some(wait),
            );
        }
    }

    /// The config at hand, when an attempt is due. Returns why a UniFi assignment for the config that now
    /// runs couldn't be fetched with it.
    async fn converge_config(&mut self, f: &Fetched) -> Option<anyhow::Error> {
        if self.retry_at.is_none_or(|t| Instant::now() >= t) {
            if self.still_lost(f).await {
                return None;
            }
            // Targets the edge didn't live through are held back before their config is even
            // fetched or parsed (#56).
            if self.hold_if_killed(f).await {
                return None;
            }
            // An attempt is marked under way from before its config is fetched and parsed (a
            // parse can be what runs out of memory) until its status is out (#56).
            let mark = self.attempts(f).then(|| self.targets_key(f)).flatten();
            let wanted = f.targets.as_ref().ok().map(|t| lists_key(&f.hash, &t.bundles));
            if let Some(key) = &mark {
                let served = self.serves(f);
                crate::oom::begin(
                    &self.edge,
                    crate::oom::AttemptMark::now(key, &f.id, &f.hash, served),
                    wanted,
                )
                .await;
            } else if wanted.is_some() && self.edge.state.get().wanted != wanted {
                // Core went back to what runs.
                if let Err(e) = self.edge.state.update_async(|s| s.wanted = wanted).await {
                    tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                }
            }
            let (done, unstaged) = self.fetch_and_converge(f).await;
            if let Some(key) = &mark {
                crate::oom::end(&self.edge, key, done).await;
            }
            return unstaged;
        }
        None
    }

    /// A release-only response withdraws the failed target. Finish undoing
    /// any partial publication without activating that target again.
    async fn resume_revert(&mut self) {
        self.retry_at = None;
        if !self.edge.bundles.has_pending_revert() {
            return;
        }
        if !self.edge.bundles.resume_revert(&self.edge).await {
            self.retry_at = Some(Instant::now() + self.next_backoff());
            return;
        }
        self.backoff = self.timings.retry_min;
        self.status.failure = None;
        self.status.steps = None;
        let active = self.edge.active().object_id.clone();
        self.set_state(active.as_deref(), ActivationState::Applied);
        self.publish_status();
    }

    /// The config at hand (fetched when it isn't), then [`Self::converge`]. Returns
    /// whether it runs, and why its UniFi assignment doesn't.
    async fn fetch_and_converge(&mut self, f: &Fetched) -> (bool, Option<anyhow::Error>) {
        if f.config.is_none()
            && let Err(e) = self.fetch_config().await
        {
            let reason = crate::diag::cap_chain(&e);
            self.fail(f, None, Component::config(), "fetch", &reason.into(), false);
            return (false, None);
        }
        let Some(f) = self.latest.clone() else {
            return (false, None);
        };
        self.converge(&f).await
    }

    /// Whether [`Self::converge`] makes an attempt on `f`: not when it runs already or was
    /// refused for good (as `converge` decides).
    fn attempts(&self, f: &Fetched) -> bool {
        let converged =
            self.converged.as_deref() == Some(f.id.as_str()) && !self.edge.bundles.has_pending_revert();
        let refused = self.failed.as_deref() == Some(f.id.as_str())
            && (self.rejected
                || (self.status.target.as_deref() == Some(f.id.as_str())
                    && self.status.state == ActivationState::Blocked));
        !converged && !refused
    }

    /// `f`'s targets as the manifest names them ([`crate::oom::target_key`]): what killed
    /// attempts are counted and held by.
    fn targets_key(&self, f: &Fetched) -> Option<String> {
        let t = f.targets.as_ref().ok()?;
        Some(crate::oom::target_key(&f.hash, &t.bundles, &t.verdict_sets))
    }

    /// Gets the config the latest manifest names: from `config/<id>.json` when the edge holds it
    /// (core went back to it), else from core by id.
    async fn fetch_config(&mut self) -> Result<()> {
        let Some(id) = self.latest.as_ref().map(|f| f.hash.clone()) else {
            return Ok(());
        };
        let layout = self.edge.layout.clone();
        let id2 = id.clone();
        let stored = tokio::task::spawn_blocking(move || {
            fsutil::read_nofollow_bounded(&layout.config_dir().join(format!("{id2}.json")), MAX_CONFIG).ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(b) = stored
            && let Some(f) = self.latest.as_mut()
            && f.with_config(b, None).is_ok()
        {
            return Ok(());
        }
        let key = keys::config_version(&self.edge.identity.fp_path(), &id);
        let reply = self
            .client
            .get_object(&key, None, MAX_CONFIG)
            .await
            .map_err(|e| anyhow!("fetching config {}: {e}", picket_api::ids::short_id(&id)))?;
        let ObjectReply::Body { bytes, etag } = reply else {
            return Err(anyhow!("core answered 304 to a fetch without If-None-Match"));
        };
        match self.latest.as_mut() {
            Some(f) if f.hash == id => f.with_config(bytes.to_vec(), etag.as_deref()),
            _ => Ok(()),
        }
    }

    /// The secrets channel (decision record 0131): puts the values of the envelope the manifest
    /// names in use, apart from the config's activation. Fetched (or read from `secrets/`),
    /// verified and opened in memory; one that can't be fetched or opened leaves the values in
    /// use as they are and holds `secrets_unavailable`, retried every round.
    pub async fn apply_secrets(&mut self, f: &Fetched) {
        use crate::secrets::reason;
        let edge = Arc::clone(&self.edge);
        let s = &edge.secrets;
        let wanted = match &f.secrets {
            Ok(w) => w.clone(),
            Err(why) => {
                tracing::warn!("the manifest's secrets reference doesn't parse: {why}");
                s.unavailable(reason::UNOPENED);
                return;
            }
        };
        let Some(wanted) = wanted else {
            // The config needs no secret (or core can't seal for this edge yet): none in use but
            // those the config still running needs, and none unavailable, whatever is held now. An
            // envelope that failed to open, or one a restart would open again from `state.json`, no
            // longer matters, so the condition ends and the next start doesn't reopen it.
            self.take_secrets(f, crate::secrets::Held::default()).await;
            s.set_in_progress(None);
            return;
        };
        let held = s.held();
        if held.envelope.as_deref() == Some(wanted.id.as_str()) {
            if !held.kept.is_empty() || edge.state.get().secrets != held.stored() {
                self.take_secrets(f, held.alone()).await;
            }
            s.set_in_progress(None);
            return;
        }
        s.set_in_progress(Some(&wanted.id));
        // A key problem says more than "can't open": it stays the reason until one opens.
        let fail = |why: &str| {
            if !matches!(
                s.reason().as_deref(),
                Some(reason::KEY_LOST | reason::KEY_UNREADABLE)
            ) {
                s.unavailable(why);
            }
        };
        let layout = edge.layout.clone();
        let id2 = wanted.id.clone();
        let stored = tokio::task::spawn_blocking(move || crate::secrets::load(&layout, &id2))
            .await
            .ok()
            .flatten();
        let bytes = match stored {
            Some(b) => b,
            None => {
                let key = keys::secrets(&edge.identity.fp_path(), &wanted.id);
                match self
                    .client
                    .get_object(&key, None, picket_api::envelope::MAX_ENVELOPE)
                    .await
                {
                    Ok(ObjectReply::Body { bytes, etag })
                        if etag.as_deref().is_none_or(|e| e == wanted.id) =>
                    {
                        bytes.to_vec()
                    }
                    Ok(_) => {
                        fail(reason::UNOPENED);
                        return;
                    }
                    Err(e) => {
                        tracing::debug!("fetching secrets {}: {e}", picket_api::ids::short_id(&wanted.id));
                        fail(reason::FETCH);
                        return;
                    }
                }
            }
        };
        let edge_id = edge.session.load().edge_id.clone();
        match s.open(&wanted.id, &bytes, edge_id.as_deref()) {
            Ok(held) => {
                let unstored = self.unstored_secrets.get_or_insert_default();
                unstored.insert(wanted.id.clone(), bytes);
                self.take_secrets(f, held).await;
                s.set_in_progress(None);
                tracing::info!("secrets {} in use", picket_api::ids::short_id(&wanted.id));
            }
            Err(e) => {
                tracing::warn!(
                    "the secrets envelope {} can't be used: {}",
                    picket_api::ids::short_id(&wanted.id),
                    crate::diag::cap_chain(&e)
                );
                fail(reason::UNOPENED);
            }
        }
    }

    /// Puts `new`, what `f` names, in use and on record. While another config than `f`'s runs, the
    /// values that only it names stay: core seals what the new config names, and that one may
    /// not go live for long.
    async fn take_secrets(&mut self, f: &Fetched, new: crate::secrets::Held) {
        let edge = Arc::clone(&self.edge);
        let edge = &*edge;
        if edge.secrets.held().stored().is_empty() {
            // Not opened yet: the stored config couldn't be started.
            secrets_from_disk(edge).await;
        }
        let old = edge.secrets.held();
        let held = match running_secrets(edge).await {
            Some((running, _)) if running.as_deref() == Some(f.hash.as_str()) => new,
            Some((_, names)) => new.keeping(&old, Some(&names)),
            None => new.keeping(&old, None),
        };
        use_secrets(edge, held, true);
        self.unstored_secrets.get_or_insert_default();
        self.store_secrets().await;
    }

    /// Stores the secrets in use if the disk lags them: the envelopes first, then what `state.json` says
    /// of them, and only then the ones before go. If a step fails, a restart has the secrets as they were
    /// before, and the next round tries again.
    async fn store_secrets(&mut self) {
        let Some(unstored) = &mut self.unstored_secrets else {
            return;
        };
        let edge = &self.edge;
        let stored = edge.secrets.held().stored();
        let ids: Vec<String> = stored.iter().map(|s| s.id.clone()).collect();
        unstored.retain(|id, _| ids.contains(id));
        let (layout, envelopes) = (edge.layout.clone(), unstored.clone());
        let written = tokio::task::spawn_blocking(move || {
            envelopes
                .iter()
                .try_for_each(|(id, bytes)| crate::secrets::store(&layout, id, bytes))
        });
        let written = written.await.map_err(anyhow::Error::from).flatten();
        if let Err(e) = written {
            tracing::warn!("storing the secrets envelope: {}", crate::diag::cap_chain(&e));
            return;
        }
        if edge.state.get().secrets != stored
            && let Err(e) = edge.state.update_async(move |st| st.secrets = stored).await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
            return;
        }
        let layout = edge.layout.clone();
        #[expect(clippy::let_underscore_must_use, reason = "best-effort background task")]
        let _ = tokio::task::spawn_blocking(move || crate::secrets::prune(&layout, &ids)).await;
        self.unstored_secrets = None;
    }

    fn set_error(&self, e: Option<String>) {
        let mut st = ConvergenceStatus::clone(&self.edge.convergence.load());
        st.last_error = e.map(crate::diag::cap);
        self.edge.convergence.store(Arc::new(st));
    }

    async fn fetch(&mut self) -> std::result::Result<(), ClientError> {
        let key = keys::config(&self.edge.identity.fp_path());
        let inm = self.edge.convergence.load().fetched.clone();
        let (reply, receipt) = match self
            .client
            .get_with_receipt(&key, inm.as_deref(), MAX_CONFIG)
            .await
        {
            Ok(r) => r,
            Err(ClientError::Forbidden) => {
                if !self.forbidden_logged {
                    tracing::warn!(
                        "core refuses this edge's config (403): approve key {} on core (UniFi Devices → New gateway)",
                        self.edge.identity.fingerprint
                    );
                    self.forbidden_logged = true;
                }
                return Err(ClientError::Forbidden);
            }
            // A reply over the size limit or one that isn't the object it claims to be: core
            // has an object this edge can't take. It never becomes `latest`, so say so here, or
            // the edge would report the old object as applied for good.
            Err(ClientError::Invalid(m)) => {
                self.rejected = true;
                self.note_failure(None, Component::config(), "fetch", &m.as_str().into(), None);
                return Err(ClientError::Invalid(m));
            }
            Err(e) => return Err(e),
        };
        self.forbidden_logged = false;
        let mut st = ConvergenceStatus::clone(&self.edge.convergence.load());
        st.last_fetch = Some(Timestamp::now());
        st.last_error = None;
        match reply {
            // Core is back at the object the edge holds, after one it had to refuse.
            ObjectReply::NotModified if self.rejected => {
                self.rejected = false;
                self.retry_at = None;
                if let Some(id) = self.latest.as_ref().map(|l| l.id.clone()) {
                    self.set_state(Some(&id), ActivationState::Activating);
                    st.activation = Some(self.status.clone());
                }
            }
            ObjectReply::NotModified => {}
            ObjectReply::Body { bytes, etag } => match Delivery::parse(&bytes, etag.as_deref()) {
                Ok(Delivery::UpdateOnly {
                    id,
                    release,
                    revocations,
                }) => {
                    // Keep the active policy and secrets. Do not retry the superseded manifest.
                    self.latest = None;
                    crate::bundles::note_held_back(&self.edge, &Activation::Active);
                    self.held_revocations = revocations;
                    self.retry_at = None;
                    self.rejected = false;
                    st.fetched = Some(id);
                    st.release = release;
                    st.in_progress = None;
                }
                Ok(Delivery::Policy(policy)) => {
                    self.held_revocations = None;
                    let mut f = *policy;
                    st.release = f.requests.release.clone();
                    // The same config as the last manifest: only targets, requests or secrets
                    // changed, and nothing more is fetched for it.
                    if let Some(l) = self.latest.as_ref() {
                        f.same_config_as(l);
                    }
                    st.fetched = Some(f.id.clone());
                    let new = self.latest.as_ref().is_none_or(|l| l.id != f.id);
                    if new || self.rejected {
                        // A new object: converge on it now, not after an older retry's backoff.
                        self.retry_at = None;
                        self.backoff = self.timings.retry_min;
                        self.rejected = false;
                        // The target moves; a failure stays until this object's first attempt
                        // shows whether the same part still fails.
                        self.set_state(Some(&f.id), ActivationState::Activating);
                        self.status.steps = None;
                        st.activation = Some(self.status.clone());
                    }
                    self.latest = Some(f);
                }
                Err(e) => {
                    self.edge.convergence.store(Arc::new(st));
                    let reason = crate::diag::cap_chain(&e);
                    self.rejected = true;
                    self.note_failure(
                        etag.as_deref(),
                        Component::config(),
                        "fetch",
                        &reason.as_str().into(),
                        None,
                    );
                    return Err(ClientError::Invalid(reason));
                }
            },
        }
        st.release_receipt = receipt;
        self.edge.convergence.store(Arc::new(st));
        Ok(())
    }

    /// Brings the assignment to the one the manifest leases (#729), for the
    /// controller generation of the config that runs (with none, of the assignment held), paired with
    /// the config the manifest names: an assignment
    /// for a config not active yet (one held back, still downloading or failed) is fetched once
    /// that config runs and never grants under another; the one held keeps granting only under
    /// the config it was paired with ([`crate::assignment`]).
    async fn apply_assignment(&self, f: &Fetched) -> Result<()> {
        // While no config runs, the stored assignment stays if the manifest names one, so the stored config
        // still serves by it once it runs. It grants nothing meanwhile.
        let active = if self.edge.active().config.is_some() {
            crate::assignment::active_generation(&self.edge)
        } else {
            let held = self.edge.assignment.held();
            held.filter(|_| f.assignment.is_some())
                .map(|h| h.assignment.generation.clone())
        };
        // The manifest's config names another controller generation than the one running: its
        // lease is for that config, so none applies until it runs (nothing fetched for it
        // meanwhile).
        let generation = match &f.config {
            Some(Ok(c)) if c.policy.unifi.generation() != active.as_deref() => None,
            _ => active,
        };
        let offer = f.assignment.as_ref().map(|lease| crate::assignment::Offer {
            lease,
            config: &f.hash,
        });
        let applied =
            crate::assignment::converge_and_recheck(&self.edge, &self.client, offer, generation.as_deref())
                .await;
        if let Err(e) = &applied {
            tracing::warn!("UniFi assignment: {}", crate::diag::cap_chain(e));
        }
        // The lease check looks again now: the active config (its site) may have changed too.
        self.edge.assignment.changed.notify_one();
        applied
    }

    fn current_requests(&self) -> Option<Arc<Requests>> {
        let Some(f) = &self.latest else {
            return self.held_revocations.clone();
        };
        let mut req = Arc::clone(&f.requests);
        if let Some(Ok(c)) = &f.config {
            Arc::make_mut(&mut req).lookup_providers = c.lookup_providers.keys().cloned().collect();
        }
        Some(req)
    }

    /// The id of the config the manifest names.
    fn named_config(&self) -> Option<&str> {
        self.latest.as_ref().map(|f| f.hash.as_str())
    }

    /// Apply pending requests, pruning acknowledgements only with a policy.
    async fn apply_requests(&self) -> Result<()> {
        let Some(req) = self.current_requests() else {
            return Ok(());
        };
        let edge = &self.edge;
        let state = edge.state.get();
        let mut applied: Applied = state.applied.clone();
        let handler = edge.hooks.requests();
        let id_ok = |id: &str| picket_api::ids::is_id64(id);

        if let Some(id) = req.flush.dns.as_deref().filter(|i| id_ok(i))
            && applied.flush_dns.as_deref() != Some(id)
        {
            match handler.flush_dns(edge).await {
                Ok(()) => applied.flush_dns = Some(id.to_owned()),
                Err(e) => tracing::warn!("flush.dns {id}: {}", crate::diag::cap_chain(&e)),
            }
        }
        for (provider, id) in req.flush.lookups.iter().take(MAX_FLUSH_LOOKUPS) {
            if !id_ok(id) || provider.is_empty() || provider.len() > MAX_PROVIDER_ID {
                continue;
            }
            if applied.flush_lookups.get(provider) == Some(id) {
                continue;
            }
            match handler.flush_lookups(edge, provider).await {
                Ok(()) => {
                    applied.flush_lookups.insert(provider.clone(), id.clone());
                }
                Err(e) => tracing::warn!("flush.lookups.{provider} {id}: {}", crate::diag::cap_chain(&e)),
            }
        }
        if let Some(list) = req.revoked_allows.as_ref().filter(|l| id_ok(&l.id))
            && applied.revoked_allows.as_deref() != Some(list.id.as_str())
        {
            match handler.revoke_allows(edge, list).await {
                Ok(()) => applied.revoked_allows = Some(list.id.clone()),
                Err(e) => tracing::warn!("revoked_allows {}: {}", list.id, crate::diag::cap_chain(&e)),
            }
        }
        // Grants: each acted on once; what became of it stays while the object carries it. One that
        // waits for its device isn't made while core can't be asked: it may be withdrawn by now.
        let open: Vec<GrantedAllow> = req
            .granted_allows
            .iter()
            .filter(|g| self.current && !applied.grants.contains_key(&g.id))
            .cloned()
            .collect();
        if !open.is_empty() {
            match handler.grant_allows(edge, &open, self.named_config()).await {
                Ok(done) => applied.grants.extend(done),
                Err(e) => tracing::warn!("granted_allows: {}", crate::diag::cap_chain(&e)),
            }
        }
        if self.latest.is_some() {
            prune_flush_lookups(&mut applied.flush_lookups, &req);
            applied
                .grants
                .retain(|id, _| req.granted_allows.iter().any(|g| g.id == *id));
        }
        if applied != state.applied {
            edge.state
                .update_async(move |s| {
                    // A transfer or result import can finish during a flush or grant, and the
                    // controller worker records its own results (#729).
                    applied.install_now.clone_from(&s.applied.install_now);
                    applied.controller_writes.clone_from(&s.applied.controller_writes);
                    applied
                        .controller_refresh
                        .clone_from(&s.applied.controller_refresh);
                    applied.controller_nat.clone_from(&s.applied.controller_nat);
                    applied
                        .controller_nat_rules
                        .clone_from(&s.applied.controller_nat_rules);
                    applied.ap_guard.clone_from(&s.applied.ap_guard);
                    s.set_applied(applied);
                })
                .await?;
        }
        Ok(())
    }

    /// Runs only still-open `granted_allows` after a config activation, or after a post-activation
    /// assignment update brings a new UniFi generation or lease online, without re-running flushes
    /// or revocations.
    async fn apply_open_grants(&self) -> Result<()> {
        let Some(req) = self.current_requests() else {
            return Ok(());
        };
        let edge = &self.edge;
        let state = edge.state.get();
        let open: Vec<GrantedAllow> = req
            .granted_allows
            .iter()
            .filter(|g| self.current && !state.applied.grants.contains_key(&g.id))
            .cloned()
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let done = edge
            .hooks
            .requests()
            .grant_allows(edge, &open, self.named_config())
            .await?;
        if !done.is_empty() {
            edge.state
                .update_async(move |s| {
                    let mut applied = s.applied.clone();
                    applied.grants.extend(done);
                    s.set_applied(applied);
                })
                .await?;
        }
        Ok(())
    }

    async fn apply_release(&self, offer: &ReleaseOffer) -> Result<()> {
        let edge = &self.edge;
        let state = edge.state.get();
        // While that can't be told, no request is answered: an answer uses it up. The next round asks again.
        let blocked = crate::update::blocks_version_async(edge, &offer.version).await?;
        let rollback_from = blocked
            .then_some(offer.version.as_str())
            .or(state.rollback_from.as_deref());
        let decision = match crate::update::replayed(Some(offer), &state.installs_seen) {
            // An old request offered again (a restored core): answered, never installed twice.
            Some(id) => InstallDecision::AppliedNothing(id),
            None => decide_install(
                Some(offer),
                state.applied.install_now.as_deref(),
                edge.local.updates_enabled,
                rollback_from,
                picket_api::release_version(),
            ),
        };
        let mut try_auto = true;
        let ack = match decision {
            InstallDecision::Ignore => None,
            InstallDecision::AppliedNothing(id) => Some(id),
            InstallDecision::HandOff(r) => {
                // While an install_now request is waiting, do not let an automatic update
                // claim the slot without carrying the request_id.
                try_auto = false;
                if let Err(e) = edge.hooks.handoff().hand_off(edge, &r, offer).await {
                    tracing::warn!("install_now {}: {}", r.id, crate::diag::cap_chain(&e));
                }
                None
            }
        };
        if try_auto && crate::release::auto_due(edge, offer, rollback_from) {
            match tokio::fs::try_exists(edge.layout.releases_dir().join("pending.json")).await {
                Ok(true) => {}
                Ok(false) => {
                    if let Err(e) = edge.hooks.handoff().auto_update(edge, offer).await {
                        tracing::warn!("auto-update to {}: {}", offer.version, crate::diag::cap_chain(&e));
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "auto-update to {}: could not check pending.json: {e}",
                        offer.version
                    );
                }
            }
        }
        let clear_rollback = state.rollback_from.as_ref().is_some_and(|v| v != &offer.version);
        if clear_rollback || (ack.is_some() && ack != state.applied.install_now) {
            edge.state
                .update_async(move |s| {
                    if let Some(id) = ack {
                        s.set_install(id);
                    }
                    if clear_rollback && s.rollback_from == state.rollback_from {
                        s.rollback_from = None;
                    }
                })
                .await?;
        }
        Ok(())
    }

    async fn converge(&mut self, f: &Fetched) -> (bool, Option<anyhow::Error>) {
        // An object refused for good that core went back to after another: the status moved on
        // with the other object, so this one is tried once more and reports its own failure.
        if !self.rejected
            && self.failed.as_deref() == Some(f.id.as_str())
            && (self.status.target.as_deref() != Some(f.id.as_str())
                || self.status.state != ActivationState::Blocked)
        {
            self.failed = None;
        }
        // An object fetched again after another (core went back to it) already runs, unless a
        // revert of the other is pending: the edge serves a leftover of it then, and core going
        // back is that revert (#153 §3.7), so the activation runs and the revert goes on.
        let converged =
            self.converged.as_deref() == Some(f.id.as_str()) && !self.edge.bundles.has_pending_revert();
        if converged || self.failed.as_deref() == Some(f.id.as_str()) {
            if !self.rejected
                && converged
                && (self.status.target.as_deref() != Some(f.id.as_str())
                    || (self.status.state != ActivationState::Applied
                        && self
                            .status
                            .failure
                            .as_ref()
                            .is_none_or(|x| x.component != "assignment")))
            {
                self.set_state(Some(&f.id), ActivationState::Applied);
                self.status.failure = None;
                self.status.steps = None;
                self.publish_status();
                // Core went back from a configuration that waited.
                crate::bundles::note_held_back(&self.edge, &Activation::Active);
            }
            return (converged, None);
        }
        let edge = Arc::clone(&self.edge);
        let config = match &f.config {
            Some(Ok(c)) => Arc::clone(c),
            Some(Err(reason)) => {
                self.fail(
                    f,
                    None,
                    Component::config(),
                    "parse",
                    &reason.as_str().into(),
                    true,
                );
                return (false, None);
            }
            // Not at hand yet: the round fetches it first.
            None => return (false, None),
        };
        // Read and let go: a snapshot held across the activation would keep every part it
        // replaces alive (bundles.md §6: the next swap waits until the replaced part is freed).
        // A config is reported by its own id (decision record 0131).
        let config_changed = edge.active().config_hash.as_deref() != Some(f.hash.as_str());
        let config_version = f.hash.clone();
        let target_gen = config.policy.unifi.generation();
        let Some(staging) = self.stage_assignment(f, &edge, config_changed, target_gen).await else {
            return (false, None);
        };
        // In progress from here until it runs or is refused, whether the config changed or only
        // the bundle heads it names (#119).
        {
            let mut st = ConvergenceStatus::clone(&edge.convergence.load());
            st.in_progress = Some(f.id.clone());
            edge.convergence.store(Arc::new(st));
        }
        // An attempt on targets the edge didn't live through, once the round's hold let it go,
        // runs step by step (#56).
        let key = self.targets_key(f);
        let cautious = edge
            .state
            .get()
            .killed
            .as_ref()
            .is_some_and(|k| Some(&k.target) == key.as_ref());
        let attempt_id = picket_api::ids::new_id64();
        let target = ActivationTarget {
            object_id: f.id.clone(),
            config_version: config_version.clone(),
            config_hash: f.hash.clone(),
            config,
            config_changed,
            from_disk: false,
            attempt_id: Some(attempt_id.clone()),
            cautious,
            canonical: config_changed.then(|| Arc::clone(&f.canonical)),
            assignment: staging.staged,
        };
        let outcome = edge.hooks.activator().activate(&edge, &target).await;
        drop(staging.transition);
        let done = matches!(outcome, Activation::Active);
        match outcome {
            Activation::Active => {
                // It was stored right before it went live. This makes sure of its file and of
                // `state.json`, writing only what isn't there, and is tried again until it works.
                // Either way an earlier config's write that still waits is off: this one runs.
                let store =
                    config_changed || edge.state.get().configs.first().is_none_or(|c| c.hash != f.hash);
                self.pending_write = store.then(|| (f.hash.clone(), Arc::clone(&f.canonical)));
                self.ensure_persisted().await;
                if config_changed {
                    edge.logs.event(
                        event_kind::ACTIVATED,
                        fields(&[("config", picket_api::ids::short_id(&config_version).into())]),
                    );
                }
                self.converged = Some(f.id.clone());
                self.failed = None;
                self.last_failure = None;
                self.retry_at = None;
                self.backoff = self.timings.retry_min;
                // While core's newest object is one the edge refused at fetch, the status keeps
                // saying so: an older object going live says nothing about the newest.
                // The attempt is over either way: no step of it is left to report.
                self.status.steps = None;
                if !self.rejected {
                    self.set_state(Some(&f.id), ActivationState::Applied);
                    self.status.failure = None;
                }
                let mut st = ConvergenceStatus::clone(&edge.convergence.load());
                st.in_progress = None;
                st.activation = Some(self.status.clone());
                edge.convergence.store(Arc::new(st));
            }
            Activation::Retry { at, stage, reason } => {
                self.fail(f, Some(&attempt_id), *at, &stage, &reason, false)
            }
            Activation::Failed {
                at,
                stage,
                reason,
                lost,
            } => {
                self.fail(f, Some(&attempt_id), *at, &stage, &reason, true);
                // With a revert pending the object is attempted on the backoff instead.
                if let Some(key) = lost
                    && self.failed.as_deref() == Some(f.id.as_str())
                {
                    self.lost = Some((f.id.clone(), key));
                    self.check_lost_later();
                }
            }
        }
        (done, staging.unstaged)
    }

    /// Pre-stages a replacement UniFi assignment before the new config activates, so the old config keeps
    /// answering with its paired assignment during the fetch and both publish together. `None`: it can't be
    /// fetched, so the attempt is over and the old pair goes on.
    async fn stage_assignment<'a>(
        &mut self,
        f: &Fetched,
        edge: &'a Arc<Edge>,
        config_changed: bool,
        target_gen: Option<&str>,
    ) -> Option<Staging<'a>> {
        let mut staging = Staging::default();
        // Another controller ends the held one at once, before anything here can fail.
        if edge
            .assignment
            .held()
            .is_some_and(|h| target_gen != Some(h.assignment.generation.as_str()))
            && let Err(e) = crate::assignment::converge_and_recheck(edge, &self.client, None, None).await
        {
            tracing::warn!("UniFi assignment: {}", crate::diag::cap_chain(&e));
        }
        let (Some(target_gen), Some(lease)) = (target_gen, f.assignment.as_ref().filter(|_| config_changed))
        else {
            return Some(staging);
        };
        // The old config goes on with its assignment as long as that serves.
        let goes_on = || {
            edge.assignment
                .bridges(&edge.active(), edge.clock.synced(), Now::read())
        };
        // The old pair is whole on the disk meanwhile, and the activation takes the lock an update holds.
        staging.transition = (!goes_on()).then(|| edge.assignment.begin_transition());
        match crate::assignment::prepare_for_activation(edge, &self.client, lease, target_gen).await {
            Ok(staged) => staging.staged = staged,
            Err(e) => {
                tracing::warn!("UniFi assignment: {}", crate::diag::cap_chain(&e));
                if goes_on() {
                    // Only an attempt tries a pending revert again, and this one ends here.
                    if edge.bundles.has_pending_revert() {
                        edge.bundles.resume_revert(edge).await;
                    }
                    let at = Component::assignment(&lease.id);
                    self.fail(f, None, at, "fetch", &crate::diag::cap_chain(&e).into(), false);
                    return None;
                }
                // Without a running config, the stored one may still come up, and serves with it then.
                if edge.active().config.is_some()
                    && let Err(e) = crate::assignment::drop_held(edge).await
                {
                    tracing::warn!("UniFi assignment: {}", crate::diag::cap_chain(&e));
                }
                staging.unstaged = Some(e);
            }
        }
        Some(staging)
    }

    /// Holds back `f` when the edge didn't live through attempts on its targets (#56). True when
    /// this round attempts nothing. Targets the edge already serves (a kill after their config
    /// swap, or an older release that ran them meanwhile) aren't held, and their count ends.
    async fn hold_if_killed(&mut self, f: &Fetched) -> bool {
        // It runs: `converge` says so. (A refusal for good is held here every round, whatever
        // `failed` says: an object between can clear that.)
        if self.converged.as_deref() == Some(f.id.as_str()) && !self.edge.bundles.has_pending_revert() {
            return false;
        }
        let Some(key) = self.targets_key(f) else {
            return false;
        };
        let Some(k) = self.edge.state.get().killed.clone().filter(|k| k.target == key) else {
            return false;
        };
        // Killed after an attempt brought them in: what kills the edge isn't they. (A kill in an
        // attempt that began with them served is counted as any other: that attempt killed it.)
        if !k.served && self.serves(f) {
            crate::oom::end(&self.edge, &key, true).await;
            return false;
        }
        // A revert is pending: only an attempt tries it again (#153 §3.7), so none waits. (Three
        // kills are counted at start, when nothing is pending: a refusal never meets one.)
        if self.edge.bundles.has_pending_revert() && k.kills < crate::oom::KILLED_REFUSE_AFTER {
            return false;
        }
        self.hold_killed(f, &k)
    }

    /// The edge serves `f`'s targets: a complete revision with its config and, as that config
    /// takes them (verdict sets no profile attaches synchronously aren't run), its heads. Known
    /// without parsing `f`'s config: it is the running one.
    fn serves(&self, f: &Fetched) -> bool {
        !self.edge.bundles.serving_leftover()
            && self.same_config_targets(f).is_some_and(|(want, running)| {
                want.bundles == running.bundles && want.verdict_sets == running.verdict_sets
            })
    }

    /// When `f` names the running config: its targets as that config takes them, and the
    /// running revision's.
    fn same_config_targets(&self, f: &Fetched) -> Option<(Arc<Desired>, Arc<Desired>)> {
        let active = self.edge.active();
        let (Ok(t), Some(running)) = (&f.targets, active.config.clone()) else {
            return None;
        };
        if active.config_hash.as_deref() != Some(f.hash.as_str()) {
            return None;
        }
        let want = effective(Desired {
            policy: Arc::clone(&running.policy),
            bundles: t.bundles.clone(),
            verdict_sets: t.verdict_sets.clone(),
        });
        Some((want, running))
    }

    /// What a hold names (#56): the config when it changes, else the first bundle or verdict set
    /// whose head does, so the alert lasts until that head runs, not until a heartbeat names the
    /// same config.
    fn killed_part(&self, f: &Fetched) -> Component {
        let Some((t, running)) = self.same_config_targets(f) else {
            return Component::config();
        };
        let changed =
            |kind: &'static str, want: &BTreeMap<String, String>, has: &BTreeMap<String, String>| {
                want.iter()
                    .find(|(id, head)| has.get(*id) != Some(*head))
                    .map(|(id, head)| Component {
                        kind,
                        id: Some(id.clone()),
                        head: Some(head.clone()),
                        part: None,
                    })
            };
        changed("bundle", &t.bundles, &running.bundles)
            .or_else(|| changed("verdict_set", &t.verdict_sets, &running.verdict_sets))
            .unwrap_or_else(Component::config)
    }

    /// Holds back an attempt on targets the edge didn't live through `k.kills` times (#56): after
    /// [`crate::oom::KILLED_REFUSE_AFTER`] it refuses them until core sends others; before, it
    /// waits `killed_wait` per kill from the run's first round on them. True when this round
    /// attempts nothing.
    fn hold_killed(&mut self, f: &Fetched, k: &crate::oom::KilledAttempts) -> bool {
        use crate::oom::{KILLED_REFUSE_AFTER, STAGE_KILLED, cause};
        let how = match k.cause.as_str() {
            cause::OOM_KILL => "killed for want of memory",
            cause::WATCHDOG => "stopped by its watchdog",
            cause::REBOOT => "cut short by a reboot",
            _ => "killed",
        };
        let retry = if k.kills >= KILLED_REFUSE_AFTER {
            None
        } else {
            // From this run's first round on them; another object with the same targets (a flush
            // request, a release offer) doesn't start it again or cut it short.
            let until = match &self.killed_until {
                Some((t, u)) if *t == k.target => *u,
                _ => {
                    let u = Instant::now() + self.timings.killed_wait.saturating_mul(k.kills);
                    self.killed_until = Some((k.target.clone(), u));
                    u
                }
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            Some(left)
        };
        let reason = match retry {
            None => format!(
                "picket-edge was {how} during {} attempts on these targets; refused until core sends others",
                k.kills
            ),
            Some(_) => format!(
                "picket-edge was {how} during an attempt on these targets ({} of {KILLED_REFUSE_AFTER}); \
                 the next publishes one step at a time",
                k.kills
            ),
        };
        let reason = Reason::from(reason);
        let at = self.killed_part(f);
        // Reported once per targets and count: another object with the same targets (a flush
        // request, a grant, a release offer) changes the status's object, not the event.
        let reported = (k.target.clone(), k.kills, retry.is_none());
        if self.killed_reported.as_ref() == Some(&reported) {
            self.last_failure = Some((None, f.id.clone(), STAGE_KILLED.to_owned(), reason.clone()));
        }
        self.killed_reported = Some(reported);
        // Counted across restarts, which the status's own count (this run's) can't see.
        self.attempts_override = Some(k.kills);
        self.fail_with(f, None, at, STAGE_KILLED, &reason, retry);
        self.attempts_override = None;
        true
    }

    /// Asks core for the lost file again after the longest retry wait. The object stays `blocked`
    /// with its failure, so core goes on showing it as failed.
    fn check_lost_later(&mut self) {
        let wait = self.timings.retry_max;
        self.retry_at = Some(Instant::now() + wait);
        if !self.rejected
            && let Some(failure) = &mut self.status.failure
        {
            failure.retry_at = after(Timestamp::now(), wait);
            self.publish_status();
        }
    }

    /// Whether `f` waits for a file core lost and still doesn't have. Only that file is asked
    /// for: an attempt would load the rest again, publish part of it and go back.
    async fn still_lost(&mut self, f: &Fetched) -> bool {
        let Some((object, key)) = &self.lost else {
            return false;
        };
        // The status moved on with another object, and core went back to this one: `converge` tries
        // it once more, so that it reports its own failure.
        let refused = *object == f.id && !self.attempts(f);
        if refused && !matches!(self.client.has_object(key).await, Ok(true)) {
            self.check_lost_later();
            return true;
        }
        // It is back, or core sent another object.
        if self.failed.as_ref() == Some(object) {
            self.failed = None;
        }
        self.lost = None;
        false
    }

    fn next_backoff(&mut self) -> Duration {
        let wait = self.backoff;
        self.backoff = (wait * 2).min(self.timings.retry_max);
        wait
    }

    /// Logs `activation_failed` once per (attempt, object, stage, reason) and schedules the retry
    /// on the backoff (or none, for an object that can't be built).
    fn fail(
        &mut self,
        f: &Fetched,
        attempt_id: Option<&str>,
        at: Component,
        stage: &str,
        reason: &Reason,
        permanent: bool,
    ) {
        // While a revert is pending the edge serves a leftover, and only an attempt tries the
        // revert again (#153 §3.7): a failure for good is retried on the backoff all the same, so
        // the revert goes on (and raises `recovery_unavailable` when it can't).
        let retry = (!permanent || self.edge.bundles.has_pending_revert()).then(|| self.next_backoff());
        self.fail_with(f, attempt_id, at, stage, reason, retry);
    }

    /// [`Self::fail`], retried after `retry` (`None`: refused until core sends another object).
    fn fail_with(
        &mut self,
        f: &Fetched,
        attempt_id: Option<&str>,
        mut at: Component,
        stage: &str,
        reason: &Reason,
        retry: Option<Duration>,
    ) {
        // A failure of the config itself is one of this config, whatever object carries it.
        if at.head.is_none() && at.id.is_none() {
            at.head = Some(f.hash.clone());
        }
        let window = attempt_id.and_then(|id| self.edge.bundles.attempt_window(id));
        // Before its attempt began, the activator's own event has no window to say so. A failure
        // before the activator ran (fetch, parse) is convergence's own to report.
        let already_emitted = match (&window, attempt_id) {
            (Some(w), _) => w.failed_event_emitted,
            (None, Some(_)) => self.edge.bundles.failed_early(),
            (None, None) => false,
        };
        let key = (
            window.as_ref().map(|w| w.id.clone()),
            f.id.clone(),
            stage.to_owned(),
            reason.clone(),
        );
        if self.last_failure.as_ref() != Some(&key) {
            tracing::warn!(
                "config {} can't go live ({stage}): {reason}",
                picket_api::ids::short_id(&f.hash)
            );
            // Emit one `activation_failed` per attempt (#153 §4): skip when the activator already
            // emitted this attempt's boundary failure event (bundle/verdict-set step or pre-revert).
            if !already_emitted {
                // Named by the config's id, as `activated` and `versions.config` name it, plus the
                // attempt window's fields when an attempt ran (#153 §4).
                self.edge
                    .logs
                    .event_with_seq(event_kind::ACTIVATION_FAILED, |seq| {
                        let mut map = fields(&[
                            ("config", picket_api::ids::short_id(&f.hash).into()),
                            ("stage", stage.into()),
                            ("reason", crate::diag::cap_reason(reason).into()),
                        ]);
                        // A hold after a kill names the part whose head changes (#56), as the
                        // activator's own events name the part they failed on.
                        if stage == crate::oom::STAGE_KILLED
                            && matches!(at.kind, "bundle" | "verdict_set")
                            && let (Some(id), Some(head)) = (&at.id, &at.head)
                        {
                            map.insert(at.kind.into(), id.clone().into());
                            map.insert("head".into(), picket_api::ids::short_id(head).into());
                        }
                        if let Some(w) = &window {
                            map.insert("attempt_id".into(), w.id.clone().into());
                            if let Some(prev) = &w.previous_object {
                                map.insert("previous_object".into(), prev.clone().into());
                            }
                            map.insert("target_object".into(), w.target_object.clone().into());
                            map.insert("seq_start".into(), w.seq_start.into());
                            map.insert("seq_end".into(), seq.into());
                            map.insert("published".into(), w.published.into());
                        }
                        map
                    });
            }
            self.last_failure = Some(key);
        }
        match retry {
            None => {
                self.failed = Some(f.id.clone());
                self.retry_at = None;
                let mut st = ConvergenceStatus::clone(&self.edge.convergence.load());
                st.in_progress = None;
                self.edge.convergence.store(Arc::new(st));
                // As above: the refusal of core's newest object stays the status.
                if !self.rejected {
                    self.note_failure(Some(&f.id), at, stage, reason, None);
                }
            }
            Some(wait) => {
                self.retry_at = Some(Instant::now() + wait);
                if !self.rejected {
                    self.note_failure(Some(&f.id), at, stage, reason, Some(wait));
                }
            }
        }
    }

    async fn ensure_persisted(&mut self) {
        if let Some((hash, bytes)) = self.pending_write.clone() {
            match store_config(&self.edge, &hash, &bytes).await {
                Ok(()) => {
                    self.pending_write = None;
                    self.clean_up = true;
                }
                Err(e) => tracing::warn!("persisting config: {}", crate::diag::cap_chain(&e)),
            }
        }
        if self.clean_up {
            self.clean_up = !self.edge.bundles.config_stored(&self.edge).await;
        }
    }
}

/// An error while the record of the bundles that the new config `hash` runs with isn't saved: a start
/// couldn't run it, so the config stored before stays. A lease that is paired with the new one waits too.
pub(crate) fn lists_stored(edge: &Edge, hash: &str) -> Result<()> {
    let another = edge.state.get().configs.first().is_some_and(|c| c.hash != hash);
    if another && edge.bundles.record_is_behind() {
        bail!(
            "the filter lists of config {} aren't stored yet",
            picket_api::ids::short_id(hash)
        );
    }
    Ok(())
}

/// Stores config `hash`: its file, then its name in `state.json`, then the file before it goes.
pub(crate) async fn store_config(edge: &Edge, hash: &str, canonical: &Arc<Vec<u8>>) -> Result<()> {
    lists_stored(edge, hash)?;
    let layout = edge.layout.clone();
    let (id, bytes) = (hash.to_owned(), Arc::clone(canonical));
    tokio::task::spawn_blocking(move || store_config_file(&layout, &id, &bytes)).await??;
    let id = hash.to_owned();
    let held = edge.assignment.held();
    let update = move |s: &mut State| {
        push_config(s, &id);
        // The pairing with it may have waited too ([`lists_stored`]). A start with only one of them refuses.
        // A longer lease isn't stored here: core may have ended it since.
        if let Some(h) = held.filter(|h| s.unifi_assignment.as_ref().is_some_and(|l| l.id == h.lease.id)) {
            s.unifi_assignment_paired = Some(h.paired.clone());
        }
    };
    edge.state.update_async(update).await?;
    let layout = edge.layout.clone();
    let state = edge.state.get();
    tokio::task::spawn_blocking(move || delete_unreferenced_configs(&layout, &state)).await?;
    Ok(())
}

/// `have.config`: the active config's id first, then the other stored ones, newest first.
pub fn have_configs(active: &ActiveState, state: &State) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    if let Some(v) = &active.config_version {
        out.push(v.clone());
    }
    for c in &state.configs {
        if !out.contains(&c.hash) {
            out.push(c.hash.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest naming config `body`, with `extra`'s fields, read with the config at hand.
    fn manifest_with(body: &[u8], extra: serde_json::Value) -> Fetched {
        let mut m = serde_json::json!({"config": picket_api::ids::object_id(body)});
        if let serde_json::Value::Object(e) = extra {
            m.as_object_mut().unwrap().extend(e);
        }
        let mut f = Fetched::from_bytes(&serde_json::to_vec(&m).unwrap(), None).unwrap();
        f.with_config(body.to_vec(), None).unwrap();
        f
    }

    fn config_err(body: &[u8]) -> String {
        manifest_with(body, serde_json::json!({}))
            .config
            .unwrap()
            .unwrap_err()
    }

    #[test]
    fn a_manifest_names_the_config_by_id_and_keeps_targets_apart() {
        let config = br#"{"cache": {"size_mib": 8}, "future": 1}"#;
        let head = "a".repeat(64);
        let f = manifest_with(
            config,
            serde_json::json!({
                "bundles": {"block-common": head},
                "verdict_sets": {},
                "secrets": {"id": "b".repeat(64)},
            }),
        );
        assert_eq!(f.hash, picket_api::ids::object_id(config));
        assert_eq!(&**f.canonical, &config[..], "stored as served");
        let d = f.config.clone().unwrap().unwrap();
        assert_eq!(d.bundles["block-common"], head);
        assert_eq!(d.cache.size_mib, 8);
        assert_eq!(f.secrets.clone().unwrap().unwrap().id, "b".repeat(64));
        // Bytes that aren't the config the manifest names are refused outright.
        let mut g = Fetched::from_bytes(
            &serde_json::to_vec(&serde_json::json!({"config": f.hash})).unwrap(),
            None,
        )
        .unwrap();
        assert!(
            g.with_config(br#"{"cache": {"size_mib": 9}}"#.to_vec(), None)
                .is_err()
        );
        assert!(g.config.is_none());
        // Another manifest naming the same config takes it without a fetch; new targets apply.
        let mut h = Fetched::from_bytes(
            &serde_json::to_vec(
                &serde_json::json!({"config": f.hash, "requests": {"flush_dns": "0123456789abcdef"}}),
            )
            .unwrap(),
            None,
        )
        .unwrap();
        assert!(h.same_config_as(&f));
        assert!(h.config.clone().unwrap().unwrap().bundles.is_empty());
        // A manifest without a config, or with one that isn't an id, isn't one.
        assert!(Fetched::from_bytes(br#"{"bundles": {}}"#, None).is_err());
        assert!(Fetched::from_bytes(br#"{"config": "../x"}"#, None).is_err());
    }

    #[test]
    fn fetched_verifies_etag_and_keeps_requests_of_unparseable_configs() {
        let config = br#"{"listeners": "not a list"}"#;
        let m = serde_json::to_vec(&serde_json::json!({
            "config": picket_api::ids::object_id(config),
            "requests": {"flush_dns": "0123456789abcdef"},
        }))
        .unwrap();
        let id = picket_api::ids::object_id(&m);
        assert!(Fetched::from_bytes(&m, Some("deadbeef")).is_err());
        let mut f = Fetched::from_bytes(&m, Some(&id)).unwrap();
        assert_eq!(f.requests.flush.dns.as_deref(), Some("0123456789abcdef"));
        f.with_config(config.to_vec(), None).unwrap();
        assert!(matches!(f.config, Some(Err(_))));
        assert!(f.with_config(config.to_vec(), Some("deadbeef")).is_err());
        assert!(Fetched::from_bytes(b"[1]", None).is_err());
    }

    #[test]
    fn a_malformed_request_keeps_the_others() {
        // api.md §4: each request stands on its own; one bad entry doesn't discard the others.
        let v = serde_json::json!({
            "requests": {
                "flush_dns": "0123456789abcdef",
                "flush_lookups": {"bad": 5, "q9": "fedcba9876543210"},
                "revoked_allows": {"id": "00112233445566ff", "allows": ["a-1", 7, "a-2"]},
                "install_now": {"id": "x"},
            }
        });
        let r = requests_of(&v);
        assert_eq!(r.flush.dns.as_deref(), Some("0123456789abcdef"));
        assert_eq!(
            r.flush.lookups.get("q9").map(String::as_str),
            Some("fedcba9876543210")
        );
        assert!(!r.flush.lookups.contains_key("bad"));
        let ra = r.revoked_allows.unwrap();
        assert_eq!(ra.id, "00112233445566ff");
        assert_eq!(ra.allows, vec!["a-1".to_owned(), "a-2".to_owned()]);
        assert!(r.release.is_none());
    }

    #[test]
    fn install_now_is_joined_only_to_the_offer_it_names() {
        let offer = serde_json::json!({"version": "1.2.0", "blake3": "c".repeat(64), "size": 10,
            "artifact": "x", "signature": "s"});
        let mut v = serde_json::json!({"release": offer, "requests": {"install_now":
            {"id": "0123456789abcdef", "version": "1.2.0", "blake3": "c".repeat(64)}}});
        let r = requests_of(&v);
        assert!(
            r.release.as_ref().and_then(|o| o.install_now.as_ref()).is_some(),
            "{r:?}"
        );
        v["requests"]["install_now"]["version"] = "1.1.0".into();
        let r = requests_of(&v);
        assert!(r.release.is_some_and(|o| o.install_now.is_none()));
    }

    #[test]
    fn parse_errors_never_quote_config_values() {
        // README §2 Secrets: a malformed value never reaches the journal or the
        // `activation_failed` reason.
        for body in [
            &br#"{"listeners": [{"id": "x", "proto": "MY_PRIVATE_API_TOKEN"}]}"#[..],
            br#"{"logging": {"retention_h": "MY_PRIVATE_API_TOKEN"}}"#,
            br#"{"cache": "MY_PRIVATE_API_TOKEN"}"#,
        ] {
            let reason = config_err(body);
            assert!(!reason.contains("MY_PRIVATE"), "{reason}");
            assert!(reason.contains("line 1"), "{reason}");
        }
        let e = Fetched::from_bytes(br#"{"a": "MY_PRIVATE_API_TOKEN"#, None).unwrap_err();
        assert!(!format!("{e:#}").contains("MY_PRIVATE"), "{e:#}");
        let m = serde_json::json!({"config": "a".repeat(64), "secrets": {"id": ["MY_PRIVATE_API_TOKEN"]}});
        let f = Fetched::from_bytes(&serde_json::to_vec(&m).unwrap(), None).unwrap();
        assert!(!f.secrets.unwrap_err().contains("MY_PRIVATE"));
    }

    #[test]
    fn logging_values_out_of_range_are_rejected() {
        // README §2 range checks: core's logging settings drive arithmetic and disk use.
        use picket_api::edge_config::LoggingConfig;
        let with = |l: LoggingConfig| {
            Desired::from_policy(EdgeConfig {
                logging: l,
                ..Default::default()
            })
        };
        assert!(validate(&with(LoggingConfig::default())).is_ok());
        // spool_after_s: core's 1–3600 (edge.md §11).
        for ok in [1, 3600] {
            let l = LoggingConfig {
                spool_after_s: ok,
                ..Default::default()
            };
            assert!(validate(&with(l)).is_ok(), "{ok}");
        }
        for bad in [
            LoggingConfig {
                spool_after_s: 0,
                ..Default::default()
            },
            LoggingConfig {
                spool_after_s: 3601,
                ..Default::default()
            },
            LoggingConfig {
                retention_h: 0,
                ..Default::default()
            },
            LoggingConfig {
                retention_h: u32::MAX,
                ..Default::default()
            },
            LoggingConfig {
                spool_max_mib: 0,
                ..Default::default()
            },
            LoggingConfig {
                spool_max_mib: 1_000_000_000_000,
                ..Default::default()
            },
            LoggingConfig {
                ssd_spool_max_mib: Some(u64::MAX),
                ..Default::default()
            },
            LoggingConfig {
                spool_after_s: u32::MAX,
                ..Default::default()
            },
            LoggingConfig {
                batch_max: 0,
                ..Default::default()
            },
        ] {
            assert!(validate(&with(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_objects_too_big_to_hold_are_refused_before_parsing() {
        // README §2 Bounded, edge-unifi.md §6: an object within the byte cap can still expand
        // to hundreds of MiB as a JSON tree and typed config (empty profiles: ~500 B each).
        let mut body = String::from("{\"profiles\":{");
        let mut i = 0u64;
        while body.len() < (1 << 20) {
            body.push_str(&format!("\"{i:x}\":{{}},"));
            i += 1;
        }
        body.push_str("\"z\":{}}}");
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let huge = format!(
            "{{\"edge\":{{\"name\":\"{}\"}}}}",
            "x".repeat(MAX_CONFIG as usize)
        );
        for b in [&body, &deep, &huge] {
            // As a manifest, and as the config one names.
            assert!(Fetched::from_bytes(b.as_bytes(), None).is_err());
            let m = serde_json::json!({"config": picket_api::ids::object_id(b.as_bytes())});
            let mut f = Fetched::from_bytes(&serde_json::to_vec(&m).unwrap(), None).unwrap();
            assert!(f.with_config(b.as_bytes().to_vec(), None).is_err());
        }
    }

    #[test]
    fn shape_check_counts_values_not_bytes_in_strings() {
        let at = |n: usize| {
            let items = vec!["0"; n].join(",");
            format!("[{items}]")
        };
        // The root array plus n elements.
        assert!(check_shape(at(MAX_CONFIG_VALUES - 1).as_bytes()).is_ok());
        assert!(check_shape(at(MAX_CONFIG_VALUES).as_bytes()).is_err());
        // Brackets, commas, colons and escaped quotes inside strings aren't structure.
        let s = format!("{{\"k\":\"{}\\\"[,:{{\"}}", "[,:{".repeat(MAX_CONFIG_VALUES));
        assert!(check_shape(s.as_bytes()).is_ok(), "one member");
        let members: Vec<String> = (0..MAX_CONFIG_VALUES).map(|i| format!("\"{i}\":{{}}")).collect();
        assert!(check_shape(format!("{{{}}}", members.join(",")).as_bytes()).is_err());
        assert!(check_shape(b"[[],[],{}]").is_ok());
        assert!(
            check_shape(
                format!("{}{}", "[".repeat(MAX_CONFIG_DEPTH), "]".repeat(MAX_CONFIG_DEPTH)).as_bytes()
            )
            .is_ok()
        );
    }

    #[test]
    fn parse_errors_keep_what_the_schema_says() {
        let r = config_err(br#"{"profiles": "tok"}"#);
        assert!(r.contains("expected a map"), "{r}");
        let r = config_err(br#"{"listeners": [{"proto": "tok"}]}"#);
        assert!(r.contains("expected one of") && !r.contains("tok"), "{r}");
        let r = config_err(br#"{"logging": {"retention_h": -1}}"#);
        assert!(r.contains("line 1") && !r.contains("-1"), "{r}");
    }

    /// The peak RSS a worst-case object within the limits adds while it is verified and parsed:
    /// small beside what the unit's `MemoryMax` leaves over the default bundle budget. Measured in a
    /// child process running only [`memory_probe`], so other tests' allocations don't count.
    #[test]
    fn worst_case_config_objects_parse_in_bounded_memory() {
        let exe = std::env::current_exe().unwrap();
        for shape in ["profiles", "listeners", "zeros", "string"] {
            let out = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "convergence::tests::memory_probe",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("PICKET_MEM_PROBE", shape)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let mib: u64 = text
                .split("peak_mib=")
                .nth(1)
                .and_then(|r| r.split_whitespace().next())
                .unwrap_or_else(|| panic!("no probe output for {shape}: {text}"))
                .parse()
                .unwrap();
            println!("{shape}: {mib} MiB");
            assert!(mib < 96, "{shape}: a parse added {mib} MiB");
        }
    }

    #[test]
    #[ignore = "run by worst_case_config_objects_parse_in_bounded_memory in a child process"]
    fn memory_probe() {
        let Ok(shape) = std::env::var("PICKET_MEM_PROBE") else {
            return;
        };
        let hwm = || {
            let s = std::fs::read_to_string("/proc/self/status").unwrap();
            let kib: u64 = s
                .lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .unwrap()
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap();
            kib >> 10
        };
        // As many values as the shape check lets through, then padded with a string to the byte
        // cap: the most an object within the limits can cost.
        let n = MAX_CONFIG_VALUES - 16;
        let (open, item, close): (&str, &dyn Fn(usize) -> String, &str) = match shape.as_str() {
            "profiles" => ("{\"profiles\":{", &|i| format!("\"{i:x}\":{{}}"), "}"),
            "listeners" => ("{\"listeners\":[", &|_| "{}".to_owned(), "]"),
            "zeros" => ("{\"x\":[", &|_| "0".to_owned(), "]"),
            _ => ("{\"x\":[", &|_| String::new(), "]"),
        };
        let items: Vec<String> = if shape == "string" {
            vec![]
        } else {
            (0..n).map(item).collect()
        };
        let mut body = format!("{open}{}{close},\"pad\":\"", items.join(","));
        drop(items);
        let room = (MAX_CONFIG as usize).saturating_sub(body.len() + 2);
        body.push_str(&"p".repeat(room));
        body.push_str("\"}");
        assert!(body.len() as u64 <= MAX_CONFIG);
        let m = serde_json::json!({"config": picket_api::ids::object_id(body.as_bytes())});
        let m = serde_json::to_vec(&m).unwrap();
        let before = hwm();
        let mut f = Fetched::from_bytes(&m, None).unwrap();
        let r = f.with_config(body.into_bytes(), None);
        assert!(r.is_ok(), "{shape}: {:?}", r.err());
        println!("peak_mib={}", hwm().saturating_sub(before));
    }

    #[test]
    fn applied_lookup_flushes_stay_bounded_to_named_providers() {
        let mut applied: std::collections::BTreeMap<String, String> = (0..MAX_FLUSH_LOOKUPS + 50)
            .map(|i| (format!("p{i:04}"), "0123456789abcdef".to_owned()))
            .collect();
        applied.insert("gone".into(), "0123456789abcdef".into());
        let req = Requests {
            lookup_providers: applied.keys().filter(|k| *k != "gone").cloned().collect(),
            ..Default::default()
        };
        prune_flush_lookups(&mut applied, &req);
        assert_eq!(applied.len(), MAX_FLUSH_LOOKUPS);
        assert!(!applied.contains_key("gone"));
    }

    #[test]
    fn validation_rejects_path_tricks() {
        let with = |b: &str, h: String| {
            let mut c = Desired::default();
            c.bundles.insert(b.into(), h);
            validate(&c)
        };
        assert!(with("../x", "a".repeat(64)).is_err());
        assert!(with("block-common", "short".into()).is_err());
        assert!(with("block-common", "a".repeat(64)).is_ok());
        // Targets that don't check leave the config unable to run, the requests still read.
        let f = manifest_with(
            b"{}",
            serde_json::json!({"bundles": {"../x": "a".repeat(64)}, "requests": {"flush_dns": "0123456789abcdef"}}),
        );
        assert!(matches!(f.config, Some(Err(_))));
        assert!(f.requests.flush.dns.is_some());
    }

    #[test]
    fn only_the_newest_config_is_stored_and_it_verifies() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let mut state = State::default();
        let mut hashes = vec![];
        for i in 0..2 {
            let bytes = serde_json::to_vec(&serde_json::json!({"cache": {"size_mib": i + 1}})).unwrap();
            let h = picket_api::ids::object_id(&bytes);
            store_config_file(&layout, &h, &bytes).unwrap();
            push_config(&mut state, &h);
            hashes.push(h);
        }
        let path = |h: &str| layout.config_dir().join(format!("{h}.json"));
        assert_eq!(state.configs.len(), 1);
        assert_eq!(state.configs[0].hash, hashes[1]);
        delete_unreferenced_configs(&layout, &state);
        assert!(!path(&hashes[0]).exists());
        let m = std::fs::metadata(path(&hashes[1])).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        let (sc, _) = load_stored(&layout, &state).unwrap().unwrap();
        assert_eq!(sc.hash, hashes[1]);
        assert!(load_stored(&layout, &State::default()).unwrap().is_none());
        use std::io::ErrorKind::{InvalidData, NotFound};
        let error = || load_stored(&layout, &state).unwrap_err().kind();
        std::fs::write(path(&hashes[1]), b"{\"tampered\":1}").unwrap();
        assert_eq!(error(), InvalidData);
        std::fs::remove_file(path(&hashes[1])).unwrap();
        assert_eq!(error(), NotFound);
    }

    #[test]
    fn manifest_nat_arrays_are_bounded_before_deserializing() {
        let mut intents = vec![serde_json::json!({"bad": true}); picket_api::unifi_nat::MAX_NAT_INTENTS];
        intents.push(serde_json::json!({
            "key": "k-past-limit",
            "generation": "g1",
            "network": "lan",
            "family": "ipv4",
            "target": "192.168.1.1:53"
        }));
        let mut rules = vec![serde_json::json!({"bad": true}); picket_api::unifi_nat::MAX_NAT_RULES];
        rules.push(serde_json::json!({
            "marker": "0123456789abcdef",
            "key": "k-past-limit",
            "generation": "g1",
            "edge": "e1",
            "network": "lan",
            "family": "ipv4",
            "state": "owned",
            "at": 1
        }));
        let f = manifest_with(
            b"{}",
            serde_json::json!({
                "requests": {
                    "controller_nat": intents,
                    "controller_nat_rules": rules
                }
            }),
        );
        assert!(f.requests.controller.nat.is_empty());
        assert!(f.requests.controller.nat_rules.is_empty());
    }

    #[tokio::test]
    async fn start_from_disk_tries_again_when_the_inventory_drops_meanwhile() {
        use crate::dns::interfaces::{Interfaces, Table};
        use crate::hooks::{Activator, Component};
        use crate::service::{Options, Tuning, start};
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DropOnce {
            dropped: AtomicBool,
            seen: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl Activator for DropOnce {
            async fn activate(&self, edge: &Edge, target: &ActivationTarget) -> Activation {
                self.seen.lock().unwrap().push(target.config_hash.clone());
                if !self.dropped.swap(true, Ordering::SeqCst) {
                    edge.dns.interfaces.mark_unavailable();
                    let ifs = Arc::clone(&edge.dns.interfaces);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        ifs.set(Table::default());
                    });
                    return Activation::Retry {
                        at: Box::new(Component::config()),
                        stage: "resolver loop".into(),
                        reason: "interface inventory is not fresh and complete yet".into(),
                    };
                }
                Activation::Active
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("edge.json");
        let data_dir = dir.path().join("data");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(&cfg_path, b"{}").unwrap();

        let ifs = Interfaces::simulated(Table::default());
        let r = start(
            Options {
                config: Some(cfg_path),
                data_dir: Some(data_dir),
                runtime_dir: run_dir,
            },
            Tuning {
                interfaces: Some(Arc::clone(&ifs)),
                ..Default::default()
            },
            |_| {},
        )
        .await
        .unwrap();

        let bytes = serde_json::to_vec(&serde_json::json!({"cache": {"size_mib": 2}})).unwrap();
        let hash = picket_api::ids::object_id(&bytes);
        store_config_file(&r.edge.layout, &hash, &bytes).unwrap();
        let h = hash.clone();
        r.edge.state.update(move |s| push_config(s, &h)).unwrap();

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        r.edge.hooks.set_activator(Box::new(DropOnce {
            dropped: AtomicBool::new(false),
            seen: Arc::clone(&seen),
        }));

        let selected = start_from_disk(&r.edge).await;
        assert_eq!(selected.as_deref(), Some(hash.as_str()));
        assert_eq!(*seen.lock().unwrap(), [hash.clone(), hash]);
        r.shutdown().await;
    }
}
