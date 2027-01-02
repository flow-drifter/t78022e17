//! Explicit operator cleanup for UniFi resources owned by an edge (`picket-edge cleanup-unifi`).
//!
//! Designed for clean uninstalls and edge removal:
//! - Preview by default (read-only); deletes only with `--yes`.
//! - Deletes tracked `PicketEdge:` NAT rules from `unifi-state.json` by exact `_id`, verifying
//!   each still has the prefix and is the recorded redirect (one that isn't is skipped).
//! - Opt-in `--include-profile-objects` removes `Picket:Default:<id>` and `Picket:Allow:<id>`
//!   client groups and device tags matching known profiles from the stored edge config (only when
//!   explicitly requested, so reinstalling or cleaning NAT rules never wipes client/device
//!   memberships). Unknown or case-variant `Picket:Default:` / `Picket:Allow:` names (such as
//!   `Picket:Default:Default`) are treated as untracked and require `--include-untracked` too.
//! - Surfaces untracked `PicketEdge:` NAT rules; deletes them only when `--include-untracked`
//!   is explicitly passed alongside `--yes`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use http::{Method, StatusCode};

use picket_api::edge_config::EdgeConfig;
use picket_api::unifi::ControllerError;
use picket_api::unifi::{ControllerConfig, NONE_PROFILE, ObjectRole, is_object_id};
use picket_api::unifi_nat::{GoneRules, MAX_NAT_RULES, NatRule, RuleState};
use picket_unifi::Trust;
use picket_unifi::api::{
    CLIENTS, FirewallPolicy, Legacy, WGroup, WSite, WTag, delete_tag_path, firewall_policies_path,
    group_path, groups_path, nat_path, networks_path, sites_path, tags_path,
};
use picket_unifi::client::Origin;
use picket_unifi::ledger::{
    LedgerConsole, LiveResource, ManagedOwner, ResourceKind, StateLedger, TrackedResource, UntrackedResource,
    find_untracked_resources,
};

use crate::ap_guard::read_devices;
use crate::conditions::Conditions;
use crate::core_client::CoreClient;
use crate::fsutil;
use crate::identity;
use crate::logs::LogProducer;
use crate::paths::DataLayout;
use crate::secrets::{self, EdgeSecrets, StoredEnvelope};
use crate::state::StateStore;

use super::client::{ControllerClient, MAX_SMALL, code, decode, error, parse_hex32};
use super::ids::Ids;
use super::read::{self, MAX_META_BYTES};
use super::secret_name;
use super::{dns_firewall, nat};

const MAX_CONFIG_BYTES: u64 = 16 << 20;
const MAX_API_KEY_BYTES: u64 = 4096;
/// An uninstall waits no longer than this for core.
const TELL_CORE_TIMEOUT: Duration = Duration::from_secs(15);
/// UniFi's list can lack an object for a moment. It is read again after this before one counts as gone.
const LIST_AGAIN_AFTER: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Default)]
pub struct CleanupOptions {
    pub yes: bool,
    pub include_untracked: bool,
    pub include_profile_objects: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CleanupReport {
    pub site: String,
    /// What UniFi calls the site and networks.
    pub ids: Ids,
    pub site_id: String,
    pub nat_endpoint_unavailable: bool,
    pub firewall_endpoint_unavailable: bool,
    pub tracked_firewall_to_delete: Vec<TrackedResource>,
    pub tracked_firewall_already_gone: Vec<TrackedResource>,
    pub tracked_firewall_skipped_modified: Vec<TrackedResource>,
    pub tracked_firewall_released: Vec<TrackedResource>,
    pub untracked_firewall: Vec<UntrackedResource>,
    pub tracked_nat_to_delete: Vec<TrackedResource>,
    pub tracked_nat_already_gone: Vec<TrackedResource>,
    pub tracked_nat_skipped_modified: Vec<TrackedResource>,
    pub tracked_nat_released: Vec<TrackedResource>,
    pub untracked_nat: Vec<UntrackedResource>,
    pub known_profile_groups: Vec<(String, String)>,
    pub untracked_profile_groups: Vec<(String, String)>,
    pub known_profile_tags: Vec<(String, String)>,
    pub untracked_profile_tags: Vec<(String, String)>,
    pub deleted_tracked_firewall: usize,
    pub deleted_untracked_firewall: usize,
    pub deleted_tracked_nat: usize,
    pub deleted_untracked_nat: usize,
    pub deleted_profile_groups: usize,
    pub deleted_untracked_profile_groups: usize,
    pub deleted_profile_tags: usize,
    pub deleted_untracked_profile_tags: usize,
}

fn matches_known_profile(name: &str, known_profiles: &BTreeSet<String>) -> bool {
    ObjectRole::of(name).is_some_and(|(role, profile)| {
        !profile.is_empty()
            && ((role == ObjectRole::Profile && profile == NONE_PROFILE) || known_profiles.contains(profile))
    })
}

fn claims_profile_prefix(name: &str) -> bool {
    ManagedOwner::Profile.matches_name(name) || ManagedOwner::Allow.matches_name(name)
}

#[derive(Clone, Debug, Default)]
pub struct ClientOverrides {
    pub controller_url: Option<String>,
    pub api_key_file: Option<std::path::PathBuf>,
    pub insecure_tls: bool,
    pub pin_sha256: Option<String>,
}

/// The stored edge config and its secrets envelopes; `None` if the edge never stored one.
fn load_stored_edge_config(layout: &DataLayout) -> Result<Option<(EdgeConfig, Vec<StoredEnvelope>)>> {
    let store = StateStore::load(&layout.state_json())?;
    let st = store.get();
    let Some(cfg_entry) = st.configs.first() else {
        return Ok(None);
    };
    if !is_object_id(&cfg_entry.hash) {
        bail!("state.json names an invalid edge config");
    }
    let cfg_path = layout.config_dir().join(format!("{}.json", cfg_entry.hash));
    let bytes = fsutil::read_nofollow_bounded(&cfg_path, MAX_CONFIG_BYTES)
        .with_context(|| format!("reading {}", cfg_path.display()))?;
    let parsed: EdgeConfig =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", cfg_path.display()))?;
    Ok(Some((parsed, st.secrets.clone())))
}

/// Whether this edge has nothing in UniFi to clean up: no controller in its config, and no object
/// tracked. A state that can't be read is an error, not "nothing", and so is a missing config after
/// the service moved a damaged state aside ([`StateStore::load_or_reset`]).
pub fn nothing_to_clean(layout: &DataLayout) -> Result<bool> {
    let ledger = StateLedger::load(&layout.unifi_state_json(), ManagedOwner::Edge)?;
    let config = load_stored_edge_config(layout)?;
    let damaged = layout.state_json().with_extension("json.bad");
    if config.is_none() && damaged.try_exists()? {
        bail!(
            "{} was damaged, and this edge has no config from Core since, so what it made in UniFi isn't \
             known; pass --controller-url and --api-key-file",
            damaged.display()
        );
    }
    let controller = config.is_some_and(|(cfg, _)| cfg.unifi.controller.is_some());
    Ok(ledger.resources.is_empty() && !controller)
}

/// Returns the profile IDs known to this edge's stored config (empty when none is stored).
pub fn load_stored_known_profiles(layout: &DataLayout) -> BTreeSet<String> {
    load_stored_edge_config(layout)
        .ok()
        .flatten()
        .map(|(cfg, _)| cfg.profiles.into_keys().collect())
        .unwrap_or_default()
}

fn load_stored_controller_config(layout: &DataLayout) -> Option<(ControllerConfig, Vec<StoredEnvelope>)> {
    let (parsed, secrets) = load_stored_edge_config(layout).ok().flatten()?;
    let ctrl = parsed.unifi.controller?;
    Some((ctrl, secrets))
}

fn resolve_stored_api_key(
    layout: &DataLayout,
    cfg: &ControllerConfig,
    secret_envelopes: &[StoredEnvelope],
) -> Result<String> {
    let name = secret_name(&cfg.api_key)
        .ok_or_else(|| anyhow!("stored controller config has an invalid secret reference"))?;
    let keys = identity::read_secrets_keys(layout);
    let (logs, _rx) = LogProducer::new("cleanup".into(), Default::default());
    let edge_secrets = EdgeSecrets::new(keys, !secret_envelopes.is_empty(), Conditions::new(logs));
    for envelope in secret_envelopes {
        let Some(bytes) = secrets::load(layout, &envelope.id) else {
            continue;
        };
        let Ok(held) = edge_secrets.open(&envelope.id, &bytes, None) else {
            continue;
        };
        let held = held.as_stored(envelope.names.as_ref());
        if !cfg.api_key_revision.is_empty() && held.revisions.get(name) != Some(&cfg.api_key_revision) {
            continue;
        }
        if let Some(val) = held.values.get(name) {
            return Ok(val.clone());
        }
    }
    bail!(
        "could not decrypt the UniFi API key from stored secrets envelopes; \
         pass --api-key-file <PATH> instead"
    );
}

fn parse_pin(pin: &str) -> Result<[u8; 32]> {
    parse_hex32(pin.trim()).ok_or_else(|| anyhow!("--pin-sha256 must be 64 lowercase hex digits"))
}

/// Builds a controller client for `cleanup-unifi` from stored edge state/config/secrets and CLI
/// overrides.
pub fn build_cleanup_client(layout: &DataLayout, overrides: &ClientOverrides) -> Result<ControllerClient> {
    let stored = load_stored_controller_config(layout);
    let ledger = StateLedger::load(&layout.unifi_state_json(), ManagedOwner::Edge)
        .context("loading unifi-state.json")?;

    let url = overrides
        .controller_url
        .clone()
        .or_else(|| stored.as_ref().map(|(c, _)| c.url.clone()))
        .or(ledger.controller_url)
        .ok_or_else(|| {
            anyhow!(
                "no UniFi controller URL found in stored edge config or {}; \
                 pass --controller-url <URL>",
                layout.unifi_state_json().display()
            )
        })?;

    let api_key = if let Some(path) = &overrides.api_key_file {
        let bytes = fsutil::read_bounded(path, MAX_API_KEY_BYTES)
            .with_context(|| format!("reading API key file {}", path.display()))?;
        let key = String::from_utf8(bytes)
            .with_context(|| format!("API key file {} is not UTF-8", path.display()))?
            .trim()
            .to_owned();
        if key.is_empty() {
            bail!("API key file {} is empty", path.display());
        }
        key
    } else if let Some((ctrl, envelopes)) = &stored {
        resolve_stored_api_key(layout, ctrl, envelopes)?
    } else {
        bail!("no stored UniFi controller config found; pass --api-key-file <PATH>");
    };

    if overrides.insecure_tls {
        return ControllerClient::with_trust(&url, &api_key, Trust::Loopback)
            .map_err(|e| anyhow!("{}: {}", e.code, e.detail));
    }
    if let Some(pin) = &overrides.pin_sha256 {
        return ControllerClient::with_trust(&url, &api_key, Trust::Pin(parse_pin(pin)?))
            .map_err(|e| anyhow!("{}: {}", e.code, e.detail));
    }
    if let Some((mut ctrl, _)) = stored {
        ctrl.url = url;
        return ControllerClient::new(&ctrl, &api_key).map_err(|e| anyhow!("{}: {}", e.code, e.detail));
    }
    let fallback = ControllerConfig {
        url,
        mozilla_roots: true,
        ..Default::default()
    };
    ControllerClient::new(&fallback, &api_key).map_err(|e| anyhow!("{}: {}", e.code, e.detail))
}

async fn delete_ignoring_not_found(client: &ControllerClient, path: &str) -> Result<bool> {
    let reply = client
        .call(Method::DELETE, path, None, MAX_SMALL)
        .await
        .map_err(|e| anyhow!("DELETE {path}: {} ({})", e.detail, e.code))?;
    if reply.status == StatusCode::NOT_FOUND {
        return Ok(false);
    }
    if reply.status.is_success() {
        return Ok(true);
    }
    Err(anyhow!("DELETE {path}: HTTP {}", reply.status))
}

async fn optional_get<T: serde::de::DeserializeOwned>(
    client: &ControllerClient,
    path: &str,
) -> Result<Option<T>> {
    match client.get::<T>(path, MAX_META_BYTES).await {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code == code::NOT_FOUND => Ok(None),
        Err(e) => Err(anyhow!("GET {path}: {} ({})", e.detail, e.code)),
    }
}

pub(crate) async fn resolve_single_site(client: &ControllerClient) -> Result<WSite> {
    let sp = sites_path();
    let sites: Vec<WSite> = client
        .get::<Legacy<WSite>>(&sp, MAX_META_BYTES)
        .await
        .map_err(|e| anyhow!("reading UniFi sites: {} ({})", e.detail, e.code))?
        .ok(&sp)
        .map_err(error)
        .map_err(|e| anyhow!("reading UniFi sites: {} ({})", e.detail, e.code))?;
    match sites.as_slice() {
        [one] => Ok(one.clone()),
        [] => bail!("controller lists no site the API key can see"),
        _ => bail!("controller lists multiple sites; refusing ambiguous cleanup"),
    }
}

async fn fetch_live_nat(client: &ControllerClient, site: &str, ids: &Ids) -> Result<Option<Vec<nat::Rule>>> {
    let np = nat_path(site, None);
    let reply = client
        .call(Method::GET, &np, None, MAX_META_BYTES)
        .await
        .map_err(|e| anyhow!("reading NAT rules: {} ({})", e.detail, e.code))?;
    if reply.status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let val = decode(&np, &reply).map_err(|e| anyhow!("decoding NAT rules: {} ({})", e.detail, e.code))?;
    let parsed = nat::parse_list(&np, val, ids)
        .map_err(|e| anyhow!("parsing NAT rules: {} ({})", e.detail, e.code))?;
    Ok(Some(parsed))
}

/// The ids Picket keeps for `site` and its networks, by what UniFi says of their old ones, and the console
/// they are of.
async fn fetch_ids(client: &ControllerClient, site: &WSite) -> Result<(Ids, Option<LedgerConsole>)> {
    let lists = read::SiteLists {
        devices: read_devices(client, &site.name).await?,
        ..Default::default()
    };
    let unread = |e: ControllerError| anyhow!("reading UniFi's networks: {} ({})", e.detail, e.code);
    let (devices, _) = read::site_devices(&lists).map_err(unread)?;
    let gateways: Vec<&str> = read::connected_gateways(&devices).collect();
    let path = networks_path(&site.name, None);
    let networks = read::legacy_list(client, &path, MAX_META_BYTES)
        .await
        .map_err(unread)?;
    let ids = Ids::resolve(site, &networks, None, "", &gateways).map_err(unread)?;
    let console = read::console(&ids.kept(&site.id), &devices);
    Ok((ids, console))
}

/// Gives each tracked NAT rule and firewall policy in `ledger` that UniFi lists under a new id that id.
fn follow_new_ids(ledger: &mut StateLedger, nat: &[nat::Rule], policies: &[FirewallPolicy]) {
    let mut known: BTreeSet<String> = ledger.resources.iter().map(|r| r.unifi_id.clone()).collect();
    for r in &mut ledger.resources {
        let new = match r.kind {
            ResourceKind::NatRule if !nat.iter().any(|l| l.id == r.unifi_id) => nat_identity(r)
                .and_then(|(n, f, t)| nat::renumbered(nat, &r.unifi_id, &known, n, f, t))
                .map(|rule| &rule.id),
            // Another with the marks of a deleted one is a copy.
            ResourceKind::FirewallPolicy if r.logical_key.starts_with(dns_firewall::DELETED) => None,
            ResourceKind::FirewallPolicy if !policies.iter().any(|p| p.id == r.unifi_id) => {
                let marked = r
                    .marker
                    .as_deref()
                    .map(|m| dns_firewall::with_marker(policies, m));
                match marked.as_deref() {
                    Some([one]) if !known.contains(&one.id) => Some(&one.id),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(id) = new {
            r.unifi_id.clone_from(id);
            known.insert(id.clone());
        }
    }
}

/// Whether an object of `kind` that `ledger` tracks isn't `listed`.
fn lacks_tracked(ledger: &StateLedger, kind: ResourceKind, listed: impl Fn(&str) -> bool) -> bool {
    let mut tracked = ledger.resources.iter().filter(|r| r.kind == kind);
    tracked.any(|r| !listed(&r.unifi_id))
}

/// `now`, and what only the `first` of two lists had: the second can lack something too.
fn in_either<T: Clone>(mut now: Vec<T>, first: &[T], id: impl Fn(&T) -> &String) -> Vec<T> {
    let missing = first.iter().filter(|f| !now.iter().any(|n| id(n) == id(f)));
    let missing: Vec<T> = missing.cloned().collect();
    now.extend(missing);
    now
}

async fn fetch_live_firewall_policies(
    client: &ControllerClient,
    site: &str,
) -> Result<Option<(String, Vec<FirewallPolicy>)>> {
    let Some(site_id) = dns_firewall::resolve_integration_site_id(client, site)
        .await
        .map_err(|e| anyhow!("resolving Integration API site: {} ({})", e.detail, e.code))?
    else {
        return Ok(None);
    };
    let Some(policies) = dns_firewall::list_firewall_policies(client, &site_id)
        .await
        .map_err(|e| anyhow!("reading firewall policies: {} ({})", e.detail, e.code))?
    else {
        return Ok(None);
    };
    Ok(Some((site_id, policies)))
}

/// `res` under the name UniFi shows now, for a person to find it by.
fn named(res: TrackedResource, live: &str) -> TrackedResource {
    TrackedResource {
        name: Some(live.to_owned()),
        ..res
    }
}

fn plan_firewall_cleanup(
    ledger: &StateLedger,
    site: &str,
    live_policies: &[FirewallPolicy],
    report: &mut CleanupReport,
) {
    for tracked in ledger
        .resources_in_delete_order()
        .into_iter()
        .filter(|r| r.kind == ResourceKind::FirewallPolicy && r.site.as_deref().is_none_or(|s| s == site))
    {
        match live_policies.iter().find(|p| p.id == tracked.unifi_id) {
            None => report.tracked_firewall_already_gone.push(tracked),
            Some(live) => {
                // What UniFi shows now decides: one incomplete reply may have set `released`.
                if dns_firewall::entry_is_owned(&tracked, live) {
                    report.tracked_firewall_to_delete.push(tracked);
                } else if tracked.released {
                    report.tracked_firewall_released.push(named(tracked, &live.name));
                } else {
                    report
                        .tracked_firewall_skipped_modified
                        .push(named(tracked, &live.name));
                }
            }
        }
    }

    let live_resources: Vec<LiveResource> = live_policies
        .iter()
        .filter(|p| !p.metadata.is_system_defined())
        .map(|p| LiveResource {
            kind: ResourceKind::FirewallPolicy,
            unifi_id: p.id.clone(),
            name: p.name.clone(),
            site: Some(site.to_owned()),
        })
        .collect();
    report.untracked_firewall =
        find_untracked_resources(ManagedOwner::Edge, &[], &live_resources, &ledger.resources);
}

fn parse_nat_logical_key(key: &str) -> Option<(&str, picket_api::unifi_nat::Family)> {
    let rest = key.strip_prefix("nat:")?;
    let (network, fam) = rest.rsplit_once(':')?;
    let family = match fam {
        "ipv4" => picket_api::unifi_nat::Family::Ipv4,
        "ipv6" => picket_api::unifi_nat::Family::Ipv6,
        _ => return None,
    };
    (!network.is_empty()).then_some((network, family))
}

/// The network, family and target of a tracked NAT rule.
fn nat_identity(
    tracked: &TrackedResource,
) -> Option<(&str, picket_api::unifi_nat::Family, std::net::SocketAddr)> {
    let target = tracked.extra.get("target")?.as_str()?.parse().ok()?;
    let (network, family) = parse_nat_logical_key(&tracked.logical_key)?;
    Some((network, family, target))
}

fn tracked_nat_owned(tracked: &TrackedResource, live: &nat::Rule) -> bool {
    nat_identity(tracked)
        .is_some_and(|(network, family, target)| live.matches_cleanup(network, family, target))
}

fn plan_nat_cleanup(ledger: &StateLedger, site: &str, live_nat: &[nat::Rule], report: &mut CleanupReport) {
    for tracked in ledger
        .resources_in_delete_order()
        .into_iter()
        .filter(|r| r.kind == ResourceKind::NatRule && r.site.as_deref() == Some(site))
    {
        match live_nat.iter().find(|r| r.id == tracked.unifi_id) {
            None => report.tracked_nat_already_gone.push(tracked),
            Some(live) => {
                if tracked_nat_owned(&tracked, live) {
                    report.tracked_nat_to_delete.push(tracked);
                } else if tracked.released {
                    report
                        .tracked_nat_released
                        .push(named(tracked, live.description()));
                } else {
                    report
                        .tracked_nat_skipped_modified
                        .push(named(tracked, live.description()));
                }
            }
        }
    }

    let live_resources: Vec<LiveResource> = live_nat
        .iter()
        .map(|r| LiveResource {
            kind: ResourceKind::NatRule,
            unifi_id: r.id.clone(),
            name: r.description().to_owned(),
            site: Some(site.to_owned()),
        })
        .collect();
    report.untracked_nat =
        find_untracked_resources(ManagedOwner::Edge, &[], &live_resources, &ledger.resources);
}

struct ClassifiedProfileObjects {
    known: Vec<(String, String)>,
    untracked: Vec<(String, String)>,
}

fn classify_profile_objects(
    entries: impl Iterator<Item = (String, String)>,
    known_profiles: &BTreeSet<String>,
) -> ClassifiedProfileObjects {
    let mut known_matched: BTreeSet<(String, String)> = BTreeSet::new();
    let mut untracked_matched: BTreeSet<(String, String)> = BTreeSet::new();
    for (id, name) in entries {
        if !is_object_id(&id) || !claims_profile_prefix(&name) {
            continue;
        }
        if matches_known_profile(&name, known_profiles) {
            known_matched.insert((name, id));
        } else {
            untracked_matched.insert((name, id));
        }
    }
    ClassifiedProfileObjects {
        known: known_matched.into_iter().map(|(n, id)| (id, n)).collect(),
        untracked: untracked_matched.into_iter().map(|(n, id)| (id, n)).collect(),
    }
}

async fn scan_profile_objects(
    client: &ControllerClient,
    site: &str,
    known_profiles: &BTreeSet<String>,
    report: &mut CleanupReport,
) -> Result<()> {
    if let Some(groups) = optional_get::<Vec<WGroup>>(client, &groups_path(site)).await? {
        let client_groups = groups
            .into_iter()
            .filter(|g| g.kind == CLIENTS)
            .map(|g| (g.id, g.name));
        let classified = classify_profile_objects(client_groups, known_profiles);
        report.known_profile_groups = classified.known;
        report.untracked_profile_groups = classified.untracked;
    }
    if let Some(tags) = optional_get::<Vec<WTag>>(client, &tags_path(site, None)).await? {
        let tag_items = tags.into_iter().map(|t| (t.id, t.name));
        let classified = classify_profile_objects(tag_items, known_profiles);
        report.known_profile_tags = classified.known;
        report.untracked_profile_tags = classified.untracked;
    }
    Ok(())
}

/// Whether `client` reaches the console `ledger` was recorded on, by another address.
async fn reaches_recorded_console(
    ledger: &StateLedger,
    client: &ControllerClient,
    site_id: &str,
    site: &str,
) -> Result<bool> {
    if ledger.console.is_none() {
        return Ok(false);
    }
    let lists = read::SiteLists {
        devices: read_devices(client, site).await?,
        ..Default::default()
    };
    let (devices, _) = read::site_devices(&lists)
        .map_err(|e| anyhow!("reading UniFi devices: {} ({})", e.detail, e.code))?;
    let console = read::console(site_id, &devices);
    Ok(console.is_some() && console == ledger.console)
}

async fn ensure_ledger_matches_target(
    ledger: &StateLedger,
    state_path: &Path,
    client: &ControllerClient,
    site_id: &str,
    site: &str,
) -> Result<()> {
    if ledger.resources.is_empty() {
        return Ok(());
    }
    if let Some(ref recorded_url) = ledger.controller_url {
        let recorded_origin = Origin::parse(recorded_url).map_err(|e| {
            anyhow!(
                "{} records unparseable controller_url {:?} ({}); refusing cleanup",
                state_path.display(),
                recorded_url,
                e.detail
            )
        })?;
        if &recorded_origin != client.origin()
            && !reaches_recorded_console(ledger, client, site_id, site).await?
        {
            bail!(
                "{} belongs to controller {:?}, refusing cleanup against different controller ({}); \
                 point cleanup at the original controller to preserve tracked IDs",
                state_path.display(),
                recorded_url,
                client.origin().authority
            );
        }
    }
    if let Some(ref recorded_site) = ledger.site
        && recorded_site != site
    {
        bail!(
            "{} belongs to UniFi site {:?}, refusing cleanup against site {:?}",
            state_path.display(),
            recorded_site,
            site
        );
    }
    Ok(())
}

/// The policies as they are now, to tell whether `res` is gone.
async fn relist_policies(
    client: &ControllerClient,
    site_id: &str,
    res: &TrackedResource,
) -> Result<Vec<FirewallPolicy>> {
    dns_firewall::list_firewall_policies(client, site_id)
        .await
        .map_err(|e| anyhow!("reading firewall policies: {} ({})", e.detail, e.code))?
        .ok_or_else(|| {
            anyhow!(
                "firewall policy endpoint became unavailable while verifying deletion of policy {}; preserving ledger entry",
                res.unifi_id
            )
        })
}

/// As [`relist_policies`], for the NAT rules.
async fn relist_nat(
    client: &ControllerClient,
    site: &str,
    ids: &Ids,
    res: &TrackedResource,
) -> Result<Vec<nat::Rule>> {
    fetch_live_nat(client, site, ids).await?.ok_or_else(|| {
        anyhow!(
            "NAT endpoint became unavailable while verifying deletion of rule {}; preserving ledger entry",
            res.unifi_id
        )
    })
}

/// `latest` if it lists `res`, or else the list read `again` after a pause.
async fn listed_or_again<T>(
    latest: Vec<T>,
    res: &TrackedResource,
    id: impl Fn(&T) -> &String,
    again: impl Future<Output = Result<Vec<T>>>,
) -> Result<Vec<T>> {
    if latest.iter().any(|l| *id(l) == res.unifi_id) {
        return Ok(latest);
    }
    tokio::time::sleep(LIST_AGAIN_AFTER).await;
    again.await
}

async fn apply_firewall_cleanup(
    client: &ControllerClient,
    state_path: &Path,
    integration_site_id: Option<&str>,
    initial_live: Option<&[FirewallPolicy]>,
    ledger: &mut StateLedger,
    opts: CleanupOptions,
    report: &mut CleanupReport,
) -> Result<()> {
    let Some(site_id) = integration_site_id else {
        return Ok(());
    };
    if !report.firewall_endpoint_unavailable {
        for gone in &report.tracked_firewall_already_gone {
            let _ = ledger.remove_resource(ResourceKind::FirewallPolicy, &gone.unifi_id);
        }
        let mut latest_live: Vec<FirewallPolicy> = initial_live.unwrap_or_default().to_vec();
        let to_delete = std::mem::take(&mut report.tracked_firewall_to_delete);
        let mut deleted_or_planned = Vec::new();
        for res in to_delete {
            let again = relist_policies(client, site_id, &res);
            latest_live = listed_or_again(latest_live, &res, |p| &p.id, again).await?;
            // Re-verify ownership against the latest live read so an administrator edit landing
            // during multi-policy cleanup is never overwritten or deleted.
            match latest_live.iter().find(|p| p.id == res.unifi_id) {
                None => {
                    let _ = ledger.remove_resource(ResourceKind::FirewallPolicy, &res.unifi_id);
                    ledger
                        .save_or_remove_atomic(state_path, 0o640)
                        .with_context(|| format!("updating {}", state_path.display()))?;
                    report.tracked_firewall_already_gone.push(res);
                    continue;
                }
                Some(live) => {
                    if !dns_firewall::entry_is_owned(&res, live) {
                        report
                            .tracked_firewall_skipped_modified
                            .push(named(res, &live.name));
                        continue;
                    }
                }
            }
            deleted_or_planned.push(res.clone());
            let deleted =
                delete_ignoring_not_found(client, &firewall_policies_path(site_id, Some(&res.unifi_id)))
                    .await?;
            if deleted {
                let fresh = relist_policies(client, site_id, &res).await?;
                if fresh.iter().any(|p| p.id == res.unifi_id) {
                    bail!(
                        "controller returned success for DELETE of firewall policy {} but the policy is still listed; \
                         preserving ledger entry",
                        res.unifi_id
                    );
                }
                latest_live = fresh;
                report.deleted_tracked_firewall += 1;
                // Its record goes with the second list: `forget_deleted`.
                continue;
            }
            let _ = ledger.remove_resource(ResourceKind::FirewallPolicy, &res.unifi_id);
            ledger
                .save_or_remove_atomic(state_path, 0o640)
                .with_context(|| format!("updating {}", state_path.display()))?;
        }
        report.tracked_firewall_to_delete = deleted_or_planned;
        if !report.tracked_firewall_already_gone.is_empty() || !report.tracked_firewall_to_delete.is_empty() {
            ledger
                .save_or_remove_atomic(state_path, 0o640)
                .with_context(|| format!("updating {}", state_path.display()))?;
        }
    }

    if opts.include_untracked {
        for item in &report.untracked_firewall {
            if delete_ignoring_not_found(client, &firewall_policies_path(site_id, Some(&item.unifi_id)))
                .await?
            {
                report.deleted_untracked_firewall += 1;
            }
        }
    }
    Ok(())
}

async fn apply_nat_cleanup(
    client: &ControllerClient,
    state_path: &Path,
    site: &str,
    initial_live: Option<&[nat::Rule]>,
    ledger: &mut StateLedger,
    opts: CleanupOptions,
    report: &mut CleanupReport,
) -> Result<()> {
    if !report.nat_endpoint_unavailable {
        for gone in &report.tracked_nat_already_gone {
            let _ = ledger.remove_resource(ResourceKind::NatRule, &gone.unifi_id);
        }
        let mut latest_live: Vec<nat::Rule> = initial_live.unwrap_or_default().to_vec();
        let to_delete = std::mem::take(&mut report.tracked_nat_to_delete);
        let mut deleted_or_planned = Vec::new();
        for res in to_delete {
            let again = relist_nat(client, site, &report.ids, &res);
            latest_live = listed_or_again(latest_live, &res, |r| &r.id, again).await?;
            match latest_live.iter().find(|r| r.id == res.unifi_id) {
                None => {
                    let _ = ledger.remove_resource(ResourceKind::NatRule, &res.unifi_id);
                    ledger
                        .save_or_remove_atomic(state_path, 0o640)
                        .with_context(|| format!("updating {}", state_path.display()))?;
                    report.tracked_nat_already_gone.push(res);
                    continue;
                }
                Some(live) if !tracked_nat_owned(&res, live) => {
                    report
                        .tracked_nat_skipped_modified
                        .push(named(res, live.description()));
                    continue;
                }
                Some(_) => {}
            }
            deleted_or_planned.push(res.clone());
            let deleted = delete_ignoring_not_found(client, &nat_path(site, Some(&res.unifi_id))).await?;
            if deleted {
                // UniFi can return 2xx while leaving the rule listed; confirm absence via a fresh
                // list before removing the tracked ID from the ledger (matching nat.rs).
                let fresh = relist_nat(client, site, &report.ids, &res).await?;
                if fresh.iter().any(|r| r.id == res.unifi_id) {
                    bail!(
                        "controller returned success for DELETE of NAT rule {} but the rule is still listed; \
                         preserving ledger entry",
                        res.unifi_id
                    );
                }
                latest_live = fresh;
                report.deleted_tracked_nat += 1;
                continue;
            }
            let _ = ledger.remove_resource(ResourceKind::NatRule, &res.unifi_id);
            ledger
                .save_or_remove_atomic(state_path, 0o640)
                .with_context(|| format!("updating {}", state_path.display()))?;
        }
        report.tracked_nat_to_delete = deleted_or_planned;
        if !report.tracked_nat_already_gone.is_empty() || !report.tracked_nat_to_delete.is_empty() {
            ledger
                .save_or_remove_atomic(state_path, 0o640)
                .with_context(|| format!("updating {}", state_path.display()))?;
        }
    }

    if opts.include_untracked {
        for item in &report.untracked_nat {
            if delete_ignoring_not_found(client, &nat_path(site, Some(&item.unifi_id))).await? {
                report.deleted_untracked_nat += 1;
            }
        }
    }
    Ok(())
}

/// Takes the records of what was deleted out of `ledger` once a second list, read after a pause, lacks it too: UniFi
/// can answer 2xx and keep an object, and one list can lack it for a moment. One pause for all of them: until the
/// uninstall ends, DNS can be blocked.
async fn forget_deleted(
    client: &ControllerClient,
    state_path: &Path,
    site: &str,
    integration_site_id: Option<&str>,
    ledger: &mut StateLedger,
    report: &mut CleanupReport,
) -> Result<()> {
    let recorded = |planned: &[TrackedResource]| -> Vec<TrackedResource> {
        let still = |p: &&TrackedResource| {
            let same = |r: &TrackedResource| r.kind == p.kind && r.unifi_id == p.unifi_id;
            ledger.resources.iter().any(same)
        };
        planned.iter().filter(still).cloned().collect()
    };
    let policies = recorded(&report.tracked_firewall_to_delete);
    let rules = recorded(&report.tracked_nat_to_delete);
    if policies.is_empty() && rules.is_empty() {
        return Ok(());
    }
    tokio::time::sleep(LIST_AGAIN_AFTER).await;
    let mut listed: BTreeSet<String> = BTreeSet::new();
    if let (Some(first), Some(site_id)) = (policies.first(), integration_site_id) {
        let live = relist_policies(client, site_id, first).await?;
        listed.extend(live.into_iter().map(|p| p.id));
    }
    if let Some(first) = rules.first() {
        let live = relist_nat(client, site, &report.ids, first).await?;
        listed.extend(live.into_iter().map(|r| r.id));
    }
    let (kept, gone): (Vec<_>, Vec<_>) = policies
        .into_iter()
        .chain(rules)
        .partition(|r| listed.contains(&r.unifi_id));
    for r in &gone {
        let _ = ledger.remove_resource(r.kind, &r.unifi_id);
    }
    ledger
        .save_or_remove_atomic(state_path, 0o640)
        .with_context(|| format!("updating {}", state_path.display()))?;
    if !kept.is_empty() {
        let policies = kept
            .iter()
            .filter(|r| r.kind == ResourceKind::FirewallPolicy)
            .count();
        report.deleted_tracked_firewall -= policies;
        report.deleted_tracked_nat -= kept.len() - policies;
        let kept: Vec<&str> = kept.iter().map(|r| r.unifi_id.as_str()).collect();
        bail!(
            "controller returned success for DELETE of {} but lists it again; preserving ledger entry",
            kept.join(", ")
        );
    }
    Ok(())
}

async fn delete_id_list(
    client: &ControllerClient,
    items: &[(String, String)],
    path_for: impl Fn(&str) -> String,
) -> Result<usize> {
    let mut deleted = 0;
    for (id, _) in items {
        if delete_ignoring_not_found(client, &path_for(id)).await? {
            deleted += 1;
        }
    }
    Ok(deleted)
}

async fn apply_profile_cleanup(
    client: &ControllerClient,
    site: &str,
    opts: CleanupOptions,
    report: &mut CleanupReport,
) -> Result<()> {
    if !opts.include_profile_objects {
        return Ok(());
    }
    report.deleted_profile_groups += delete_id_list(client, &report.known_profile_groups, |id| {
        group_path(site, Some(id))
    })
    .await?;
    report.deleted_profile_tags +=
        delete_id_list(client, &report.known_profile_tags, delete_tag_path).await?;
    if opts.include_untracked {
        report.deleted_untracked_profile_groups +=
            delete_id_list(client, &report.untracked_profile_groups, |id| {
                group_path(site, Some(id))
            })
            .await?;
        report.deleted_untracked_profile_tags +=
            delete_id_list(client, &report.untracked_profile_tags, delete_tag_path).await?;
    }
    Ok(())
}

/// Inspects (and with `opts.yes`, removes) Picket-managed UniFi resources on the controller.
pub async fn run_cleanup(
    client: &ControllerClient,
    state_path: &Path,
    known_profiles: &BTreeSet<String>,
    opts: CleanupOptions,
) -> Result<CleanupReport> {
    let mut ledger = StateLedger::load(state_path, ManagedOwner::Edge)
        .with_context(|| format!("loading {}", state_path.display()))?;
    let wire_site = resolve_single_site(client).await?;
    let (ids, console) = fetch_ids(client, &wire_site).await?;
    let (site_id, site) = (ids.kept(&wire_site.id), wire_site.name);
    ensure_ledger_matches_target(&ledger, state_path, client, &site_id, &site).await?;
    let mut live_firewall = fetch_live_firewall_policies(client, &site).await?;
    if let Some((_, first)) = &live_firewall
        && lacks_tracked(&ledger, ResourceKind::FirewallPolicy, |id| {
            first.iter().any(|p| p.id == id)
        })
    {
        tokio::time::sleep(LIST_AGAIN_AFTER).await;
        let again = fetch_live_firewall_policies(client, &site).await?;
        live_firewall = again.map(|(id, now)| (id, in_either(now, first, |p| &p.id)));
    }
    let mut live_nat = fetch_live_nat(client, &site, &ids).await?;
    if let Some(first) = &live_nat
        && lacks_tracked(&ledger, ResourceKind::NatRule, |id| {
            first.iter().any(|r| r.id == id)
        })
    {
        tokio::time::sleep(LIST_AGAIN_AFTER).await;
        let again = fetch_live_nat(client, &site, &ids).await?;
        live_nat = again.map(|now| in_either(now, first, |r| &r.id));
    }
    // The edge may not have run since UniFi gave its rules new ids. A copy of the site on another console has
    // the same rules.
    if console.is_some() && console == ledger.console {
        let policies = live_firewall.as_ref().map(|(_, p)| p.as_slice());
        follow_new_ids(
            &mut ledger,
            live_nat.as_deref().unwrap_or_default(),
            policies.unwrap_or_default(),
        );
    }

    let mut report = CleanupReport {
        site: site.clone(),
        ids,
        site_id,
        nat_endpoint_unavailable: live_nat.is_none(),
        firewall_endpoint_unavailable: live_firewall.is_none(),
        ..Default::default()
    };

    if let Some((_, ref live_policies)) = live_firewall {
        plan_firewall_cleanup(&ledger, &site, live_policies, &mut report);
    }
    if let Some(ref live_nat) = live_nat {
        plan_nat_cleanup(&ledger, &site, live_nat, &mut report);
    }
    scan_profile_objects(client, &site, known_profiles, &mut report).await?;

    if !opts.yes {
        return Ok(report);
    }

    let integration_site_id = live_firewall.as_ref().map(|(id, _)| id.as_str());
    let initial_live_fw = live_firewall.as_ref().map(|(_, p)| p.as_slice());
    let deleted = async {
        apply_firewall_cleanup(
            client,
            state_path,
            integration_site_id,
            initial_live_fw,
            &mut ledger,
            opts,
            &mut report,
        )
        .await?;
        apply_nat_cleanup(
            client,
            state_path,
            &site,
            live_nat.as_deref(),
            &mut ledger,
            opts,
            &mut report,
        )
        .await?;
        forget_deleted(
            client,
            state_path,
            &site,
            integration_site_id,
            &mut ledger,
            &mut report,
        )
        .await
    };
    let deleted = deleted.await;
    deleted.with_context(|| {
        let (policies, rules) = (report.deleted_tracked_firewall, report.deleted_tracked_nat);
        format!("deleted {policies} tracked firewall policies and {rules} tracked NAT rules, then stopped")
    })?;
    apply_profile_cleanup(client, &site, opts, &mut report).await?;
    Ok(report)
}

/// Tells core which NAT rules are gone after a cleanup with `yes`: the edge is stopped, so no
/// heartbeat will. Returns how many of this edge's rules core still lists; `None` when the edge
/// knows of no rule.
pub async fn tell_core(
    unifi: &ControllerClient,
    layout: &DataLayout,
    overrides: &ClientOverrides,
    report: &CleanupReport,
    core: impl FnOnce() -> Result<CoreClient>,
) -> Result<Option<u32>> {
    let state = StateStore::load(&layout.state_json())?.get();
    let known: Vec<&NatRule> = state
        .unifi_nat
        .values()
        .chain(state.applied.controller_nat_rules.values())
        .collect();
    if known.is_empty() {
        return Ok(None);
    }
    let live = fetch_live_nat(unifi, &report.site, &report.ids).await?;
    let stored = load_stored_controller_config(layout);
    // Another address or trust may reach another console, even one with the same site and rules
    // (restored from a backup): it proves nothing.
    let same_console =
        overrides.controller_url.is_none() && overrides.pin_sha256.is_none() && !overrides.insecure_tls;
    let mut rules = BTreeMap::new();
    if same_console && let (Some(live), Some((cfg, _))) = (live, stored) {
        for r in known.into_iter().filter(|r| r.generation == cfg.generation) {
            // Left out of a record that Core has, where a later pass couldn't read the rules. The ledger has it.
            let gone = report.tracked_nat_already_gone.iter();
            let recorded = gone
                .filter(|g| g.marker.as_ref() == Some(&r.marker))
                .find_map(nat_identity);
            let target = r.target.or(recorded.map(|(.., target)| target));
            let listed = |id: &String| {
                // This list can lack one that the cleanup saw and left alone, maybe under a new id.
                let mut left = report
                    .tracked_nat_skipped_modified
                    .iter()
                    .chain(&report.tracked_nat_released);
                // Which of several it is now isn't known, but one of them may be it.
                let new = |t| {
                    nat::maybe_renumbered(&live, id, &r.network, r.family, t)
                        .next()
                        .is_some()
                };
                left.any(|l| l.unifi_id == *id || l.marker.as_ref() == Some(&r.marker))
                    || live.iter().any(|l| l.id == *id)
                    || target.is_some_and(new)
            };
            if r.rule_id.as_ref().is_some_and(|id| !listed(id)) {
                let gone = NatRule {
                    state: RuleState::Removed,
                    error: None,
                    ..r.clone()
                };
                rules.insert(r.marker.clone(), gone);
            }
        }
    }
    let core = core()?;
    // Core takes no more than this many at a time. With none it still says how many it lists.
    loop {
        let next = rules.keys().nth(MAX_NAT_RULES).cloned();
        let rest = next.map(|k| rules.split_off(&k));
        let site = report.site_id.clone();
        let body = super::gzip(&serde_json::to_vec(&GoneRules { site, rules })?)?;
        let ack = tokio::time::timeout(TELL_CORE_TIMEOUT, core.post_unifi_nat_gone(body))
            .await
            .context("no answer in time")??;
        match rest {
            Some(more) => rules = more,
            None => return Ok(Some(ack.left)),
        }
    }
}

/// Why a cleanup that deleted all it may still isn't finished: a NAT rule that can send clients'
/// DNS to this edge or a policy that can block it is left, or an endpoint that didn't answer hides tracked objects.
pub fn unfinished(report: &CleanupReport, opts: CleanupOptions, state_path: &Path) -> Result<Option<String>> {
    let ledger = StateLedger::load(state_path, ManagedOwner::Edge)?;
    let hidden = |kind| ledger.resources.iter().any(|r| r.kind == kind);
    if (report.nat_endpoint_unavailable && hidden(ResourceKind::NatRule))
        || (report.firewall_endpoint_unavailable && hidden(ResourceKind::FirewallPolicy))
    {
        return Ok(Some(
            "UniFi didn't list the rules this edge tracks, so they weren't deleted".into(),
        ));
    }
    let mut left: Vec<String> = report
        .tracked_nat_skipped_modified
        .iter()
        .chain(&report.tracked_nat_released)
        .chain(&report.tracked_firewall_skipped_modified)
        .chain(&report.tracked_firewall_released)
        .map(|r| format!("{:?} ({})", r.name.as_deref().unwrap_or_default(), r.unifi_id))
        .collect();
    if !opts.include_untracked {
        left.extend(
            report
                .untracked_nat
                .iter()
                .chain(&report.untracked_firewall)
                .map(|u| format!("{:?} ({})", u.name, u.unifi_id)),
        );
    }
    Ok((!left.is_empty()).then(|| {
        format!(
            "these NAT rules and firewall policies may still send DNS to this edge or block it, and Picket \
             won't delete them because somebody changed them or it doesn't track them: {}. Look at each in \
             UniFi and delete it if it does",
            left.join(", ")
        )
    }))
}

#[cfg(test)]
mod tests {
    use picket_unifi::ledger::LedgerConsole;
    use picket_unifi::testkit::{KEY, Server, Site};
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn cleanup_unifi_previews_deletes_tracked_and_profiles_and_protects_modified_and_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: Some(vec![
                json!({
                    "_id": "nat_tracked_ok",
                    "type": "DNAT",
                    "description": "PicketEdge:DNS:LAN1:IPv4",
                    "in_interface": "lan1",
                    "ip_version": "IPV4",
                    "protocol": "tcp_udp",
                    "ip_address": "192.0.2.1",
                    "port": "5353",
                    "destination_filter": {"port": "53"},
                    "rule_index": 1,
                }),
                json!({
                    "_id": "nat_tracked_edited",
                    "type": "DNAT",
                    "description": "Admin customized rule",
                    "in_interface": "lan2",
                    "ip_version": "IPV4",
                    "protocol": "tcp_udp",
                    "destination_filter": {"port": "53"},
                    "rule_index": 2,
                }),
                json!({
                    "_id": "nat_untracked_edge",
                    "type": "DNAT",
                    "description": "PicketEdge:DNS:Guest:IPv4",
                    "in_interface": "lan9",
                    "ip_version": "IPV4",
                    "protocol": "tcp_udp",
                    "destination_filter": {"port": "53"},
                    "rule_index": 3,
                }),
                json!({
                    "_id": "nat_guard",
                    "type": "SNAT",
                    "description": "PicketGuard:Block GW",
                    "rule_index": 4,
                }),
            ]),
            groups: vec![
                json!({"id": "grp_profile", "name": "Picket:Default:kids", "type": "CLIENTS", "members": []}),
                json!({"id": "grp_allow", "name": "Picket:Allow:kids", "type": "CLIENTS", "members": []}),
                json!({"id": "grp_unknown", "name": "Picket:Default:Default", "type": "CLIENTS", "members": []}),
                json!({"id": "grp_admin", "name": "Family Devices", "type": "CLIENTS", "members": []}),
            ],
            tags: Some(vec![
                json!({"_id": "tag_profile", "name": "Picket:Default:kids", "member_device_macs": []}),
                json!({"_id": "tag_allow", "name": "Picket:Allow:kids", "member_device_macs": []}),
                json!({"_id": "tag_unknown", "name": "Picket:Allow:Default", "member_device_macs": []}),
                json!({"_id": "tag_admin", "name": "Core Switches", "member_device_macs": []}),
            ]),
            ..Site::default()
        };
        let server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();
        let known_profiles = BTreeSet::from(["kids".to_owned()]);

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_tracked_ok".into(),
            name: Some("PicketEdge:DNS:LAN1:IPv4".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan2:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_tracked_edited".into(),
            name: Some("PicketEdge:DNS:LAN2:IPv4".into()),
            site: Some("default".into()),
            marker: Some("1111111111111111".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan3:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_already_gone".into(),
            name: Some("PicketEdge:DNS:LAN3:IPv4".into()),
            site: Some("default".into()),
            marker: Some("2222222222222222".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        // 1. Dry-run preview makes zero writes.
        let preview = run_cleanup(&client, &state_path, &known_profiles, CleanupOptions::default())
            .await
            .unwrap();
        assert_eq!(preview.tracked_nat_to_delete.len(), 1);
        assert_eq!(preview.tracked_nat_already_gone.len(), 1);
        assert_eq!(preview.tracked_nat_skipped_modified.len(), 1);
        assert_eq!(preview.untracked_nat.len(), 1);
        assert_eq!(preview.known_profile_groups.len(), 2);
        assert_eq!(preview.untracked_profile_groups.len(), 1);
        assert_eq!(preview.known_profile_tags.len(), 2);
        assert_eq!(preview.untracked_profile_tags.len(), 1);
        assert_eq!(server.with(|st| st.sites[0].nat.as_ref().unwrap().len()), 4);

        // 2. --yes alone deletes ONLY tracked NAT rules; profile objects and untracked rules stay.
        let nat_only = run_cleanup(
            &client,
            &state_path,
            &known_profiles,
            CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(nat_only.deleted_tracked_nat, 1);
        assert_eq!(nat_only.deleted_untracked_nat, 0);
        assert_eq!(nat_only.deleted_profile_groups, 0);
        assert_eq!(nat_only.deleted_profile_tags, 0);
        server.with(|st| {
            let s = &st.sites[0];
            assert_eq!(s.groups.len(), 4);
            assert_eq!(s.tags.as_ref().unwrap().len(), 4);
        });

        // 3. --yes --include-profile-objects deletes ONLY known profile groups/tags; unknown
        // `Picket:Default:Default` / `Picket:Allow:Default` and admin objects stay untouched.
        let with_profiles = run_cleanup(
            &client,
            &state_path,
            &known_profiles,
            CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(with_profiles.deleted_profile_groups, 2);
        assert_eq!(with_profiles.deleted_untracked_profile_groups, 0);
        assert_eq!(with_profiles.deleted_profile_tags, 2);
        assert_eq!(with_profiles.deleted_untracked_profile_tags, 0);
        server.with(|st| {
            let s = &st.sites[0];
            let g_ids: Vec<&str> = s.groups.iter().map(|g| g["id"].as_str().unwrap()).collect();
            assert_eq!(g_ids, vec!["grp_unknown", "grp_admin"]);
            let t_ids: Vec<&str> = s
                .tags
                .as_ref()
                .unwrap()
                .iter()
                .map(|t| t["_id"].as_str().unwrap())
                .collect();
            assert_eq!(t_ids, vec!["tag_unknown", "tag_admin"]);
        });

        // 4. --yes --include-untracked --include-profile-objects removes untracked PicketEdge NAT
        // rules and unknown Picket:Default:/Allow: objects, never touching PicketGuard or admin objects.
        let cleaned_untracked = run_cleanup(
            &client,
            &state_path,
            &known_profiles,
            CleanupOptions {
                yes: true,
                include_untracked: true,
                include_profile_objects: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(cleaned_untracked.deleted_untracked_nat, 1);
        assert_eq!(cleaned_untracked.deleted_untracked_profile_groups, 1);
        assert_eq!(cleaned_untracked.deleted_untracked_profile_tags, 1);
        server.with(|st| {
            let s = &st.sites[0];
            let nat_ids: Vec<&str> = s
                .nat
                .as_ref()
                .unwrap()
                .iter()
                .map(|r| r["_id"].as_str().unwrap())
                .collect();
            assert_eq!(nat_ids, vec!["nat_tracked_edited", "nat_guard"]);
            assert_eq!(s.groups.len(), 1);
            assert_eq!(s.groups[0]["id"], "grp_admin");
            assert_eq!(s.tags.as_ref().unwrap().len(), 1);
            assert_eq!(s.tags.as_ref().unwrap()[0]["_id"], "tag_admin");
        });
    }

    #[tokio::test]
    async fn cleanup_unifi_preserves_ledger_when_nat_endpoint_returns_404() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        // Site with `nat: None` causes GET /v2/api/site/default/nat to return 404.
        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: None,
            ..Site::default()
        };
        let server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_keep_me".into(),
            name: Some("PicketEdge:DNS[0123456789abcdef]".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let report = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert!(report.nat_endpoint_unavailable);
        assert!(report.tracked_nat_already_gone.is_empty());

        let after = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(after.resources.len(), 1);
        assert_eq!(after.resources[0].unifi_id, "nat_keep_me");
    }

    /// UniFi gave everything new ids while the edge didn't run: the cleanup still finds the edge's redirect and
    /// deletes it, also if the console has another address by now, and keeps its hands off the same rule on another
    /// console.
    #[tokio::test]
    async fn cleanup_unifi_finds_its_redirect_under_a_new_id() {
        const SITE: &str = "000000000000000000000051";
        const LAN: &str = "0000000000000000000000a1";
        const RULE: &str = "0000000000000000000000b2";
        let clean = async |same_console: bool, same_address: bool| {
            let tmp = tempfile::tempdir().unwrap();
            let state_path = tmp.path().join("unifi-state.json");
            let mut site = Site {
                id: SITE.into(),
                name: "default".into(),
                role: "admin".into(),
                networks: vec![
                    json!({"_id": LAN, "name": "LAN", "purpose": "corporate", "enabled": true,
                    "ip_subnet": "192.0.2.1/24"}),
                ],
                devices: vec![
                    json!({"_id": "gateway", "mac": "02:00:00:00:00:01", "name": "Gateway",
                    "type": "udm", "adopted": true, "state": 1}),
                ],
                nat: Some(vec![
                    json!({"_id": RULE, "type": "DNAT", "description": "PicketEdge:DNS:LAN:IPv4",
                    "enabled": true, "in_interface": LAN, "ip_version": "IPV4", "protocol": "tcp_udp",
                    "ip_address": "192.0.2.1", "port": "5353",
                    "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "53"}, "rule_index": 1}),
                ]),
                ..Site::default()
            };
            site.to_network_11();
            let server = Server::start(vec![site], Duration::ZERO).await;
            let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

            let mut ledger = StateLedger::new(ManagedOwner::Edge);
            ledger.controller_url = Some(if same_address {
                server.url()
            } else {
                "https://192.0.2.9".into()
            });
            ledger.site = Some("default".into());
            ledger.console = Some(LedgerConsole {
                site_id: SITE.into(),
                gateway_mac: if same_console {
                    "02:00:00:00:00:01"
                } else {
                    "02:00:00:00:00:02"
                }
                .into(),
            });
            ledger.record_resource(TrackedResource {
                logical_key: format!("nat:{LAN}:ipv4"),
                kind: ResourceKind::NatRule,
                unifi_id: RULE.into(),
                name: Some("PicketEdge:DNS:LAN:IPv4".into()),
                site: Some("default".into()),
                marker: Some("0123456789abcdef".into()),
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
            });
            ledger.save_atomic(&state_path, 0o640).unwrap();

            let opts = CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: false,
            };
            let done = run_cleanup(&client, &state_path, &BTreeSet::new(), opts)
                .await
                .unwrap();
            let left = server.with(|s| s.sites[0].nat.as_ref().unwrap().len());
            let (deleted, gone) = (done.deleted_tracked_nat, done.tracked_nat_already_gone.len());
            let want = if same_console { (0, 1, 0) } else { (1, 0, 1) };
            assert_eq!(
                (left, deleted, gone),
                want,
                "same console: {same_console}, address: {same_address}"
            );
            assert!(!state_path.exists(), "nothing is tracked any more");
        };
        tokio::join!(clean(true, true), clean(true, false), clean(false, true));
    }

    /// Cleans up after an edge that recorded the policies `fp-gw` and `fp-ext` and the redirect `nat1`, where UniFi
    /// has `policies` (id and mark). Returns the ids of the policies that are left and the report.
    async fn clean_policies(
        policies: &[(&str, &str)],
        same_console: bool,
        unlisted_after: &[(&str, usize)],
    ) -> (Vec<String>, CleanupReport) {
        let (left, report, recorded) = try_clean_policies(policies, same_console, unlisted_after, None).await;
        let report = report.unwrap();
        assert!(recorded.is_empty(), "{recorded:?}");
        assert_eq!(report.deleted_tracked_nat, 1);
        (left, report)
    }

    /// As [`clean_policies`], where UniFi says that it deleted `kept` and keeps it. Returns the ids on record, too.
    async fn try_clean_policies(
        policies: &[(&str, &str)],
        same_console: bool,
        unlisted_after: &[(&str, usize)],
        kept: Option<&str>,
    ) -> (Vec<String>, Result<CleanupReport>, Vec<String>) {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let mut site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            devices: vec![
                json!({"_id": "gateway", "mac": "02:00:00:00:00:01", "name": "Gateway", "type": "udm",
                "adopted": true, "state": 1}),
            ],
            nat: Some(vec![
                json!({"_id": "nat1", "type": "DNAT", "description": "PicketEdge:DNS:LAN1:IPv4",
                "in_interface": "lan1", "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.0.2.1",
                "port": "5353", "destination_filter": {"port": "53"}, "rule_index": 1}),
            ]),
            ..Site::default()
        };
        site.enable_zone_firewall();
        let policy = |(id, mark): &(&str, &str)| {
            json!({"id": id, "enabled": true, "name": "PicketEdge:DNS:Internal",
                "description": format!("PicketEdge:DNSFW[{mark}]"), "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"}, "destination": {"zoneId": "zone-gateway"},
                "metadata": {"origin": "USER_DEFINED"}})
        };
        site.firewall_policies = policies.iter().map(policy).collect();
        let server = Server::start(vec![site], Duration::ZERO).await;
        let unlisted = unlisted_after.iter().map(|(id, n)| ((*id).to_owned(), *n));
        server.with(|s| {
            s.unlisted_after = unlisted.collect();
            s.keep_deleted = kept.map(str::to_owned).into_iter().collect();
        });
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.console = Some(LedgerConsole {
            site_id: "site1".into(),
            gateway_mac: format!("02:00:00:00:00:0{}", if same_console { 1 } else { 2 }),
        });
        let record = |kind, id: &str, key: &str, marker: &str| TrackedResource {
            logical_key: key.into(),
            kind,
            unifi_id: id.into(),
            name: None,
            site: Some("default".into()),
            marker: Some(marker.into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
        };
        use ResourceKind::{FirewallPolicy as Policy, NatRule as Rule};
        ledger.record_resource(record(Policy, "fp-gw", "dns_fw:gateway_dns:z", "gw:z"));
        ledger.record_resource(record(Policy, "fp-ext", "dns_fw:external_dns:z", "ext:z"));
        ledger.record_resource(record(Rule, "nat1", "nat:lan1:ipv4", "0123456789abcdef"));
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let opts = CleanupOptions {
            yes: true,
            ..Default::default()
        };
        let report = run_cleanup(&client, &state_path, &BTreeSet::new(), opts).await;
        let id = |p: &serde_json::Value| p["id"].as_str().unwrap().to_owned();
        let left = server.with(|s| s.sites[0].firewall_policies.iter().map(id).collect());
        let recorded = StateLedger::load(&state_path, ManagedOwner::Edge)
            .unwrap()
            .resources;
        (left, report, recorded.into_iter().map(|r| r.unifi_id).collect())
    }

    /// UniFi answers that it deleted a policy or a rule, keeps it, and its next list lacks it: the one after that
    /// shows it, so it stays on record and the cleanup fails.
    #[tokio::test]
    async fn cleanup_unifi_keeps_the_record_of_what_unifi_kept() {
        let policies = [("fp-gw", "gw:z"), ("fp-ext", "ext:z")];
        let (policy, rule) = tokio::join!(
            // Listed at the start and once `fp-ext` is deleted.
            try_clean_policies(&policies, true, &[("fp-gw", 2)], Some("fp-gw")),
            try_clean_policies(&policies, true, &[("nat1", 1)], Some("nat1")),
        );
        for ((_, report, recorded), kept, deleted) in [
            (policy, "fp-gw", "1 tracked firewall policies and 1"),
            (rule, "nat1", "2 tracked firewall policies and 0"),
        ] {
            let e = format!("{:#}", report.unwrap_err());
            assert!(e.contains(kept) && e.contains("lists it again"), "{e}");
            assert!(
                e.starts_with(&format!("deleted {deleted} tracked NAT rules")),
                "{e}"
            );
            assert_eq!(recorded, [kept]);
        }
    }

    /// UniFi gave the policies new ids while the edge didn't run. Only the one policy with a recorded mark is the
    /// edge's, and only on the console it was recorded on.
    #[tokio::test]
    async fn cleanup_unifi_finds_its_policies_under_new_ids() {
        let new_ids = [("new-gw", "gw:z"), ("new-ext", "ext:z")];
        let with_a_copy = [("new-gw", "gw:z"), ("copy", "gw:z"), ("new-ext", "ext:z")];
        let (renamed, copied, copied_and_unlisted, elsewhere) = tokio::join!(
            clean_policies(&new_ids, true, &[]),
            clean_policies(&with_a_copy, true, &[]),
            clean_policies(&with_a_copy, true, &[("new-gw", 1)]),
            clean_policies(&new_ids, false, &[]),
        );
        assert_eq!(renamed.0, [""; 0]);
        assert_eq!(renamed.1.deleted_tracked_firewall, 2);
        assert!(renamed.1.untracked_firewall.is_empty());
        for (left, report) in [copied, copied_and_unlisted] {
            assert_eq!(left, ["new-gw", "copy"]);
            assert_eq!(report.untracked_firewall.len(), 2);
        }
        assert_eq!(elsewhere.0, ["new-gw", "new-ext"]);
        assert_eq!(elsewhere.1.deleted_tracked_firewall, 0);
    }

    /// A policy that UniFi said it deleted isn't the copy that somebody made of it.
    #[test]
    fn a_deleted_policy_has_no_new_id() {
        let copy: FirewallPolicy = serde_json::from_value(json!({
            "id": "copy", "enabled": true, "name": "PicketEdge:DNS:Internal",
            "description": "PicketEdge:DNSFW[gw:z]", "action": {"type": "REJECT"},
            "source": {"zoneId": "zone-internal"}, "destination": {"zoneId": "zone-gateway"},
            "metadata": {"origin": "USER_DEFINED"},
        }))
        .unwrap();
        for (key, id) in [
            ("dns_fw:gateway_dns:z", "copy"),
            ("dns_fw:deleted:dns_fw:gateway_dns:z", "old"),
        ] {
            let mut ledger = StateLedger::new(ManagedOwner::Edge);
            ledger.record_resource(TrackedResource {
                logical_key: key.into(),
                kind: ResourceKind::FirewallPolicy,
                unifi_id: "old".into(),
                name: None,
                site: None,
                marker: Some("gw:z".into()),
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            follow_new_ids(&mut ledger, &[], std::slice::from_ref(&copy));
            assert_eq!(ledger.resources[0].unifi_id, id, "{key}");
        }
    }

    /// One list that lacks a policy or a NAT rule doesn't say that it's gone: neither the first, nor the one read
    /// after another was deleted, nor the second where it lacks another than the first.
    #[tokio::test]
    async fn cleanup_unifi_reads_an_incomplete_list_again() {
        let policies = [("fp-gw", "gw:z"), ("fp-ext", "ext:z")];
        let (first, later, each) = tokio::join!(
            clean_policies(&policies, true, &[("fp-gw", 0), ("nat1", 0)]),
            clean_policies(&policies, true, &[("fp-gw", 1), ("fp-ext", 1)]),
            clean_policies(&policies, true, &[("fp-gw", 0), ("fp-ext", 1)]),
        );
        for (left, report) in [first, later, each] {
            assert_eq!(left, [""; 0]);
            assert_eq!(report.deleted_tracked_firewall, 2);
            assert!(report.tracked_firewall_already_gone.is_empty());
        }
    }

    #[tokio::test]
    async fn cleanup_unifi_never_deletes_a_changed_nat_rule_even_with_picket_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: Some(vec![json!({
                "_id": "nat_released_prefixed",
                "type": "DNAT",
                "description": "PicketEdge:DNS admin edited without marker",
                "rule_index": 1,
            })]),
            ..Site::default()
        };
        let server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_released_prefixed".into(),
            name: Some("PicketEdge:DNS admin edited without marker".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: true,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let preview = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: false,
                include_untracked: true,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(preview.tracked_nat_released.len(), 1);
        assert!(preview.tracked_nat_to_delete.is_empty());
        assert!(preview.untracked_nat.is_empty());

        let applied = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: true,
                include_untracked: true,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(applied.deleted_tracked_nat, 0);
        assert_eq!(applied.deleted_untracked_nat, 0);
        assert_eq!(server.with(|st| st.sites[0].nat.as_ref().unwrap().len()), 1);

        let after = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(after.resources.len(), 1);
        assert!(after.resources[0].released);
    }

    /// A NAT rule that somebody changes while the cleanup deletes another one is theirs. A deletion that
    /// UniFi confirms counts only once the rule isn't listed any more.
    #[tokio::test]
    async fn cleanup_unifi_judges_each_nat_rule_by_the_latest_list() {
        for changed in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let state_path = tmp.path().join("unifi-state.json");
            let rule = |n: u8| {
                json!({"_id": format!("nat{n}"), "type": "DNAT", "description": format!("PicketEdge:DNS:LAN{n}:IPv4"),
                    "in_interface": format!("lan{n}"), "ip_version": "IPV4", "protocol": "tcp_udp",
                    "ip_address": "192.0.2.1", "port": "5353", "destination_filter": {"port": "53"}, "rule_index": n})
            };
            let site = Site {
                id: "site1".into(),
                name: "default".into(),
                role: "admin".into(),
                nat: Some(vec![rule(1), rule(2)]),
                ..Site::default()
            };
            let server = Server::start(vec![site], Duration::ZERO).await;
            let mut ledger = StateLedger::new(ManagedOwner::Edge);
            ledger.controller_url = Some(server.url());
            ledger.site = Some("default".into());
            for n in [1, 2] {
                ledger.record_resource(TrackedResource {
                    logical_key: format!("nat:lan{n}:ipv4"),
                    kind: ResourceKind::NatRule,
                    unifi_id: format!("nat{n}"),
                    name: None,
                    site: Some("default".into()),
                    marker: Some("0123456789abcdef".into()),
                    released: false,
                    networks: BTreeMap::new(),
                    extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
                });
            }
            ledger.save_atomic(&state_path, 0o640).unwrap();
            let first = ledger.resources_in_delete_order()[0].unifi_id.clone();
            let second = if first == "nat1" { "nat2" } else { "nat1" };
            server.with(|s| {
                if changed {
                    s.strip_on_nat = Some((Method::DELETE, second.to_owned()));
                } else {
                    s.nat_list_reply = Some(json!([rule(1), rule(2)]));
                }
            });

            let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();
            let opts = CleanupOptions {
                yes: true,
                ..Default::default()
            };
            let done = run_cleanup(&client, &state_path, &BTreeSet::new(), opts).await;
            let deletes = server.with(|s| s.requests.iter().filter(|(m, _)| *m == Method::DELETE).count());
            assert_eq!(deletes, 1, "changed: {changed}");
            if changed {
                let report = done.unwrap();
                assert_eq!(report.deleted_tracked_nat, 1);
                assert_eq!(report.tracked_nat_skipped_modified[0].unifi_id, second);
            } else {
                let why = format!("{:#}", done.unwrap_err());
                assert!(why.contains(&first) && why.contains("still listed"), "{why}");
                let kept = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
                assert_eq!(kept.resources.len(), 2);
            }
        }
    }

    /// Uninstall goes on only after a cleanup that leaves no redirect to the edge, and never takes
    /// an unreadable state for "nothing to clean".
    #[test]
    fn a_redirect_left_in_unifi_is_unfinished_and_a_broken_state_is_not_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path().to_path_buf());
        assert!(nothing_to_clean(&layout).unwrap());
        std::fs::write(layout.state_json(), "{").unwrap();
        nothing_to_clean(&layout).unwrap_err();
        std::fs::rename(layout.state_json(), tmp.path().join("state.json.bad")).unwrap();
        nothing_to_clean(&layout).unwrap_err();
        std::fs::remove_file(tmp.path().join("state.json.bad")).unwrap();

        let state_path = layout.unifi_state_json();
        let opts = CleanupOptions::default();
        let done = |r: &CleanupReport, o| unfinished(r, o, &state_path).unwrap().is_none();
        let unavailable = CleanupReport {
            nat_endpoint_unavailable: true,
            ..Default::default()
        };
        assert!(done(&CleanupReport::default(), opts) && done(&unavailable, opts));

        let rule = TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat1".into(),
            name: None,
            site: Some("default".into()),
            marker: None,
            released: true,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.record_resource(rule.clone());
        ledger.save_atomic(&state_path, 0o640).unwrap();
        assert!(!nothing_to_clean(&layout).unwrap());
        assert!(!done(&unavailable, opts));
        let released = CleanupReport {
            tracked_nat_released: vec![rule],
            ..Default::default()
        };
        assert!(!done(&released, opts));
        let untracked = CleanupReport {
            untracked_nat: vec![UntrackedResource {
                kind: ResourceKind::NatRule,
                unifi_id: "nat2".into(),
                name: "PicketEdge:DNS[x]".into(),
                site: None,
            }],
            ..Default::default()
        };
        assert!(!done(&untracked, opts));
        let policy = CleanupReport {
            untracked_firewall: untracked.untracked_nat.clone(),
            ..Default::default()
        };
        assert!(!done(&policy, opts));
        let delete_them = CleanupOptions {
            include_untracked: true,
            ..opts
        };
        assert!(done(&untracked, delete_them));
    }

    #[tokio::test]
    async fn cleanup_unifi_refuses_mismatched_controller_and_preserves_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: Some(vec![]),
            devices: vec![json!({"mac": "f0:00:00:00:00:01", "type": "udm", "state": 1})],
            ..Site::default()
        };
        let other_server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&other_server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some("https://127.0.0.1:1".into());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_on_controller_a".into(),
            name: Some("PicketEdge:DNS[0123456789abcdef]".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        let opts = CleanupOptions {
            yes: true,
            ..Default::default()
        };
        let console = |gateway_mac: &str| LedgerConsole {
            site_id: "site1".into(),
            gateway_mac: gateway_mac.into(),
        };
        // Without a recorded console, and with one whose backup was restored here.
        for recorded in [None, Some(console("f0:00:00:00:00:09"))] {
            ledger.console = recorded;
            ledger.save_atomic(&state_path, 0o640).unwrap();
            let err = run_cleanup(&client, &state_path, &BTreeSet::new(), opts)
                .await
                .unwrap_err();
            assert!(format!("{err:#}").contains("belongs to controller"));

            let after = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
            assert_eq!(after.resources.len(), 1);
            assert_eq!(after.resources[0].unifi_id, "nat_on_controller_a");
        }

        // The recorded console under another address.
        ledger.console = Some(console("f0:00:00:00:00:01"));
        ledger.save_atomic(&state_path, 0o640).unwrap();
        let report = run_cleanup(&client, &state_path, &BTreeSet::new(), opts)
            .await
            .unwrap();
        assert_eq!(report.tracked_nat_already_gone.len(), 1);
    }

    #[tokio::test]
    async fn cleanup_unifi_handles_firewall_policies_before_nat_and_preserves_modified_and_released() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let mut site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: Some(vec![json!({
                "_id": "nat_tracked_ok",
                "type": "DNAT",
                "description": "PicketEdge:DNS:LAN1:IPv4",
                "in_interface": "lan1",
                "ip_version": "IPV4",
                "protocol": "tcp_udp",
                "ip_address": "192.0.2.1",
                "port": "5353",
                "destination_filter": {"port": "53"},
                "rule_index": 1,
            })]),
            ..Site::default()
        };
        site.enable_zone_firewall();
        site.firewall_policies = vec![
            json!({
                "id": "fp_tracked_ok",
                "enabled": true,
                "name": "PicketEdge:DNS-GW:Internal",
                "description": "PicketEdge:DNSFW[gw:zone-internal]",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-gateway"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }),
            json!({
                "id": "fp_tracked_edited",
                "enabled": true,
                "name": "Admin Custom DNS Block",
                "description": "edited by admin",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }),
            json!({
                "id": "fp_released_prefixed",
                "enabled": true,
                "name": "PicketEdge:DNS-Ext:Vpn",
                "description": "admin kept prefix",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-vpn"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }),
            json!({
                "id": "fp_untracked_edge",
                "enabled": true,
                "name": "PicketEdge:DNS-GW:OldZone",
                "description": "PicketEdge:DNSFW[gw:zone-old]",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-dmz"},
                "destination": {"zoneId": "zone-gateway"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }),
            json!({
                "id": "fp_guard",
                "enabled": true,
                "name": "PicketGuard:Block GW",
                "description": "guard policy",
                "action": {"type": "BLOCK"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }),
        ];
        let server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:gateway_dns:zone-internal".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp_tracked_ok".into(),
            name: Some("PicketEdge:DNS-GW:Internal".into()),
            site: Some("default".into()),
            marker: Some("gw:zone-internal".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:external_dns:zone-internal".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp_tracked_edited".into(),
            name: Some("PicketEdge:DNS-Ext:Internal".into()),
            site: Some("default".into()),
            marker: Some("ext:zone-internal".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:external_dns:zone-vpn".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp_released_prefixed".into(),
            name: Some("PicketEdge:DNS-Ext:Vpn".into()),
            site: Some("default".into()),
            marker: Some("ext:zone-vpn".into()),
            released: true,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:gateway_dns:zone-gone".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp_already_gone".into(),
            name: Some("PicketEdge:DNS-GW:Gone".into()),
            site: Some("default".into()),
            marker: Some("gw:zone-gone".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.record_resource(TrackedResource {
            logical_key: "nat:lan1:ipv4".into(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat_tracked_ok".into(),
            name: Some("PicketEdge:DNS:LAN1:IPv4".into()),
            site: Some("default".into()),
            marker: Some("0123456789abcdef".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let preview = run_cleanup(&client, &state_path, &BTreeSet::new(), CleanupOptions::default())
            .await
            .unwrap();
        assert!(!preview.firewall_endpoint_unavailable);
        assert_eq!(preview.tracked_firewall_to_delete.len(), 1);
        assert_eq!(preview.tracked_firewall_already_gone.len(), 1);
        assert_eq!(preview.tracked_firewall_skipped_modified.len(), 1);
        assert_eq!(preview.tracked_firewall_released.len(), 1);
        assert_eq!(preview.untracked_firewall.len(), 1);
        assert_eq!(preview.untracked_firewall[0].unifi_id, "fp_untracked_edge");

        let applied = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(applied.deleted_tracked_firewall, 1);
        assert_eq!(applied.deleted_untracked_firewall, 0);
        assert_eq!(applied.deleted_tracked_nat, 1);

        // Verify firewall policy DELETE happened before NAT rule DELETE.
        let delete_paths: Vec<String> = server.with(|st| {
            st.requests
                .iter()
                .filter(|(m, _)| *m == Method::DELETE)
                .map(|(_, p)| p.clone())
                .collect()
        });
        assert_eq!(delete_paths.len(), 2, "{delete_paths:?}");
        assert!(delete_paths[0].contains("/firewall/policies/fp_tracked_ok"));
        assert!(delete_paths[1].contains("/nat/nat_tracked_ok"));

        // --include-untracked deletes only untracked PicketEdge policy, never guard/edited/released.
        let with_untracked = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: true,
                include_untracked: true,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(with_untracked.deleted_untracked_firewall, 1);
        let remaining_ids: Vec<String> = server.with(|st| {
            st.sites[0]
                .firewall_policies
                .iter()
                .map(|p| p["id"].as_str().unwrap().to_owned())
                .collect()
        });
        assert_eq!(
            remaining_ids,
            vec!["fp_tracked_edited", "fp_released_prefixed", "fp_guard"]
        );
    }

    /// The last reply before the uninstall lacked the marks of a policy and of a redirect rule. They have
    /// them, so they are deleted; those that an administrator took over stay.
    #[tokio::test]
    async fn cleanup_unifi_deletes_what_has_its_marks_again() {
        let marks = ["PicketEdge:DNSFW[gw:zone-internal]", "PicketEdge:DNS:LAN1:IPv4"];
        for ([policy, rule], left) in [(marks, 0), (["ours now"; 2], 1)] {
            let tmp = tempfile::tempdir().unwrap();
            let state_path = tmp.path().join("unifi-state.json");
            let mut site = Site {
                id: "site1".into(),
                name: "default".into(),
                role: "admin".into(),
                nat: Some(vec![json!({
                    "_id": "nat1",
                    "type": "DNAT",
                    "description": rule,
                    "in_interface": "lan1",
                    "ip_version": "IPV4",
                    "protocol": "tcp_udp",
                    "ip_address": "192.0.2.1",
                    "port": "5353",
                    "destination_filter": {"port": "53"},
                    "rule_index": 1,
                })]),
                ..Site::default()
            };
            site.enable_zone_firewall();
            site.firewall_policies = vec![json!({
                "id": "fp1",
                "enabled": true,
                "name": "PicketEdge:DNS-GW:Internal",
                "description": policy,
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-gateway"},
                "metadata": {"origin": "USER_DEFINED"}
            })];
            let server = Server::start(vec![site], Duration::ZERO).await;
            let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();
            let mut ledger = StateLedger::new(ManagedOwner::Edge);
            ledger.controller_url = Some(server.url());
            ledger.site = Some("default".into());
            ledger.record_resource(TrackedResource {
                logical_key: "dns_fw:gateway_dns:zone-internal".into(),
                kind: ResourceKind::FirewallPolicy,
                unifi_id: "fp1".into(),
                name: Some("PicketEdge:DNS-GW:Internal".into()),
                site: Some("default".into()),
                marker: Some("gw:zone-internal".into()),
                released: true,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            ledger.record_resource(TrackedResource {
                logical_key: "nat:lan1:ipv4".into(),
                kind: ResourceKind::NatRule,
                unifi_id: "nat1".into(),
                name: Some("PicketEdge:DNS:LAN1:IPv4".into()),
                site: Some("default".into()),
                marker: Some("0123456789abcdef".into()),
                released: true,
                networks: BTreeMap::new(),
                extra: BTreeMap::from([("target".into(), json!("192.0.2.1:5353"))]),
            });
            ledger.save_atomic(&state_path, 0o640).unwrap();
            let opts = CleanupOptions {
                yes: true,
                include_untracked: true,
                include_profile_objects: false,
            };
            let report = run_cleanup(&client, &state_path, &BTreeSet::new(), opts)
                .await
                .unwrap();
            assert!(!report.firewall_endpoint_unavailable);
            assert_eq!(report.tracked_firewall_released.len(), left);
            assert_eq!(server.with(|st| st.sites[0].firewall_policies.len()), left);
            assert_eq!(report.tracked_nat_released.len(), left);
            assert_eq!(server.with(|st| st.sites[0].nat.as_ref().unwrap().len()), left);
        }
    }

    #[tokio::test]
    async fn cleanup_unifi_preserves_firewall_ledger_when_integration_endpoint_returns_404() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            nat: Some(vec![]),
            firewall_zones: None,
            ..Site::default()
        };
        let server = Server::start(vec![site], Duration::ZERO).await;
        let client = ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback).unwrap();

        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some(server.url());
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:gateway_dns:zone-internal".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp_keep_me".into(),
            name: Some("PicketEdge:DNS-GW:Internal".into()),
            site: Some("default".into()),
            marker: Some("gw:zone-internal".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let report = run_cleanup(
            &client,
            &state_path,
            &BTreeSet::new(),
            CleanupOptions {
                yes: true,
                include_untracked: false,
                include_profile_objects: false,
            },
        )
        .await
        .unwrap();
        assert!(report.firewall_endpoint_unavailable);
        assert!(report.tracked_firewall_already_gone.is_empty());

        let after = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(after.resources.len(), 1);
        assert_eq!(after.resources[0].unifi_id, "fp_keep_me");
    }
}
