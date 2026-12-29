//! The interfaces the activation and connectivity layer implements and installs into the
//! foundation ([`crate::service::start`] installs the real ones: [`crate::bundles::EdgeActivator`],
//! [`crate::release::ReleaseHandoff`], [`crate::firewall::FwHelperHooks`],
//! [`crate::bundles::BundleHave`]). Each hook also has a minimal default (activate config-only
//! objects, report no helper) for tests that want one.
//!
//! Install hooks before the core session starts ([`crate::service::start`]'s `install` callback
//! takes them, or call the `set_*` methods); they can also be swapped later.

use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;

use picket_api::edge_config::{EdgeConfig, GrantedAllow, InstallNow, ReleaseOffer, RevokedAllows};
use picket_api::reason::Reason;
use picket_api::session::FwStats;

use crate::desired::Desired;
use crate::edge::Edge;

/// One manifest's config and targets to make live (edge.md §13; decision record 0131).
#[derive(Clone, Debug)]
pub struct ActivationTarget {
    /// The manifest's id (its BLAKE3 = ETag).
    pub object_id: String,
    /// The config's id as `versions.config` and `have.config` report it: the BLAKE3 of the
    /// config's bytes.
    pub config_version: String,
    /// The name of `config/<id>.json`: the config's id.
    pub config_hash: String,
    /// The config with the targets the manifest names.
    pub config: Arc<Desired>,
    /// True when the config differs from the active one (only targets changed otherwise).
    pub config_changed: bool,
    /// True for the stored config run at start, before core is reached.
    pub from_disk: bool,
    /// Identifier for this activation attempt (#153 §4). `None` for a start from disk or a
    /// direct test call without one (in which case [`crate::bundles::BundleManager::activate`]
    /// allocates one when `!from_disk`).
    pub attempt_id: Option<String>,
    /// The edge didn't live through an earlier attempt on these targets (#56): each step of the
    /// plan is its own batch, and its revert undoes one publication at a time, for the smallest
    /// peaks the plan has.
    pub cautious: bool,
    /// The config's bytes as core served them, when it is another one than runs. They are stored
    /// right before it goes live, so no start finds the config before it stored ([`crate::starts`]).
    pub canonical: Option<Arc<Vec<u8>>>,
    /// Replacement UniFi assignment fetched, verified, and written to disk for this configuration,
    /// committed atomically when the configuration goes live.
    pub assignment: Option<crate::assignment::Staged>,
}

/// What an activation failed on (#119).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Component {
    /// `config`, `bundle`, `verdict_set`, `firewall` or `assignment`.
    pub kind: &'static str,
    /// The bundle or the verdict set's provider.
    pub id: Option<String>,
    pub head: Option<String>,
    pub part: Option<String>,
}

impl Component {
    /// The config itself: it can't be parsed, built or started.
    pub fn config() -> Self {
        Self {
            kind: "config",
            ..Default::default()
        }
    }

    /// The UniFi assignment `id` that replaces the one held.
    pub fn assignment(id: &str) -> Self {
        Self {
            kind: "assignment",
            head: Some(id.to_owned()),
            ..Default::default()
        }
    }
}

/// An activation's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Activation {
    /// Everything the object names is active.
    Active,
    /// Not yet (a download failed, a part is missing): retried with backoff. `at` is what it
    /// failed on ([`Component::config`] unless the activator knows a part).
    Retry {
        at: Box<Component>,
        stage: String,
        reason: Reason,
    },
    /// The object can't be run (it can't be built): the active one keeps running and this object
    /// isn't retried until core sends another or, when it `lost` a file, has that file again.
    Failed {
        at: Box<Component>,
        stage: String,
        reason: Reason,
        /// The key of a file the object needs and core answers 404 for.
        lost: Option<String>,
    },
}

/// Makes an `EdgeConfig` live: config, bundle heads and verdict sets, swapping the active state
/// (with a new `versions` block) at each step, logging `activated` / `activation_failed` for
/// bundle and verdict-set steps. The convergence loop logs the config's own events and persists
/// `config/<hash>.json` and `state.json` when the config changed.
#[async_trait]
pub trait Activator: Send + Sync {
    async fn activate(&self, edge: &Edge, target: &ActivationTarget) -> Activation;
}

/// Applies the requests a config object carries (edge.md §13): called as soon as an object
/// carrying a request id the edge hasn't applied is fetched. `Ok` records the id as applied.
#[async_trait]
pub trait RequestHandler: Send + Sync {
    /// `flush.dns`: flush the DNS cache.
    async fn flush_dns(&self, edge: &Edge) -> anyhow::Result<()>;
    /// `flush.lookups.<provider>`: flush that provider's RAM tier (verdict sets stay).
    async fn flush_lookups(&self, edge: &Edge, provider: &str) -> anyhow::Result<()>;
    /// `picket-edge flush-cache` without `--lookups <provider>`: every RAM tier.
    async fn flush_all_lookups(&self, edge: &Edge) -> anyhow::Result<()>;
    /// `revoked_allows`: end each listed allow the edge holds (unknown ones are ignored).
    async fn revoke_allows(&self, edge: &Edge, list: &RevokedAllows) -> anyhow::Result<()>;
    /// `granted_allows` (UI need A-26): make the allows the edge holds none for yet
    /// ([`crate::bypass::Bypass::grant`]); what became of each, `made` or a refusal code. An
    /// `Err` records nothing (tried again with the next object). `config` is the id of the config
    /// that the manifest with the grants names.
    async fn grant_allows(
        &self,
        edge: &Edge,
        grants: &[GrantedAllow],
        config: Option<&str>,
    ) -> anyhow::Result<Vec<(String, String)>> {
        Arc::clone(&edge.bypass).grant(edge, grants, config).await
    }
}

/// Called after the installation rules allow an update. The transfer task
/// records the request when the updater acknowledges durable handoff.
#[async_trait]
pub trait UpdateHandoff: Send + Sync {
    async fn hand_off(&self, edge: &Arc<Edge>, req: &InstallNow, offer: &ReleaseOffer) -> anyhow::Result<()>;
    /// Start an automatic update without a request ID when [`crate::release::auto_due`] allows it.
    async fn auto_update(&self, _edge: &Arc<Edge>, _offer: &ReleaseOffer) -> anyhow::Result<()> {
        Ok(())
    }
    /// `picket-edge update --install` (edge.md §14 When): hand over the offered release here and
    /// now, through the same handoff as the two above, so one download runs at a time.
    async fn hand_off_now(&self, _edge: &Arc<Edge>, _offer: &ReleaseOffer) -> anyhow::Result<HandOff> {
        Ok(HandOff::Later("this edge has no release handoff"))
    }
}

/// What [`UpdateHandoff::hand_off_now`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandOff {
    /// The updater has verified and published the release directory.
    Done,
    /// The download started and goes on in its own task past the admin command's budget; it
    /// hands the release over when it ends, or logs why not (edge.md §14).
    Downloading,
    /// Nothing now, and why.
    Later(&'static str),
}

/// What the edge learns from picket-edge-helper before each heartbeat. All `None`
/// without a helper. The foundation turns `cpu_ms` into a counter that survives helper restarts
/// by adding up the growth it sees per pid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelperSnapshot {
    /// The helper's pid (from `SO_PEERCRED` on its socket).
    pub pid: Option<u32>,
    /// That process's CPU time so far (`/proc/<pid>/stat`), in ms.
    pub cpu_ms: Option<u64>,
    /// `VmRSS` of the helper.
    pub rss: Option<u64>,
    /// `fw` running totals (`rejects` and `mon_rejects` already summed from `status` growth).
    pub fw: Option<FwStats>,
}

#[async_trait]
pub trait HelperProbe: Send + Sync {
    async fn snapshot(&self) -> HelperSnapshot;
}

/// Startup step 2 (edge.md §3): with a stored config that needs the helper, ask the helper for
/// its state and seed the firewall shadow map before `READY=1`.
#[async_trait]
pub trait HelperSeed: Send + Sync {
    async fn seed(&self, edge: &Edge, config: &EdgeConfig) -> anyhow::Result<()>;
}

/// One check of the self-check after a firmware change (edge-unifi.md §1): the helper answers
/// `hello` with `rules_ok`, the port-53 redirect is present, listeners are bound, the SSD passes.
#[async_trait]
pub trait SelfCheck: Send + Sync {
    /// The check's name in `firmware_check_failed.detail.failed`.
    fn name(&self) -> &'static str;
    /// Whether it applies to this edge now (e.g. the SSD check only with `ssd_dir`).
    fn applies(&self, _edge: &Edge) -> bool {
        true
    }
    async fn passes(&self, edge: &Edge) -> bool;
}

/// What `have` reports for bundles and verdict sets, active first then previous.
pub trait HaveProvider: Send + Sync {
    fn bundles(&self) -> std::collections::BTreeMap<String, Vec<String>>;
    fn verdict_sets(&self) -> std::collections::BTreeMap<String, Vec<String>>;
    fn in_progress_bundles(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        Default::default()
    }
    fn in_progress_verdict_sets(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        Default::default()
    }
    /// The steps of the attempt under way: (done, total).
    fn steps(&self) -> Option<(u32, u32)> {
        None
    }
    /// What the running object names that isn't loaded.
    fn not_loaded(&self) -> Vec<picket_api::session::NotLoadedPart> {
        Vec::new()
    }
    /// Since when a revert runs or is pending (#153 §3.7): `have.activation` reports `reverting`
    /// meanwhile.
    fn reverting(&self) -> Option<picket_api::time::Timestamp> {
        None
    }
}

/// No helper: everything null.
pub struct NoHelper;

#[async_trait]
impl HelperProbe for NoHelper {
    async fn snapshot(&self) -> HelperSnapshot {
        HelperSnapshot::default()
    }
}

#[async_trait]
impl HelperSeed for NoHelper {
    async fn seed(&self, _edge: &Edge, _config: &EdgeConfig) -> anyhow::Result<()> {
        // No helper: nothing to seed (the real one is `firewall::FwHelperHooks`).
        Ok(())
    }
}

/// No bundles or verdict sets yet.
pub struct NoHave;

impl HaveProvider for NoHave {
    fn bundles(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        Default::default()
    }
    fn verdict_sets(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        Default::default()
    }
}

/// No update handoff (the real one is `release::ReleaseHandoff`).
pub struct NoHandoff;

#[async_trait]
impl UpdateHandoff for NoHandoff {
    async fn hand_off(
        &self,
        _edge: &Arc<Edge>,
        _req: &InstallNow,
        _offer: &ReleaseOffer,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// The installed hooks, swappable at run time.
pub struct Hooks {
    activator: ArcSwap<Box<dyn Activator>>,
    requests: ArcSwap<Box<dyn RequestHandler>>,
    handoff: ArcSwap<Box<dyn UpdateHandoff>>,
    helper_probe: ArcSwap<Box<dyn HelperProbe>>,
    helper_seed: ArcSwap<Box<dyn HelperSeed>>,
    have: ArcSwap<Box<dyn HaveProvider>>,
    self_checks: ArcSwap<Vec<Arc<dyn SelfCheck>>>,
}

impl Hooks {
    pub fn new(activator: Box<dyn Activator>, requests: Box<dyn RequestHandler>) -> Self {
        Self {
            activator: ArcSwap::from_pointee(activator),
            requests: ArcSwap::from_pointee(requests),
            handoff: ArcSwap::from_pointee(Box::new(NoHandoff)),
            helper_probe: ArcSwap::from_pointee(Box::new(NoHelper)),
            helper_seed: ArcSwap::from_pointee(Box::new(NoHelper)),
            have: ArcSwap::from_pointee(Box::new(NoHave)),
            self_checks: ArcSwap::from_pointee(Vec::new()),
        }
    }

    pub fn activator(&self) -> Arc<Box<dyn Activator>> {
        self.activator.load_full()
    }
    pub fn set_activator(&self, a: Box<dyn Activator>) {
        self.activator.store(Arc::new(a));
    }
    pub fn requests(&self) -> Arc<Box<dyn RequestHandler>> {
        self.requests.load_full()
    }
    pub fn set_requests(&self, r: Box<dyn RequestHandler>) {
        self.requests.store(Arc::new(r));
    }
    pub fn handoff(&self) -> Arc<Box<dyn UpdateHandoff>> {
        self.handoff.load_full()
    }
    pub fn set_handoff(&self, h: Box<dyn UpdateHandoff>) {
        self.handoff.store(Arc::new(h));
    }
    pub fn helper_probe(&self) -> Arc<Box<dyn HelperProbe>> {
        self.helper_probe.load_full()
    }
    pub fn set_helper_probe(&self, h: Box<dyn HelperProbe>) {
        self.helper_probe.store(Arc::new(h));
    }
    pub fn helper_seed(&self) -> Arc<Box<dyn HelperSeed>> {
        self.helper_seed.load_full()
    }
    pub fn set_helper_seed(&self, h: Box<dyn HelperSeed>) {
        self.helper_seed.store(Arc::new(h));
    }
    pub fn have(&self) -> Arc<Box<dyn HaveProvider>> {
        self.have.load_full()
    }
    pub fn set_have(&self, h: Box<dyn HaveProvider>) {
        self.have.store(Arc::new(h));
    }
    pub fn self_checks(&self) -> Arc<Vec<Arc<dyn SelfCheck>>> {
        self.self_checks.load_full()
    }
    /// Adds a firmware self-check (edge-unifi.md §1), replacing one with the same name (the
    /// module that owns a check can install a better one than the foundation's).
    pub fn add_self_check(&self, c: Arc<dyn SelfCheck>) {
        self.self_checks.rcu(|v| {
            let mut v = Vec::clone(v);
            match v.iter_mut().find(|x| x.name() == c.name()) {
                Some(slot) => *slot = Arc::clone(&c),
                None => v.push(Arc::clone(&c)),
            }
            v
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Named(&'static str, bool);

    #[async_trait]
    impl SelfCheck for Named {
        fn name(&self) -> &'static str {
            self.0
        }
        async fn passes(&self, _edge: &Edge) -> bool {
            self.1
        }
    }

    #[test]
    fn a_self_check_replaces_one_with_its_name() {
        let h = Hooks::new(
            Box::new(crate::convergence::ConfigActivator),
            Box::new(crate::convergence::DefaultRequests),
        );
        h.add_self_check(Arc::new(Named("listeners", false)));
        h.add_self_check(Arc::new(Named("ssd", false)));
        h.add_self_check(Arc::new(Named("listeners", true)));
        let names: Vec<&str> = h.self_checks().iter().map(|c| c.name()).collect();
        assert_eq!(names, vec!["listeners", "ssd"], "order kept, no duplicate");
    }
}
