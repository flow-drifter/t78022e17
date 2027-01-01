//! Access points that have the guard but are no target of Core's any more.
//!
//! Core leaves an access point out of its targets for more than one reason: UniFi can list it
//! without an address for a while. So being left out alone removes nothing. The edge keeps the
//! access point's record, certificate and host key, and asks the controller itself:
//!
//! - It is adopted, but of a kind or model the guard isn't deployed to: the guard is removed.
//! - The controller doesn't list it, or lists it as another device: the edge can't reach it, and
//!   only says so.
//! - Anything else decides nothing. If it stays so for [`QUIET_CHECKS`], the edge says so. A failed
//!   read doesn't count at all.
//!
//! The edge asks again [`EVERY`] so often, and holds [`AP_GUARD_LEFT_BEHIND`] until the guard is off
//! the access point. For one it can't reach for good it stops after [`MAX_CHECKS`]. The record
//! outlives that: `remove-ap-guards` still names the access point. One that is a target again gets
//! its certificate back.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use picket_api::edge_config::ApGuardTarget;
use picket_api::session::condition_kind::AP_GUARD_LEFT_BEHIND;
use picket_api::unifi::{TESTED_AP_GUARD_MODELS, ap_guard_report_name};
use picket_unifi::api::WDevice;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{ApDeployRecord, ApDeployStateFile, CertRecord, ReconcileCtx, SshAuth, report_file};
use crate::conditions::Source;
use crate::edge::Edge;
use crate::fsutil::blocking;

/// How long between two checks. Only a check made after that time counts, not an earlier one for
/// a restart or another access point; and checks are counted, not time, since clocks jump.
const EVERY: Duration = Duration::from_secs(3600);
/// How many checks an access point that is gone from UniFi gets: a week. Core's advice for the
/// condition (`edges/status.rs`) states it.
const MAX_CHECKS: u32 = 7 * 24;
/// How many checks may decide nothing before that is said: a day.
const QUIET_CHECKS: u32 = 24;

/// What the edge keeps for a former target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Former {
    /// The certificate on the access point, revoked here: it shows that the guard there is this edge's.
    pub(super) cert: Option<CertRecord>,
    /// Checks that found it gone from UniFi.
    gone: u32,
    /// Checks that decided nothing.
    undecided: u32,
    /// Why the guard may still be there; empty while there is nothing to say.
    error: String,
}

/// Marks every recorded access point Core doesn't name as a former target, with its certificate, and takes
/// the mark off those it names. One adopted again under another device ID gets no certificate back.
pub(super) fn mark(ctx: &mut ReconcileCtx<'_>, targets: &[ApGuardTarget]) -> Result<()> {
    let active: BTreeMap<&str, Option<&str>> = targets
        .iter()
        .map(|t| (t.mac.as_str(), t.device_id.as_deref()))
        .collect();
    let mut certs = ctx
        .certs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut next = ctx.deploy_state.clone();
    for (mac, cert) in certs
        .by_mac
        .iter()
        .filter(|(m, _)| !active.contains_key(m.as_str()))
    {
        let rec = next.by_mac.entry(mac.clone()).or_default();
        if rec.device_id != cert.device_id {
            // Adopted again, and the deploy to it cut short: nothing is known of what it runs.
            *rec = ApDeployRecord {
                device_id: cert.device_id.clone(),
                name: std::mem::take(&mut rec.name),
                ..Default::default()
            };
        }
        rec.former.get_or_insert_default().cert = Some(cert.clone());
    }
    let mut back = Vec::new();
    for (mac, rec) in &mut next.by_mac {
        let Some(device_id) = active.get(mac.as_str()) else {
            rec.former.get_or_insert_default();
            // It is deleted once this is saved.
            rec.report_dropped |= report_file(ctx.rep_dir, &ap_guard_report_name(mac)).try_exists()?;
            continue;
        };
        if device_id.is_none() && rec.device_id.is_some() {
            // It may be another adoption: the mark and its certificate stay until that is known.
            continue;
        }
        if let Some(cert) = rec.former.take().and_then(|f| f.cert)
            && cert.device_id.as_deref() == *device_id
            && !certs.by_mac.contains_key(mac)
        {
            back.push((mac.clone(), cert));
        }
    }
    for (mac, cert) in back {
        certs.restore(&mac, cert)?;
    }
    drop(certs);
    if next.by_mac != ctx.deploy_state.by_mac {
        next.save(ctx.state_path)?;
        *ctx.deploy_state = next;
    }
    Ok(())
}

/// What the controller's list says about a former target.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Nothing certain, or it should be a target.
    Wait(&'static str),
    /// It is out of the edge's reach for good.
    Gone(&'static str),
    Remove,
}

fn verdict(device: Option<&WDevice>, device_id: Option<&str>) -> Verdict {
    let Some(d) = device else {
        return Verdict::Gone("UniFi no longer lists it");
    };
    match d.adopted {
        None => return Verdict::Wait("UniFi doesn't say whether it is adopted"),
        Some(false) => return Verdict::Gone("it is no longer adopted in UniFi"),
        Some(true) => {}
    }
    let arch = d.architecture.as_deref().map(str::trim);
    let arch_fits = arch.is_none_or(|a| a.is_empty() || a == "aarch64");
    let fits = d.kind == "udm" && TESTED_AP_GUARD_MODELS.contains(&d.model.as_str()) && arch_fits;
    if d.kind.is_empty() || d.model.is_empty() || d.id.is_none() {
        Verdict::Wait("UniFi doesn't list its type")
    } else if d.id.as_deref() != device_id {
        Verdict::Gone("it was adopted in UniFi again as another device")
    } else if fits && d.ip.as_deref().is_none_or(str::is_empty) {
        Verdict::Wait("UniFi lists no address for it")
    } else if fits {
        Verdict::Wait("Core no longer names it for the guard, though its type is supported")
    } else {
        Verdict::Remove
    }
}

/// Removes the guard from the former targets that are due, and reports those it is left on.
pub(super) async fn retire(ctx: &mut ReconcileCtx<'_>) {
    let waiting = ctx.deploy_state.by_mac.values().any(|r| pending(r).is_some());
    if waiting && ctx.former_next.is_none_or(|at| Instant::now() >= at) {
        let counts = ctx.former_next.is_some();
        match check_each(ctx, counts).await {
            Ok(()) => *ctx.former_next = Some(Instant::now() + EVERY),
            // Decides nothing and counts for nothing: asked again at the next reconcile.
            Err(e) => {
                tracing::debug!(error = %crate::diag::cap_chain(&e), "asking UniFi about former AP guard targets failed")
            }
        }
    }
    report(ctx.edge, ctx.deploy_state);
}

/// Holds the condition for every access point the guard may be left on. Also called at start, so
/// that a restart doesn't end it until Core's list arrives.
pub(super) fn report(edge: &Edge, state: &ApDeployStateFile) {
    let left: Vec<_> = state
        .by_mac
        .iter()
        .filter_map(|(mac, rec)| {
            let former = pending(rec)?;
            if former.error.is_empty() {
                return None;
            }
            Some((
                AP_GUARD_LEFT_BEHIND.to_owned(),
                Some(mac.clone()),
                Some(serde_json::json!({ "name": rec.name, "error": former.error })),
            ))
        })
        .collect();
    edge.conditions
        .sync_kinds(Source::ApGuard, &[AP_GUARD_LEFT_BEHIND], &left);
}

fn pending(rec: &ApDeployRecord) -> Option<&Former> {
    rec.former.as_ref().filter(|f| f.gone < MAX_CHECKS)
}

/// An error means the controller, or the right to write to its devices, couldn't be asked.
async fn check_each(ctx: &mut ReconcileCtx<'_>, counts: bool) -> Result<()> {
    let cfg = ctx
        .edge
        .active()
        .config
        .as_ref()
        .and_then(|d| d.unifi.controller.clone())
        .ok_or_else(|| anyhow!("no active UniFi controller config"))?;
    crate::controller::may_write(ctx.edge, &cfg, None)
        .await
        .map_err(|e| anyhow!("{}: {}", e.code, e.detail))?;
    let (client, site) = super::controller_client_and_site(ctx.edge).await?;
    let devices = super::read_devices(&client, &site).await?;
    if devices.is_empty() {
        // Every site has its gateway: this is a controller that is starting.
        bail!("the controller lists no device at all");
    }
    let mut auth: Option<Result<SshAuth, String>> = None;
    for mac in due(ctx) {
        let found = match decide(ctx, &mac, &devices) {
            Step::Settled(found) => found,
            Step::Uninstall { ip, alias, cert } => {
                if auth.is_none() {
                    let login = super::ssh_auth(ctx.cfg, super::read_mgmt(&client, &site)).await;
                    auth = Some(login.map_err(|e| crate::diag::cap_chain(&e)));
                }
                // The removals before it and the login took time, and Core may name it again by now.
                if !still_former(ctx, &mac) {
                    continue;
                }
                let done = match &auth {
                    Some(Ok(auth)) => {
                        super::remove::uninstall_over_ssh(ip, &alias, auth, ctx.known_hosts, &cert).await
                    }
                    Some(Err(e)) => Err(anyhow!("{e}")),
                    None => Err(anyhow!("no SSH login")),
                };
                done.map_or_else(Found::Left, |()| Found::Removed)
            }
        };
        record(ctx, &mac, found, counts);
    }
    Ok(())
}

fn due(ctx: &ReconcileCtx<'_>) -> Vec<String> {
    let recs = ctx.deploy_state.by_mac.iter();
    recs.filter(|(_, r)| pending(r).is_some())
        .map(|(m, _)| m.clone())
        .collect()
}

fn still_former(ctx: &ReconcileCtx<'_>, mac: &str) -> bool {
    let desired = ctx.edge.ap_guard.desired();
    desired
        .targets
        .as_ref()
        .is_some_and(|t| !t.iter().any(|t| t.mac == mac))
}

/// How a check of one access point ended.
enum Found {
    Undecided(&'static str),
    Gone(&'static str),
    /// It could be removed, but wasn't.
    Left(anyhow::Error),
    Removed,
}

enum Step {
    Settled(Found),
    Uninstall {
        ip: Ipv4Addr,
        alias: String,
        cert: String,
    },
}

fn decide(ctx: &ReconcileCtx<'_>, mac: &str, devices: &[WDevice]) -> Step {
    let Some(rec) = ctx.deploy_state.by_mac.get(mac) else {
        return Step::Settled(Found::Removed);
    };
    let device = devices.iter().find(|d| d.mac.trim().eq_ignore_ascii_case(mac));
    let id = rec.device_id.as_deref();
    match verdict(device, id) {
        Verdict::Wait(why) => Step::Settled(Found::Undecided(why)),
        Verdict::Gone(why) => Step::Settled(Found::Gone(why)),
        Verdict::Remove => match super::remove::locate(device, mac, id, ctx.known_hosts) {
            Ok((ip, alias)) => {
                let cert = rec.former.as_ref().and_then(|f| f.cert.as_ref());
                let cert = cert.map_or_else(String::new, |t| t.certificate_pem.clone());
                Step::Uninstall { ip, alias, cert }
            }
            Err(e) => Step::Settled(Found::Left(e)),
        },
    }
}

/// Notes how a check ended. A record is dropped only once that is saved: until then the next check
/// finds the guard gone and tries again. For anything else a failed save is only logged, since the
/// next one has it too and a restart in between loses no more than a few counted checks.
fn record(ctx: &mut ReconcileCtx<'_>, mac: &str, found: Found, counts: bool) {
    if let Found::Removed = found {
        tracing::info!(mac = %mac, "removed picket-unifi-guard from an AP that is no target any more");
        let mut next = ctx.deploy_state.clone();
        next.by_mac.remove(mac);
        match blocking(|| next.save(ctx.state_path)) {
            Ok(()) => *ctx.deploy_state = next,
            Err(e) => {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "saving former AP guard targets failed");
            }
        }
        return;
    }
    if let Some(rec) = ctx.deploy_state.by_mac.get_mut(mac)
        && let Some(former) = &mut rec.former
    {
        let one = u32::from(counts);
        match found {
            Found::Undecided(why) => {
                former.undecided += one;
                if former.undecided >= QUIET_CHECKS || !former.error.is_empty() {
                    former.error = why.to_owned();
                }
            }
            Found::Gone(why) => {
                former.gone += one;
                former.error = why.to_owned();
                if former.gone == MAX_CHECKS {
                    tracing::warn!(mac = %mac, name = %rec.name, error = why,
                        "no longer looking for this AP; if it wasn't reset, remove picket-unifi-guard by hand");
                }
            }
            Found::Left(e) => former.error = crate::diag::cap_chain(&e),
            Found::Removed => {}
        }
    }
    if let Err(e) = blocking(|| ctx.deploy_state.save(ctx.state_path)) {
        tracing::warn!(error = %crate::diag::cap_chain(&e), "saving former AP guard targets failed");
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Harness, on_both_runtimes, sample_target};
    use super::super::{host_key_alias, upsert_known_host_alias};
    use super::*;

    fn device(edit: impl FnOnce(&mut WDevice)) -> WDevice {
        let mut d = WDevice {
            id: Some("dev-1".into()),
            mac: "02:00:00:00:00:01".into(),
            kind: "udm".into(),
            model: "UX".into(),
            architecture: Some("aarch64".into()),
            adopted: Some(true),
            state: Some(1),
            ip: Some("192.0.2.53".into()),
            ..Default::default()
        };
        edit(&mut d);
        d
    }

    #[test]
    fn only_a_definite_answer_removes_and_a_missing_detail_decides_nothing() {
        let v = |d: &WDevice| verdict(Some(d), Some("dev-1"));
        assert_eq!(v(&device(|d| d.model = "U6-Pro".into())), Verdict::Remove);
        assert_eq!(v(&device(|d| d.kind = "uap".into())), Verdict::Remove);
        // Still what the guard is for, whatever Core's list lacks it for.
        let waits: [fn(&mut WDevice); 8] = [
            |_| {},
            |d| d.ip = None,
            |d| d.state = Some(0),
            |d| d.architecture = None,
            |d| d.architecture = Some(" ".into()),
            |d| d.adopted = None,
            |d| d.kind = String::new(),
            |d| d.model = String::new(),
        ];
        for (i, edit) in waits.into_iter().enumerate() {
            assert!(matches!(v(&device(edit)), Verdict::Wait(_)), "{i}");
        }
        for gone in [
            verdict(None, Some("dev-1")),
            v(&device(|d| d.adopted = Some(false))),
            verdict(Some(&device(|d| d.model = "U6-Pro".into())), Some("dev-0")),
            verdict(Some(&device(|d| d.ip = None)), Some("dev-0")),
        ] {
            assert!(matches!(gone, Verdict::Gone(_)), "{gone:?}");
        }
    }

    /// The access point deployed to, then no longer named by Core.
    async fn left_out() -> (Harness, ApGuardTarget) {
        let mut h = Harness::start().await;
        let target = sample_target(Some("dev-1"));
        let cert = h.certs.lock().unwrap().ensure(&target.mac, Some("dev-1"), "r");
        cert.unwrap();
        let alias = host_key_alias(&target.mac, Some("dev-1"));
        upsert_known_host_alias(&h.known_hosts, &target.mac, &alias, &["ssh-ed25519 AAAA".into()]).unwrap();
        let rec = ApDeployRecord {
            device_id: Some("dev-1".into()),
            version: "0.1.0".into(),
            name: target.name.clone(),
            ..Default::default()
        };
        h.deploy_state.by_mac.insert(target.mac.clone(), rec);
        h.targets(&[]).await;
        (h, target)
    }

    impl Harness {
        async fn targets(&mut self, targets: &[ApGuardTarget]) {
            let desired = super::super::ApGuardDesired {
                guard_release: None,
                targets: Some(targets.to_vec()),
            };
            self.edge().ap_guard.set_desired(desired.clone());
            self.reconcile(&desired).await;
        }

        /// One check that counts, with `devices` listed; returns the certificates a guard was uninstalled with.
        async fn try_with(&mut self, devices: &[WDevice], works: bool) -> Vec<String> {
            let mut calls = Vec::new();
            let mut ctx = self.ctx();
            for mac in due(&ctx) {
                let found = match decide(&ctx, &mac, devices) {
                    Step::Settled(found) => found,
                    Step::Uninstall { cert, .. } => {
                        calls.push(cert);
                        if works {
                            Found::Removed
                        } else {
                            Found::Left(anyhow!("No route to host"))
                        }
                    }
                };
                record(&mut ctx, &mac, found, true);
            }
            // Reported at the next reconcile, which asks no controller: the harness has none.
            retire(&mut self.ctx()).await;
            calls
        }

        fn left_behind(&self) -> Option<String> {
            let c = self.edge().conditions.snapshot();
            let c = c.into_iter().find(|c| c.kind == AP_GUARD_LEFT_BEHIND)?;
            Some(c.detail.unwrap()["error"].as_str().unwrap().to_owned())
        }

        fn saved(&self) -> super::super::ApDeployStateFile {
            super::super::ApDeployStateFile::load(&self.state_path).unwrap()
        }
    }

    #[test]
    fn a_former_target_keeps_its_record_until_the_guard_is_off_it() {
        on_both_runtimes(keeps_the_record);
    }

    async fn keeps_the_record() {
        let (mut h, target) = left_out().await;
        // Its certificate no longer works here, but is kept with the record and its host key, on disk.
        assert!(h.certs.lock().unwrap().by_mac.is_empty());
        let cert = h.saved().by_mac[&target.mac]
            .former
            .clone()
            .unwrap()
            .cert
            .unwrap()
            .certificate_pem;
        assert!(
            std::fs::read_to_string(&h.known_hosts)
                .unwrap()
                .contains("ssh-ed25519")
        );
        // No controller answered: nothing decided, nothing counted.
        assert_eq!(h.left_behind(), None);
        assert_eq!(
            h.saved().by_mac[&target.mac].former.as_ref().unwrap().undecided,
            0
        );

        // No address in UniFi for a while: nothing happens.
        assert!(h.try_with(&[device(|d| d.ip = None)], true).await.is_empty());
        assert_eq!(h.left_behind(), None);
        let kept = h.saved().by_mac[&target.mac].former.clone().unwrap();
        assert_eq!((kept.cert.unwrap().certificate_pem, kept.gone), (cert.clone(), 0));
        assert!(
            std::fs::read_to_string(&h.known_hosts)
                .unwrap()
                .contains("ssh-ed25519")
        );

        let changed = [device(|d| d.model = "U6-Pro".into())];
        assert_eq!(h.try_with(&changed, false).await, std::slice::from_ref(&cert));
        assert_eq!(h.left_behind().as_deref(), Some("No route to host"));
        // Offline is no reason to forget it either.
        let offline = [device(|d| {
            d.model = "U6-Pro".into();
            d.state = Some(0);
        })];
        assert!(h.try_with(&offline, true).await.is_empty());
        assert!(h.left_behind().unwrap().contains("isn't connected"));

        assert_eq!(h.try_with(&changed, true).await, [cert]);
        assert_eq!(h.left_behind(), None);
        assert!(h.saved().by_mac.is_empty());
    }

    /// Else a restart would bring the record back without the host key that reaches its AP.
    #[test]
    fn a_removal_that_cannot_be_saved_keeps_the_record_for_the_next_check() {
        on_both_runtimes(fails_to_save_a_removal);
    }

    async fn fails_to_save_a_removal() {
        let (mut h, target) = left_out().await;
        let changed = [device(|d| d.model = "U6-Pro".into())];
        // A directory in its place: the save's rename fails.
        std::fs::remove_file(&h.state_path).unwrap();
        std::fs::create_dir(&h.state_path).unwrap();
        assert_eq!(h.try_with(&changed, true).await.len(), 1);
        h.targets(&[]).await;
        assert!(h.deploy_state.by_mac.contains_key(&target.mac));
        assert!(
            std::fs::read_to_string(&h.known_hosts)
                .unwrap()
                .contains("ssh-ed25519")
        );

        std::fs::remove_dir(&h.state_path).unwrap();
        assert_eq!(h.try_with(&changed, true).await.len(), 1);
        assert!(h.saved().by_mac.is_empty() && h.deploy_state.by_mac.is_empty());
    }

    #[tokio::test]
    async fn one_gone_from_unifi_is_named_for_a_week_and_recorded_after() {
        let (mut h, target) = left_out().await;
        let other = [device(|d| d.mac = "02:00:00:00:00:09".into())];
        for _ in 1..MAX_CHECKS {
            assert!(h.try_with(&other, true).await.is_empty());
        }
        assert_eq!(h.left_behind().as_deref(), Some("UniFi no longer lists it"));
        // A check that comes early, after a restart say, doesn't count.
        record(
            &mut h.ctx(),
            &target.mac,
            Found::Gone("UniFi no longer lists it"),
            false,
        );
        assert!(h.saved().by_mac[&target.mac].former.as_ref().unwrap().gone < MAX_CHECKS);
        h.try_with(&other, true).await;
        assert_eq!(h.left_behind(), None);
        // For `remove-ap-guards`, and it is never tried again by itself.
        assert!(h.saved().by_mac.contains_key(&target.mac));
        let changed = [device(|d| d.model = "U6-Pro".into())];
        assert!(h.try_with(&changed, true).await.is_empty());
    }

    /// Neither one the edge can't decide about nor one it can't clean is forgotten or given up.
    #[tokio::test]
    async fn one_still_adopted_is_named_until_the_guard_is_off_it() {
        let (mut h, target) = left_out().await;
        let no_address = [device(|d| d.ip = None)];
        for _ in 1..QUIET_CHECKS {
            h.try_with(&no_address, true).await;
        }
        assert_eq!(h.left_behind(), None);
        h.try_with(&no_address, true).await;
        assert_eq!(h.left_behind().as_deref(), Some("UniFi lists no address for it"));
        let changed = [device(|d| d.model = "U6-Pro".into())];
        for _ in 0..=MAX_CHECKS {
            assert_eq!(h.try_with(&changed, false).await.len(), 1);
        }
        assert_eq!(h.left_behind().as_deref(), Some("No route to host"));
        h.try_with(&changed, true).await;
        assert!(h.left_behind().is_none() && !h.saved().by_mac.contains_key(&target.mac));
    }

    /// A restart names what was named before, and a record that can't be read is never replaced.
    #[tokio::test]
    async fn a_restart_keeps_the_condition_and_an_unreadable_record() {
        let (mut h, _) = left_out().await;
        h.try_with(&[device(|d| d.model = "U6-Pro".into())], false).await;
        let saved = std::fs::read(&h.state_path).unwrap();
        for (state, kind) in [
            (saved.as_slice(), AP_GUARD_LEFT_BEHIND),
            (b"{".as_slice(), super::super::AP_GUARD_DEPLOY_FAILED),
        ] {
            let h = Harness::start().await;
            let dir = h.edge().layout.root.join(super::super::DIR_NAME);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("state.json"), state).unwrap();
            // As far as it gets without waiting for anything.
            tokio::select! {
                biased;
                r = super::super::run(h.edge_arc(), h.cfg.clone()) => panic!("{r:?}"),
                () = std::future::ready(()) => {}
            }
            let held = h.edge().conditions.snapshot();
            assert!(held.iter().any(|c| c.kind == kind), "{kind}: {held:?}");
            assert_eq!(std::fs::read(dir.join("state.json")).unwrap(), state);
        }
    }

    #[test]
    fn a_target_again_gets_its_certificate_back_and_no_removal() {
        on_both_runtimes(is_a_target_again);
    }

    async fn is_a_target_again() {
        let (mut h, target) = left_out().await;
        let cert = h.saved().by_mac[&target.mac]
            .former
            .clone()
            .unwrap()
            .cert
            .unwrap();
        h.try_with(&[device(|d| d.model = "U6-Pro".into())], false).await;
        assert!(h.left_behind().is_some());
        // Named without its device ID: not known to be the same one yet.
        h.targets(&[sample_target(None)]).await;
        assert!(
            h.saved().by_mac[&target.mac]
                .former
                .as_ref()
                .unwrap()
                .cert
                .is_some()
        );
        h.targets(std::slice::from_ref(&target)).await;
        assert_eq!(h.left_behind(), None);
        assert_eq!(h.saved().by_mac[&target.mac].former, None);
        assert_eq!(h.certs.lock().unwrap().by_mac[&target.mac], cert);
        assert_eq!(h.saved().by_mac[&target.mac].version, "0.1.0");

        // Adopted again since: the certificate of the earlier adoption stays revoked.
        h.targets(&[]).await;
        h.targets(&[sample_target(Some("dev-2"))]).await;
        assert!(h.certs.lock().unwrap().by_mac.is_empty());
        assert_eq!(h.saved().by_mac[&target.mac].former, None);
    }
}
