//! Access points that have the guard but are no target of Core's any more.
//!
//! Core leaves an access point out of its targets for more than one reason: UniFi can list it
//! without an address for a while. So being left out alone removes nothing. The edge keeps the
//! access point's record, token and host key, and asks the controller itself:
//!
//! - It is adopted, but of a kind or model the guard isn't deployed to: the guard is removed.
//! - The controller doesn't list it, or lists it as another device: the edge can't reach it, and
//!   only says so.
//! - Anything else, a failed read included, decides nothing.
//!
//! A removal that can't be done holds [`AP_GUARD_LEFT_BEHIND`] and is tried again [`EVERY`] so
//! often, [`MAX_TRIES`] times. The record outlives that: `remove-ap-guards` still names the access
//! point. One that is a target again gets its token back.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use picket_api::session::condition_kind::AP_GUARD_LEFT_BEHIND;
use picket_api::unifi::TESTED_AP_GUARD_MODELS;
use picket_unifi::api::WDevice;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{ApDeployRecord, ReconcileCtx, SshAuth, TokenRecord};
use crate::conditions::Source;

/// How long between two tries, and how many: about a week, however often the edge's clock jumps.
/// Core's advice for the condition (`edges/status.rs`) states both.
const EVERY: Duration = Duration::from_secs(3600);
const MAX_TRIES: u32 = 7 * 24;

/// What the edge keeps for a former target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Former {
    /// The token on the access point, revoked here: it shows that the guard there is this edge's.
    pub(super) token: Option<TokenRecord>,
    tries: u32,
    /// Why the guard is still there; empty while nothing is decided.
    error: String,
}

/// Marks every recorded access point outside `active` as a former target, with its token, and takes
/// the mark off those inside.
pub(super) fn mark(ctx: &mut ReconcileCtx<'_>, active: &BTreeSet<&str>) -> Result<()> {
    let mut tokens = ctx
        .tokens
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut next = ctx.deploy_state.clone();
    for (mac, token) in tokens.by_mac.iter().filter(|(m, _)| !active.contains(m.as_str())) {
        let rec = next.by_mac.entry(mac.clone()).or_default();
        if rec.device_id != token.device_id {
            // Adopted again, and the deploy to it cut short: nothing is known of what it runs.
            *rec = ApDeployRecord {
                device_id: token.device_id.clone(),
                name: std::mem::take(&mut rec.name),
                ..Default::default()
            };
        }
        rec.former.get_or_insert_default().token = Some(token.clone());
    }
    let mut back = Vec::new();
    for (mac, rec) in &mut next.by_mac {
        if !active.contains(mac.as_str()) {
            rec.former.get_or_insert_default();
        } else if let Some(former) = rec.former.take()
            && let Some(token) = former.token
            && !tokens.by_mac.contains_key(mac)
        {
            back.push((mac.clone(), token));
        }
    }
    for (mac, token) in back {
        tokens.restore(&mac, token)?;
    }
    drop(tokens);
    if next.by_mac != ctx.deploy_state.by_mac {
        next.save(ctx.state_path)?;
        *ctx.deploy_state = next;
        // Somebody new, perhaps: don't wait for the hour to pass.
        *ctx.former_next = None;
    }
    Ok(())
}

/// What the controller's list says about a former target.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Nothing certain, or it should be a target.
    Wait,
    /// It is out of the edge's reach for good.
    Gone(&'static str),
    Remove,
}

fn verdict(device: Option<&WDevice>, device_id: Option<&str>) -> Verdict {
    let Some(d) = device else {
        return Verdict::Gone("UniFi no longer lists it");
    };
    match d.adopted {
        None => return Verdict::Wait,
        Some(false) => return Verdict::Gone("it is no longer adopted in UniFi"),
        Some(true) => {}
    }
    let arch_fits = d.architecture.as_deref().is_none_or(|a| a == "aarch64");
    let fits = d.kind == "udm" && TESTED_AP_GUARD_MODELS.contains(&d.model.as_str()) && arch_fits;
    if fits || d.kind.is_empty() || d.model.is_empty() || d.id.is_none() {
        Verdict::Wait
    } else if d.id.as_deref() != device_id {
        Verdict::Gone("it was adopted in UniFi again as another device")
    } else {
        Verdict::Remove
    }
}

/// Removes the guard from the former targets that are due, and reports those it is left on.
pub(super) async fn retire(ctx: &mut ReconcileCtx<'_>) {
    let waiting = ctx.deploy_state.by_mac.values().any(|r| pending(r).is_some());
    if waiting && ctx.former_next.is_none_or(|at| Instant::now() >= at) {
        match try_each(ctx).await {
            Ok(()) => *ctx.former_next = Some(Instant::now() + EVERY),
            // Decides nothing and counts for nothing: asked again at the next reconcile.
            Err(e) => {
                tracing::debug!(error = %crate::diag::cap_chain(&e), "asking UniFi about former AP guard targets failed")
            }
        }
    }
    let left: Vec<_> = ctx
        .deploy_state
        .by_mac
        .iter()
        .filter_map(|(mac, rec)| {
            let former = pending(rec).filter(|f| !f.error.is_empty())?;
            Some((
                AP_GUARD_LEFT_BEHIND.to_owned(),
                Some(mac.clone()),
                Some(serde_json::json!({ "name": rec.name, "error": former.error })),
            ))
        })
        .collect();
    ctx.edge
        .conditions
        .sync_kinds(Source::ApGuard, &[AP_GUARD_LEFT_BEHIND], &left);
}

fn pending(rec: &ApDeployRecord) -> Option<&Former> {
    rec.former.as_ref().filter(|f| f.tries < MAX_TRIES)
}

/// An error means the controller, or the right to write to its devices, couldn't be asked.
async fn try_each(ctx: &mut ReconcileCtx<'_>) -> Result<()> {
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
        let done = match decide(ctx, &mac, &devices) {
            Step::Wait => None,
            Step::Stuck(e) => Some(Err(e)),
            // A removal can take minutes, and Core may have changed its mind meanwhile.
            Step::Uninstall { .. } if !still_former(ctx, &mac) => continue,
            Step::Uninstall { ip, alias, token } => {
                if auth.is_none() {
                    let login = super::ssh_auth(ctx.cfg, super::read_mgmt(&client, &site)).await;
                    auth = Some(login.map_err(|e| crate::diag::cap_chain(&e)));
                }
                Some(match &auth {
                    Some(Ok(auth)) => {
                        super::remove::uninstall_over_ssh(ip, &alias, auth, ctx.known_hosts, &token).await
                    }
                    Some(Err(e)) => Err(anyhow!("{e}")),
                    None => Err(anyhow!("no SSH login")),
                })
            }
        };
        record(ctx, &mac, done)?;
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

enum Step {
    Wait,
    Stuck(anyhow::Error),
    Uninstall {
        ip: Ipv4Addr,
        alias: String,
        token: String,
    },
}

fn decide(ctx: &ReconcileCtx<'_>, mac: &str, devices: &[WDevice]) -> Step {
    let Some(rec) = ctx.deploy_state.by_mac.get(mac) else {
        return Step::Wait;
    };
    let device = devices.iter().find(|d| d.mac.trim().eq_ignore_ascii_case(mac));
    let id = rec.device_id.as_deref();
    match verdict(device, id) {
        Verdict::Wait => Step::Wait,
        Verdict::Gone(why) => Step::Stuck(anyhow!("{why}")),
        Verdict::Remove => match super::remove::locate(device, mac, id, ctx.known_hosts) {
            Ok((ip, alias)) => {
                let token = rec.former.as_ref().and_then(|f| f.token.as_ref());
                let token = token.map_or_else(String::new, |t| t.token.clone());
                Step::Uninstall { ip, alias, token }
            }
            Err(e) => Step::Stuck(e),
        },
    }
}

/// Notes how a try ended; `None` when it decided nothing.
fn record(ctx: &mut ReconcileCtx<'_>, mac: &str, done: Option<Result<()>>) -> Result<()> {
    let error = match done {
        Some(Ok(())) => {
            tracing::info!(mac = %mac, "removed picket-unifi-guard from an AP that is no target any more");
            ctx.deploy_state.by_mac.remove(mac);
            return ctx.deploy_state.save(ctx.state_path);
        }
        Some(Err(e)) => crate::diag::cap_chain(&e),
        None => String::new(),
    };
    if let Some(rec) = ctx.deploy_state.by_mac.get_mut(mac)
        && let Some(former) = &mut rec.former
    {
        former.tries += u32::from(!error.is_empty());
        former.error = error;
        if former.tries == MAX_TRIES {
            tracing::warn!(mac = %mac, name = %rec.name, error = %former.error,
                "giving up on removing picket-unifi-guard from this AP; remove it by hand");
        }
    }
    ctx.deploy_state.save(ctx.state_path)
}

#[cfg(test)]
mod tests {
    use picket_api::edge_config::ApGuardTarget;

    use super::super::tests::{Harness, sample_target};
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
        let waits: [fn(&mut WDevice); 7] = [
            |_| {},
            |d| d.ip = None,
            |d| d.state = Some(0),
            |d| d.architecture = None,
            |d| d.adopted = None,
            |d| d.kind = String::new(),
            |d| d.model = String::new(),
        ];
        for (i, edit) in waits.into_iter().enumerate() {
            assert_eq!(v(&device(edit)), Verdict::Wait, "{i}");
        }
        for gone in [
            verdict(None, Some("dev-1")),
            v(&device(|d| d.adopted = Some(false))),
            verdict(Some(&device(|d| d.model = "U6-Pro".into())), Some("dev-0")),
        ] {
            assert!(matches!(gone, Verdict::Gone(_)), "{gone:?}");
        }
    }

    /// The access point deployed to, then no longer named by Core.
    async fn left_out() -> (Harness, ApGuardTarget) {
        let mut h = Harness::start().await;
        let target = sample_target(Some("dev-1"));
        let token = h
            .tokens
            .lock()
            .unwrap()
            .ensure_token(&target.mac, Some("dev-1"), "r");
        token.unwrap();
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

        /// One try with `devices` listed; returns the tokens a guard was uninstalled with.
        async fn try_with(&mut self, devices: &[WDevice], works: bool) -> Vec<String> {
            let mut calls = Vec::new();
            let mut ctx = self.ctx();
            for mac in due(&ctx) {
                let done = match decide(&ctx, &mac, devices) {
                    Step::Wait => None,
                    Step::Stuck(e) => Some(Err(e)),
                    Step::Uninstall { token, .. } => {
                        calls.push(token);
                        Some(if works {
                            Ok(())
                        } else {
                            Err(anyhow!("No route to host"))
                        })
                    }
                };
                record(&mut ctx, &mac, done).unwrap();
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
            super::super::ApDeployStateFile::load(&self.state_path)
        }
    }

    #[tokio::test]
    async fn a_former_target_keeps_its_record_until_the_guard_is_off_it() {
        let (mut h, target) = left_out().await;
        // Its token no longer works here, but is kept with the record and its host key, on disk.
        assert!(h.tokens.lock().unwrap().by_mac.is_empty());
        let token = h.saved().by_mac[&target.mac]
            .former
            .clone()
            .unwrap()
            .token
            .unwrap()
            .token;
        assert!(
            std::fs::read_to_string(&h.known_hosts)
                .unwrap()
                .contains("ssh-ed25519")
        );
        // No controller answered: nothing decided, nothing counted.
        assert_eq!(h.left_behind(), None);
        assert_eq!(h.saved().by_mac[&target.mac].former.as_ref().unwrap().tries, 0);

        // No address in UniFi for a while: nothing happens.
        assert!(h.try_with(&[device(|d| d.ip = None)], true).await.is_empty());
        assert_eq!(h.left_behind(), None);

        let changed = [device(|d| d.model = "U6-Pro".into())];
        assert_eq!(h.try_with(&changed, false).await, std::slice::from_ref(&token));
        assert_eq!(h.left_behind().as_deref(), Some("No route to host"));
        // Offline is no reason to forget it either.
        let offline = [device(|d| {
            d.model = "U6-Pro".into();
            d.state = Some(0);
        })];
        assert!(h.try_with(&offline, true).await.is_empty());
        assert!(h.left_behind().unwrap().contains("isn't connected"));

        assert_eq!(h.try_with(&changed, true).await, [token]);
        assert_eq!(h.left_behind(), None);
        assert!(h.saved().by_mac.is_empty());
    }

    #[tokio::test]
    async fn one_gone_from_unifi_is_named_until_the_tries_run_out_and_recorded_after() {
        let (mut h, target) = left_out().await;
        let other = [device(|d| d.mac = "02:00:00:00:00:09".into())];
        for _ in 1..MAX_TRIES {
            assert!(h.try_with(&other, true).await.is_empty());
        }
        assert_eq!(h.left_behind().as_deref(), Some("UniFi no longer lists it"));
        h.try_with(&other, true).await;
        assert_eq!(h.left_behind(), None);
        // For `remove-ap-guards`, and it is never tried again by itself.
        assert!(h.saved().by_mac.contains_key(&target.mac));
        let changed = [device(|d| d.model = "U6-Pro".into())];
        assert!(h.try_with(&changed, true).await.is_empty());
    }

    #[tokio::test]
    async fn a_target_again_gets_its_token_back_and_no_removal() {
        let (mut h, target) = left_out().await;
        let token = h.saved().by_mac[&target.mac]
            .former
            .clone()
            .unwrap()
            .token
            .unwrap();
        h.try_with(&[device(|d| d.model = "U6-Pro".into())], false).await;
        assert!(h.left_behind().is_some());
        h.targets(std::slice::from_ref(&target)).await;
        assert_eq!(h.left_behind(), None);
        assert_eq!(h.saved().by_mac[&target.mac].former, None);
        assert_eq!(h.tokens.lock().unwrap().by_mac[&target.mac], token);
        assert_eq!(h.saved().by_mac[&target.mac].version, "0.1.0");
    }
}
