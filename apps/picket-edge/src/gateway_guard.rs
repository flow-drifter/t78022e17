//! Asks for an update of the `picket-unifi-guard` installed on this gateway itself.
//!
//! The guard is to have the edge's own release. Once this edge runs and has passed its trial, it downloads
//! the signed guard that core offers for access points too, and writes `releases/guard.json`. The updater
//! checks it as root and hands it to the installed guard, which tries it out and goes back by itself if it
//! is bad (`docs/decisions/0360-the-gateways-own-guard-updates-itself.md`). A guard that isn't installed stays
//! so, and a newer one stays too.

use std::cmp::Ordering;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use picket_api::edge_config::GuardReleaseOffer;
use picket_api::files::MissingFile;
use picket_api::session::condition_kind::EXTERNAL_HEALTH_FAILED;
use picket_api::update::{Pending, compare_versions};
use serde::Deserialize;
use tokio::time::Instant;

use crate::ap_guard::{DIR_NAME, fetch_verified_guard_binary};
use crate::conditions::Source;
use crate::edge::Edge;
use crate::external_health::cap_text;
use crate::fsutil::{self, WriteOpts};

/// How the guard's last update went, in its own words (`State` in its `update.rs`).
const RESULT: &str = "/data/picket-unifi-guard/guard-update.json";
/// Its `uninstall` removes this, but that of 1.0.2 leaves the result.
const UNIT: &str = "/etc/systemd/system/picket-unifi-guard.service";
const REQUEST: &str = "guard.json";
/// The key of the condition, which core shows as an alert.
const CHECK_NAME: &str = "picket-unifi-guard-update";
const EVERY: Duration = Duration::from_secs(60);
/// After the edge's start, for the gateway to come up and for a guard on trial to be judged.
const FIRST: Duration = Duration::from_secs(10 * 60);
/// The guard needs some minutes for an update. Doubles with each further try.
const RETRY: Duration = Duration::from_secs(30 * 60);
const MAX_RETRY: Duration = Duration::from_secs(24 * 60 * 60);
/// How long the guard may be older before that is reported, unless its update failed.
const GRACE: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct LastUpdate {
    version: String,
    /// `failed`, `ok` and `trial` end the tries for `version`. Any other value, also one of a later guard, doesn't.
    state: String,
    reason: Option<String>,
}

/// Why the guard is older than the edge.
#[derive(Debug, PartialEq)]
enum Older {
    /// It can be updated to this.
    Offered(GuardReleaseOffer),
    /// This edge can do nothing now.
    Waits(&'static str),
    /// It has been tried, and the guard went back.
    Failed(String),
}

/// `None` if the guard isn't older than `own`, the edge's version, or doesn't tell. `last` is `None` if
/// that can't be read.
fn older(
    guard: Option<&str>,
    own: &str,
    arch: &str,
    updates_enabled: bool,
    offer: Option<&GuardReleaseOffer>,
    last: Option<&LastUpdate>,
) -> Option<Older> {
    let order = guard.and_then(|guard| compare_versions(guard, own));
    if order == Some(Ordering::Greater) {
        return None;
    }
    // First, as the guard may not have gone back, and then has this version, or doesn't even report.
    if let Some(last) = last
        && last.version == own
        && last.state == "failed"
    {
        let why = cap_text(last.reason.as_deref().unwrap_or("no reason given"), 400);
        return Some(Older::Failed(format!(
            "the update to {own} failed and isn't tried again by itself; to try it, run `picket-unifi-guard update` \
             of {own} on the gateway. What was wrong: {why}"
        )));
    }
    if order != Some(Ordering::Less) {
        return None;
    }
    let Some(last) = last else {
        // It may be that this version failed.
        return Some(Older::Waits("its guard-update.json can't be read"));
    };
    if last.version == own && matches!(&*last.state, "ok" | "trial") {
        return Some(Older::Waits(
            "that version was installed and somebody put an older one back; run `picket-unifi-guard update` of the \
             new one by hand to change that",
        ));
    }
    if !updates_enabled {
        return Some(Older::Waits("updates_enabled is false in edge.json"));
    }
    match offer {
        Some(offer) if offer.version == own && offer.arch == arch => Some(Older::Offered(offer.clone())),
        _ => Some(Older::Waits(
            "core offers no guard of the edge's release for this gateway",
        )),
    }
}

pub async fn run(edge: Arc<Edge>) -> Result<()> {
    let own = picket_api::release_version();
    let mut next_try = Instant::now() + FIRST;
    let mut retry = RETRY;
    let mut since = None;
    let mut last_error = None;
    loop {
        tokio::time::sleep(EVERY).await;
        let guard = edge.guard.load_full();
        let guard = guard.as_ref().and_then(|g| g.version.as_deref());
        let last = tokio::task::spawn_blocking(|| last_update(Path::new(RESULT), Path::new(UNIT))).await?;
        let desired = edge.ap_guard.desired();
        let older = older(
            guard,
            own,
            crate::sysinfo::arch(),
            edge.local.updates_enabled,
            desired.guard_release.as_ref(),
            last.as_ref(),
        );
        let Some(older) = older else {
            (since, last_error, retry) = (None, None, RETRY);
            report(&edge, None);
            continue;
        };
        let since = *since.get_or_insert_with(Instant::now);
        if let Older::Offered(offer) = &older
            && Instant::now() >= next_try
        {
            next_try = Instant::now() + retry;
            retry = (retry * 2).min(MAX_RETRY);
            tracing::info!("asking for the update of this gateway's picket-unifi-guard to {own}");
            last_error = request(&edge, offer)
                .await
                .err()
                .map(|e| crate::diag::cap_chain(&e));
            if let Some(e) = &last_error {
                tracing::warn!("cannot ask for the update of picket-unifi-guard: {e}");
            }
        }
        let why = match older {
            Older::Failed(why) => why,
            _ if since.elapsed() < GRACE => continue,
            Older::Waits(why) => why.to_owned(),
            Older::Offered(_) => last_error.clone().unwrap_or_else(|| {
                "its update hasn't taken effect; see `journalctl -u picket-edge-update -u \
                 picket-unifi-guard-update` on the gateway"
                    .to_owned()
            }),
        };
        let guard = guard.unwrap_or("of an unknown version");
        report(
            &edge,
            Some(format!(
                "picket-unifi-guard on this gateway is {guard}, and the edge {own}: {why}"
            )),
        );
    }
}

fn report(edge: &Edge, failure: Option<String>) {
    let finding = failure.map(|why| {
        let detail = serde_json::json!({"status": "failed", "summary": why, "failures": [why]});
        (
            EXTERNAL_HEALTH_FAILED.to_owned(),
            Some(CHECK_NAME.to_owned()),
            Some(detail),
        )
    });
    let findings: Vec<_> = finding.into_iter().collect();
    edge.conditions
        .sync_kinds(Source::GatewayGuard, &[EXTERNAL_HEALTH_FAILED], &findings);
}

/// `None` if it can't be read. Without a file there was no update, and without the guard's `unit` it doesn't matter.
fn last_update(path: &Path, unit: &Path) -> Option<LastUpdate> {
    if matches!(std::fs::symlink_metadata(unit).missing_as_none(), Ok(None)) {
        return Some(LastUpdate::default());
    }
    let read = fsutil::read_bounded(path, 64 << 10)
        .missing_as_none()
        .map_err(anyhow::Error::from)
        .and_then(|bytes| {
            Ok(bytes.map_or_else(|| Ok(LastUpdate::default()), |b| serde_json::from_slice(&b))?)
        });
    read.inspect_err(|e| tracing::warn!("{}: {e:#}", path.display()))
        .ok()
}

/// Downloads the guard and asks the updater to hand it over. The updater deletes the request.
async fn request(edge: &Edge, offer: &GuardReleaseOffer) -> Result<()> {
    let base = edge.layout.root.join(DIR_NAME);
    fetch_verified_guard_binary(edge, &base, offer).await?;
    let files = base.join("bin").join(&offer.manifest_blake3);
    let releases = edge.layout.releases_dir();
    let (version, blake3) = (offer.version.clone(), offer.manifest_blake3.clone());
    tokio::task::spawn_blocking(move || {
        let text = |name: &str, max| -> Result<String> {
            Ok(String::from_utf8(fsutil::read_bounded(&files.join(name), max)?)?)
        };
        let request = Pending {
            version,
            blake3,
            manifest: text("manifest.json", picket_release::MAX_MANIFEST)?,
            minisig: text("manifest.json.minisig", picket_release::MAX_SIGNATURE)?,
            ..Pending::default()
        };
        fsutil::create_dir_all_mode(&releases, 0o750)?;
        fsutil::atomic_write(
            &releases.join(REQUEST),
            &serde_json::to_vec(&request)?,
            WriteOpts::mode(0o640),
        )
        .context("writing the request")
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ap_guard::tests::Harness;

    fn offer(version: &str, arch: &str) -> GuardReleaseOffer {
        GuardReleaseOffer {
            version: version.into(),
            arch: arch.into(),
            ..GuardReleaseOffer::default()
        }
    }

    #[test]
    fn only_an_older_guard_is_updated_and_only_to_the_edges_release() {
        let ours = offer("1.0.4", "aarch64");
        let none = LastUpdate::default();
        fn find(
            guard: Option<&str>,
            enabled: bool,
            offer: Option<&GuardReleaseOffer>,
            last: &LastUpdate,
        ) -> Option<Older> {
            older(guard, "1.0.4", "aarch64", enabled, offer, Some(last))
        }

        assert_eq!(
            find(Some("1.0.3"), true, Some(&ours), &none),
            Some(Older::Offered(ours.clone()))
        );
        // Not installed or silent, up to date, and installed by hand or left by a newer edge.
        for guard in [None, Some("1.0.4"), Some("1.0.5")] {
            assert_eq!(find(guard, true, Some(&ours), &none), None, "{guard:?}");
        }
        // Core is newer than this edge, has no guard, or has none for this machine.
        for offer in [
            Some(offer("1.0.5", "aarch64")),
            None,
            Some(offer("1.0.4", "x86_64")),
        ] {
            assert!(matches!(
                find(Some("1.0.3"), true, offer.as_ref(), &none),
                Some(Older::Waits(_))
            ));
        }
        assert!(matches!(
            find(Some("1.0.3"), false, Some(&ours), &none),
            Some(Older::Waits(_))
        ));
    }

    /// The request is what the updater needs to check the guard without the edge.
    #[tokio::test]
    async fn the_request_holds_the_signed_manifest() {
        let keys = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
        let h = Harness::start_trusting(Some(keys.pk.to_base64())).await;
        let binary = b"a guard".as_slice();
        let manifest = picket_release::generate_guard("1.0.4", "aarch64", || Ok(binary)).unwrap();
        let comment = "picket-unifi-guard-manifest 1.0.4 aarch64";
        let signature = minisign::sign(Some(&keys.pk), &keys.sk, &manifest[..], Some(comment), None)
            .unwrap()
            .into_string();
        let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
        let offer = GuardReleaseOffer {
            manifest_blake3: hash(&manifest),
            binary_blake3: hash(binary),
            size: binary.len() as u64,
            ..offer("1.0.4", "aarch64")
        };
        // Downloaded already, so that this needs no core.
        let layout = &h.edge().layout;
        let dir = layout
            .root
            .join(DIR_NAME)
            .join("bin")
            .join(&offer.manifest_blake3);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.json"), &manifest).unwrap();
        std::fs::write(dir.join("manifest.json.minisig"), &signature).unwrap();
        std::fs::write(dir.join(picket_release::GUARD_BINARY), binary).unwrap();

        request(h.edge(), &offer).await.unwrap();
        let written = std::fs::read(layout.releases_dir().join(REQUEST)).unwrap();
        let written: Pending = serde_json::from_slice(&written).unwrap();
        assert_eq!(
            (written.version.as_str(), &written.blake3, &written.minisig),
            ("1.0.4", &offer.manifest_blake3, &signature)
        );
        assert_eq!(written.manifest.as_bytes(), manifest);
    }

    /// The edge itself runs this. Its first hour is the time an update may take.
    #[tokio::test]
    async fn an_older_guard_is_reported_after_an_hour() {
        let dir = tempfile::tempdir().unwrap();
        let (config, data, run) = (
            dir.path().join("edge.json"),
            dir.path().join("data"),
            dir.path().join("run"),
        );
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&run).unwrap();
        std::fs::write(&config, r#"{"ap_guard": {"enabled": false}}"#).unwrap();
        let running = crate::service::start(
            crate::service::Options {
                config: Some(config),
                data_dir: Some(data),
                runtime_dir: run,
            },
            crate::service::Tuning {
                interfaces: Some(crate::dns::interfaces::Interfaces::simulated(Default::default())),
                neighbours: Some(crate::neighbours::Neighbours::new()),
                // It looks for a guard once, at the start.
                external_health: crate::external_health::ExternalHealthTuning {
                    dir: dir.path().join("health"),
                    every: Duration::from_secs(24 * 60 * 60),
                    ..Default::default()
                },
                ..Default::default()
            },
            |_| {},
        )
        .await
        .unwrap();
        tokio::time::pause();
        let edge = &running.edge;
        // flaky-ok: the clock is paused, so this is a manual time
        let minutes = |n: u64| tokio::time::sleep(Duration::from_secs(n * 60));
        tokio::time::timeout(Duration::from_secs(60), async {
            while edge.guard.load().is_none() {
                // flaky-ok: waits for the first look, on the paused clock
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let guard = |version: &str| {
            edge.guard.store(Some(Arc::new(picket_api::session::GuardStatus {
                version: Some(version.into()),
                ..Default::default()
            })));
        };
        let reported = || edge.conditions.is_set(EXTERNAL_HEALTH_FAILED, Some(CHECK_NAME));

        guard("1.0.2");
        minutes(55).await;
        assert!(!reported());
        minutes(10).await;
        assert!(reported());
        guard(picket_api::release_version());
        minutes(2).await;
        assert!(!reported(), "it is up to date");
        // The hour starts anew.
        guard("1.0.2");
        minutes(55).await;
        assert!(!reported());
        minutes(10).await;
        assert!(reported());
    }

    #[test]
    fn a_failed_update_is_not_tried_again() {
        let ours = offer("1.0.4", "aarch64");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guard-update.json");
        let next = |text: &str| {
            std::fs::write(&path, text).unwrap();
            older(
                Some("1.0.3"),
                "1.0.4",
                "aarch64",
                true,
                Some(&ours),
                last_update(&path, &path).as_ref(),
            )
        };
        assert_eq!(
            next(r#"{"version": "1.0.4", "state": "failed", "reason": "no LAN"}"#),
            Some(Older::Failed(
                "the update to 1.0.4 failed and isn't tried again by itself; to try it, run `picket-unifi-guard \
                 update` of 1.0.4 on the gateway. What was wrong: no LAN"
                    .into()
            ))
        );
        for text in [
            r#"{"version": "1.0.3", "state": "failed"}"#,
            r#"{"version": "1.0.4", "state": "interrupted"}"#,
            r#"{"version": "1.0.4", "state": "of a later guard", "more": 1}"#,
        ] {
            assert_eq!(next(text), Some(Older::Offered(ours.clone())), "{text}");
        }
        // Somebody chose the older one, or it can't be told whether this version failed.
        for text in [
            r#"{"version": "1.0.4", "state": "ok"}"#,
            r#"{"version": "1.0.4", "state": "trial"}"#,
            "{",
        ] {
            assert!(matches!(next(text), Some(Older::Waits(_))), "{text}");
        }
        // Only with a guard that is still installed, also if it doesn't report.
        std::fs::write(&path, r#"{"version": "1.0.4", "state": "failed"}"#).unwrap();
        let alert = |unit: &Path| {
            let last = last_update(&path, unit);
            older(None, "1.0.4", "aarch64", true, Some(&ours), last.as_ref())
        };
        assert!(matches!(alert(dir.path()), Some(Older::Failed(_))));
        assert_eq!(alert(&dir.path().join("uninstalled")), None);
        std::fs::remove_file(&path).unwrap();
        assert!(last_update(&path, dir.path()).unwrap().version.is_empty());
        // It didn't get back, or to a guard that doesn't even report. A newer one is somebody's choice.
        let failed = LastUpdate {
            version: "1.0.4".into(),
            state: "failed".into(),
            reason: None,
        };
        let find = |guard| older(guard, "1.0.4", "aarch64", true, Some(&ours), Some(&failed));
        assert!(matches!(find(None), Some(Older::Failed(_))));
        assert!(matches!(find(Some("1.0.4")), Some(Older::Failed(_))));
        assert_eq!(find(Some("1.0.5")), None);
    }
}
