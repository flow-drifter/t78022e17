//! Where a check reads a provider's files: from the source that the provider names or, while that one can't be
//! read, from the backup that its preset names.
//!
//! The provider's row stays as it is. Another module or config there is an edit of the source, which starts its
//! feeds' schedules over. So the backup, and what a preset knows of the accounts, count for a check alone.
//!
//! - **To the backup:** the first source has failed as a whole for [`AFTER`], or for [`AFTER_GONE`] if it isn't
//!   there or is another account's now. Each check that fails then asks the backup too, and Core stays with it
//!   if it works. Where the network here is down, both fail and nothing changes.
//! - **Back:** the first source is asked every [`TRY_FIRST`] and at "Check now", and taken once it works.
//! - The source that isn't in use is asked by a check of every feed only. It doesn't count as working if it has
//!   other, older content.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use picket_git::{Known, NotThere, OLDER, OtherAccount};
use serde_json::json;

use super::Cause;
use super::presets::{self, Backup, Preset};
use super::store::ProviderState;
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::config::model::FeedProviderDef;
use crate::modules::download::{CheckError, CheckOutcome, DownloadModule, ProviderCheck};

const AFTER: SignedDuration = SignedDuration::from_hours(24);
const AFTER_GONE: SignedDuration = SignedDuration::from_hours(1);
/// The failed checks it takes too, the one that asks the backup included.
const FAILED_CHECKS: u32 = 3;
const TRY_FIRST: SignedDuration = SignedDuration::from_hours(6);

/// A source: the provider as if it named this one.
#[derive(Clone)]
pub struct Source {
    pub def: FeedProviderDef,
    pub module: Arc<dyn DownloadModule>,
}

/// The sources of one check.
#[derive(Clone)]
pub struct Sources {
    pub in_use: Source,
    /// The one to ask too: the first source while the backup is in use, else the backup if the first fails.
    pub other: Option<Source>,
    pub on_backup: bool,
    /// The first source has failed for [`AFTER`].
    pub long: bool,
}

impl Sources {
    /// `p`'s, whose own module is `module`, for a check that begins `now`. Without its `whole` set of feeds, a check
    /// can't tell whether the other source is as good.
    pub fn of(
        reg: &picket_download::Registry,
        p: &FeedProviderDef,
        module: Arc<dyn DownloadModule>,
        st: &ProviderState,
        cause: Cause,
        now: Timestamp,
        whole: bool,
    ) -> Self {
        let on_backup = st.backup_since.is_some();
        let backup = backup_of(reg, p).and_then(|b| {
            let mut def = p.clone();
            def.module.clone_from(&b.module);
            // From the preset alone: what the provider sets, a token say, is for its own server.
            def.config.clone_from(&b.config);
            know(&mut def, b.account, !on_backup);
            let module = reg.get(&b.module).filter(|_| reg.plugin(&b.module).is_none())?;
            Some(Source { def, module })
        });
        // Without a backup the first source is the one in use, whose older content is taken like any other.
        let first = Source {
            def: first(reg, p, on_backup && backup.is_some()),
            module,
        };
        // A time later than now was dated by a clock that was ahead.
        let since = |t: Option<Timestamp>| t.map(|t| now.duration_since(t));
        match (backup, on_backup) {
            (Some(backup), true) => {
                let waits = since(st.first_tried_at).is_some_and(|t| !t.is_negative() && t < TRY_FIRST);
                let ask = whole && (cause == Cause::CheckNow || st.failures > 0 || !waits);
                Self {
                    in_use: backup,
                    other: ask.then_some(first),
                    on_backup: true,
                    long: false,
                }
            }
            (backup, _) => {
                let failing = since(st.failing_since).filter(|_| st.failures + 1 >= FAILED_CHECKS);
                Self {
                    in_use: first,
                    other: backup.filter(|_| whole && failing.is_some_and(|t| t >= AFTER_GONE)),
                    on_backup: false,
                    long: failing.is_some_and(|t| t >= AFTER),
                }
            }
        }
    }

    /// For a first source that has failed for a day, whose modules aren't asked for here.
    #[cfg(test)]
    pub fn failing_long(on_backup: bool) -> Self {
        let module = crate::modules::download::builtin()
            .get("gitlab")
            .expect("a module");
        let source = Source {
            def: FeedProviderDef::default(),
            module,
        };
        Self {
            in_use: source.clone(),
            other: Some(source),
            on_backup,
            long: true,
        }
    }

    /// Whether the backup is asked after this outcome of the first source.
    pub fn fails(&self, outcome: &Result<ProviderCheck, CheckError>) -> bool {
        // A rate limit, a missing route and a list over the limit say nothing of the source.
        let reason = |e: &CheckError| match e {
            CheckError::Failed(e) => self.long || e.is::<NotThere>() || e.is::<OtherAccount>(),
            _ => false,
        };
        match outcome {
            Err(e) => reason(e),
            Ok(pc) => {
                let mut errors = pc.files.iter().filter_map(|(_, r)| r.as_ref().err());
                pc.files.iter().all(|(_, r)| r.is_err()) && errors.any(reason)
            }
        }
    }
}

/// Whether the source that isn't in use can take over after this outcome of it: every list that it has was read, and
/// none is older. One that wasn't could be older, and nothing would compare it later.
pub fn takes_over(outcome: &Result<ProviderCheck, CheckError>) -> bool {
    let Ok(pc) = outcome else { return false };
    let no_reason = |e: &CheckError| matches!(e, CheckError::Missing | CheckError::OverDownloadLimit(_));
    let good = |r: &Result<CheckOutcome, CheckError>| match r {
        Ok(o) => !is_older(o),
        Err(e) => no_reason(e),
    };
    let mut files = pc.files.iter().map(|(_, r)| r);
    (pc.files.is_empty() || files.clone().any(Result::is_ok)) && files.all(good)
}

fn is_older(o: &CheckOutcome) -> bool {
    matches!(o, CheckOutcome::Unchanged { method, .. } if *method == OLDER)
}

/// Which source a check's outcome is from, and what it found of both.
#[derive(Default)]
pub struct ReadFrom {
    pub backup: bool,
    /// Why it isn't from the first source, when the check asked that too.
    pub first_error: Option<String>,
    /// The first source was read, and is the account's, whether or not it was good enough to take over.
    pub first_read: bool,
    /// What says that the first source, and the backup, belong to another account than the preset's.
    pub strangers: [Option<String>; 2],
}

/// The alerts for the provider's sources, in the transaction that stores a check.
///
/// - One for each source that belongs to another account now, until it is `read` again. The backup's ends once the
///   first source `worked` again too, as nothing asks the backup then.
/// - One while the backup is in use, with `first_error`, why the first source isn't. If somebody resolves it, it stays
///   so until the next time.
#[expect(clippy::too_many_arguments, reason = "what one check found")]
pub fn alerts_in(
    alerts: &Alerts,
    tx: &rusqlite::Transaction<'_>,
    p: &FeedProviderDef,
    from: &ReadFrom,
    first_error: Option<&str>,
    read: bool,
    worked: bool,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let end = Some(json!({"by": "a check read the source"}));
    let [first, backup] = &from.strangers;
    for (stranger, suffix, what, read) in [
        (first, "", "source", from.first_read || read && !from.backup),
        (
            backup,
            ":backup",
            "backup source",
            if from.backup { read } else { worked },
        ),
    ] {
        let key = format!("feed_provider_other_account:{}{suffix}", p.id);
        let Some(error) = stranger else {
            if read {
                alerts.resolve_in(tx, &key, end.as_ref(), ch)?;
            }
            continue;
        };
        let meanwhile = if from.backup && suffix.is_empty() {
            "Picket takes nothing from it. It reads the same lists from the preset's other source."
        } else {
            "Picket takes nothing from it. The lists in place stay, without updates."
        };
        let title = format!(
            "Feed provider {}: its {what} belongs to somebody else now",
            p.name
        );
        let steps = [
            "Don't trust this source, nor set it up again by hand: whoever has its name now can publish any list there.",
            meanwhile,
            "An update of Picket will bring a new source. Until then there is nothing to do.",
        ];
        let details = json!({"last_error": error, "steps": steps});
        let spec = RaiseSpec::new(
            "feed_provider_other_account",
            Severity::Warning,
            key,
            title,
            details,
        )
        .feed_provider(p.id.clone());
        if Alerts::is_open_in(tx, &spec.dedupe_key)? {
            alerts.refresh_open_in(tx, &spec, ch)?;
        } else {
            alerts.raise_in(tx, &spec, ch)?;
        }
    }
    let key = format!("feed_provider_on_backup:{}", p.id);
    if !from.backup {
        alerts.resolve_in(tx, &key, end.as_ref(), ch)?;
        return Ok(());
    }
    let title = format!("Feed provider {} reads its lists from the backup source", p.name);
    let steps = [
        "There is nothing to do. Picket reads the same lists from the preset's other source.",
        "It tries the first source every six hours, and goes back to it once it works.",
    ];
    let details = json!({"last_error": first_error, "steps": steps});
    let spec = RaiseSpec::new("feed_provider_on_backup", Severity::Warning, key, title, details)
        .feed_provider(p.id.clone());
    match Alerts::unsettled_in(tx, &spec.dedupe_key)? {
        None => drop(alerts.raise_in(tx, &spec, ch)?),
        Some(true) => drop(alerts.refresh_open_in(tx, &spec, ch)?),
        Some(false) => {}
    }
    Ok(())
}

/// What says that the source belongs to another account.
pub fn stranger(outcome: &Result<ProviderCheck, CheckError>) -> Option<String> {
    match outcome {
        Err(CheckError::Failed(e)) if e.is::<OtherAccount>() => Some(e.to_string()),
        _ => None,
    }
}

/// Why a source isn't read.
pub fn problem(outcome: &Result<ProviderCheck, CheckError>) -> String {
    let e = match outcome {
        Err(e) => Some(e),
        Ok(pc) if pc.files.iter().any(|(_, r)| r.as_ref().is_ok_and(is_older)) => None,
        Ok(pc) => pc.files.iter().find_map(|(_, r)| r.as_ref().err()),
    };
    e.map_or_else(
        || "its lists are older than those in use".into(),
        ToString::to_string,
    )
}

/// Whether `p` reads `preset`'s own source with the built-in module. Another project, branch or folder is another
/// source. While a plugin is in the module's place, nothing says that it takes what Core adds.
fn reads(reg: &picket_download::Registry, preset: &Preset, p: &FeedProviderDef) -> bool {
    let own = preset
        .provider
        .clone()
        .map(serde_json::from_value::<FeedProviderDef>);
    reg.plugin(&p.module).is_none() && matches!(own, Some(Ok(own)) if presets::same_source(reg, &own, p))
}

/// The backup for `p`: that of the preset it names, while it reads the preset's own source.
pub fn backup_of(reg: &picket_download::Registry, p: &FeedProviderDef) -> Option<&'static Backup> {
    let preset = presets::get(p.preset.as_ref()?.get("id")?.as_str()?)?;
    preset.backup.as_ref().filter(|_| reads(reg, preset, p))
}

/// `p` with the account that its project belongs to, if a preset reads that project too: whether `p` names the
/// preset doesn't matter.
fn first(reg: &picket_download::Registry, p: &FeedProviderDef, no_older: bool) -> FeedProviderDef {
    let known = |preset: &Preset| preset.account.filter(|_| reads(reg, preset, p));
    let mut first = p.clone();
    if let Some(account) = presets::all().iter().find_map(known) {
        know(&mut first, account, no_older);
    }
    first
}

fn know(p: &mut FeedProviderDef, account: u64, no_older: bool) {
    let known = Known { account, no_older };
    if let (Some(config), Ok(known)) = (p.config.as_object_mut(), serde_json::to_value(known)) {
        config.insert("known".into(), known);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use picket_download::{ModuleDescription, Plugin};
    use serde_json::{Value, json};

    use super::*;

    fn provider(config: Value) -> FeedProviderDef {
        let p =
            json!({"id": "x", "name": "x", "module": "gitlab", "preset": {"id": "hagezi"}, "config": config});
        serde_json::from_value(p).unwrap()
    }

    /// The account goes with a preset's project, whatever token is set with it, and whether or not the provider
    /// names the preset. It is left out while a plugin is in the module's place, and back as soon as the built-in one runs again.
    #[test]
    fn the_account_goes_with_the_presets_project_and_the_built_in_module() {
        let reg = crate::modules::download::builtin().clone();
        let own = json!({"project": "HaGeZi/mirror", "folder": "dns-blocklists", "token": "${secret:t}"});
        let p = provider(own);
        let known = || first(&reg, &p, false).config.get("known").cloned();
        let want = Some(json!({"account": 53554079, "no_older": false}));
        assert_eq!(known(), want);
        for other in [
            json!({"project": "hagezi/mirror"}),
            json!({"project": "mine/mirror", "folder": "dns-blocklists"}),
            json!({"project": "hagezi/mirror", "folder": "dns-blocklists", "branch": "b"}),
            json!({"project": "hagezi/mirror", "folder": "dns-blocklists", "base_url": "https://git.example"}),
        ] {
            let p = provider(other);
            assert_eq!(first(&reg, &p, false), p);
        }
        let mut detached = p.clone();
        detached.preset = None;
        assert_eq!(first(&reg, &detached, false).config.get("known").cloned(), want);

        let description = ModuleDescription::of(reg.built_in("gitlab").unwrap());
        let plugin = Plugin::new("a".into(), description, [], Err("It is off".into()));
        reg.set_plugin(Arc::new(plugin)).unwrap();
        assert_eq!(known(), None);
        reg.remove_plugin("gitlab");
        assert_eq!(known(), want);
    }

    /// Without a backup any more, the first source is read like any other, its older content too.
    #[test]
    fn only_a_source_with_a_backup_leaves_older_content_alone() {
        let reg = crate::modules::download::builtin().clone();
        let p = provider(json!({"project": "hagezi/mirror", "folder": "dns-blocklists"}));
        let st = ProviderState {
            backup_since: Some(Timestamp::UNIX_EPOCH),
            ..ProviderState::default()
        };
        let of = |p: &FeedProviderDef| {
            let module = reg.get("gitlab").unwrap();
            let s = Sources::of(&reg, p, module, &st, Cause::CheckNow, Timestamp::UNIX_EPOCH, true);
            let no_older = |s: &Source| s.def.config.pointer("/known/no_older").and_then(Value::as_bool);
            (
                s.in_use.def.module.clone(),
                no_older(&s.in_use),
                s.other.as_ref().and_then(no_older),
            )
        };
        assert_eq!(of(&p), ("github".into(), Some(false), Some(true)));
        let mut detached = p.clone();
        detached.preset = None;
        let first = ("gitlab".to_owned(), Some(false), None);
        assert_eq!(of(&detached), first);

        let description = ModuleDescription::of(reg.built_in("github").unwrap());
        let plugin = Plugin::new("a".into(), description, [], Err("It is off".into()));
        reg.set_plugin(Arc::new(plugin)).unwrap();
        assert_eq!(of(&p), first);
    }

    #[test]
    fn a_source_takes_over_with_every_list_it_has() {
        let works = |files: Vec<Result<CheckOutcome, CheckError>>| {
            let files = files.into_iter().map(|r| ("f".to_owned(), r)).collect();
            takes_over(&Ok(ProviderCheck {
                files,
                ..ProviderCheck::default()
            }))
        };
        let same = || Ok(CheckOutcome::unchanged(1, "tree"));
        assert!(works(vec![]) && works(vec![same(), Err(CheckError::Missing)]));
        assert!(!works(vec![Err(CheckError::Missing)]), "none of them");
        assert!(!works(vec![same(), Ok(CheckOutcome::unchanged(1, OLDER))]));
        assert!(!works(vec![
            same(),
            Err(CheckError::Failed(anyhow::anyhow!("HTTP 500")))
        ]));
        assert!(!takes_over(&Err(CheckError::Missing)));
    }

    /// The backup is asked only if the first source gave no list at all, and for an error that is the source's own.
    /// Then the provider's page has that error, or that the lists there are older.
    #[test]
    fn a_first_source_that_gives_some_list_has_not_failed() {
        let same = || Ok(CheckOutcome::unchanged(1, "tree"));
        let older = || Ok(CheckOutcome::unchanged(1, OLDER));
        let down = || Err(CheckError::Failed(anyhow::anyhow!("HTTP 500")));
        let gone = || Err(picket_git::not_there("it is gone".into()));
        let of = |files: Vec<Result<CheckOutcome, CheckError>>| {
            let files = files.into_iter().map(|r| ("f".to_owned(), r)).collect();
            Ok(ProviderCheck {
                files,
                ..ProviderCheck::default()
            })
        };
        let day = Sources::failing_long(false);
        let hour = Sources {
            long: false,
            ..day.clone()
        };
        for (outcome, after_a_day, after_an_hour) in [
            (of(vec![down(), down()]), true, false),
            (of(vec![down(), gone()]), true, true),
            (of(vec![same(), down()]), false, false),
            (of(vec![same(), gone()]), false, false),
            (of(vec![Err(CheckError::Missing)]), false, false),
            (of(vec![same()]), false, false),
            (gone().map(|_: CheckOutcome| ProviderCheck::default()), true, true),
        ] {
            assert_eq!(
                (day.fails(&outcome), hour.fails(&outcome)),
                (after_a_day, after_an_hour),
                "{:?}",
                outcome.map(|pc| pc.files.len())
            );
        }

        assert_eq!(problem(&of(vec![same(), down()])), "HTTP 500");
        let too_old = "its lists are older than those in use";
        assert_eq!(problem(&of(vec![down(), older()])), too_old);
        assert_eq!(
            problem(&gone().map(|_: CheckOutcome| ProviderCheck::default())),
            "it is gone"
        );
    }

    /// The first source is asked at once by hand, every six hours otherwise, and always while the backup fails. The
    /// backup needs an hour and three failed checks. Neither is asked by a check of some feeds only.
    #[test]
    fn when_the_other_source_is_asked() {
        let reg = crate::modules::download::builtin();
        let p = provider(json!({"project": "hagezi/mirror", "folder": "dns-blocklists"}));
        let now: Timestamp = "2027-01-01T12:00:00Z".parse().unwrap();
        let ago = |h: i64| Some(now - SignedDuration::from_hours(h));
        let of = |st: &ProviderState, cause, whole| {
            let module = reg.get("gitlab").unwrap();
            let s = Sources::of(reg, &p, module, st, cause, now, whole);
            (s.in_use.def.module, s.other.map(|o| o.def.module), s.long)
        };
        let (lab, hub) = ("gitlab".to_owned(), "github".to_owned());

        let tried = |h| ProviderState {
            backup_since: ago(48),
            first_tried_at: ago(h),
            ..ProviderState::default()
        };
        let alone = (hub.clone(), None, false);
        let both = (hub.clone(), Some(lab.clone()), false);
        assert_eq!(of(&tried(5), Cause::Trigger, true), alone);
        assert_eq!(of(&tried(5), Cause::CheckNow, true), both);
        assert_eq!(of(&tried(6), Cause::Trigger, true), both);
        assert_eq!(
            of(&tried(-1), Cause::Trigger, true),
            both,
            "dated by a clock that was ahead"
        );
        assert_eq!(of(&tried(6), Cause::CheckNow, false), alone);
        let failing = ProviderState {
            failures: 1,
            ..tried(5)
        };
        assert_eq!(of(&failing, Cause::Trigger, true), both);

        let failed = |h, failures| ProviderState {
            failing_since: ago(h),
            failures,
            ..ProviderState::default()
        };
        assert_eq!(
            of(&failed(0, 9), Cause::CheckNow, true),
            (lab.clone(), None, false)
        );
        assert_eq!(
            of(&failed(30, 1), Cause::CheckNow, true),
            (lab.clone(), None, false)
        );
        assert_eq!(
            of(&failed(1, 2), Cause::Trigger, true),
            (lab.clone(), Some(hub.clone()), false)
        );
        assert_eq!(
            of(&failed(24, 2), Cause::Trigger, true),
            (lab.clone(), Some(hub), true)
        );
        assert_eq!(of(&failed(24, 2), Cause::Trigger, false), (lab, None, true));
    }
}
