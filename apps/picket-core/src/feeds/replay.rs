//! Parser replays: a feed's accepted file read again, from core's own copy, after a release that
//! parses, classifies or normalises lines differently (docs/decisions/0300-parser-replay.md).
//!
//! - **When:** the newest accepted run was read by another [`PARSER_VERSION`] than this one, older
//!   or newer ([`due`]). It is checked at start and whenever something the feed's re-ingest
//!   depends on changes, never by asking the source: unchanged content and `304` replies play
//!   no part.
//! - **What:** the run is an [`super::ingest`] run ([`super::ingest::Work::Replay`], kind
//!   `replay`) of the latest accepted file with the feed's current settings. Its join
//!   ([`crate::store::run::Listing::Replay`]) corrects only what that file stands for. The
//!   listing runs, last-seen runs, dropped marks and first-seen dates carry over.
//! - **Entries outside the file** (dropped since, or imported) are checked by the line each
//!   keeps ([`stored_line`]); one whose line cannot tell stays, and is counted on the feed
//!   (`feed_state.unreprocessed_*`).
//! - **Failures:** a replay that cannot be applied leaves the accepted entries and stores why, as
//!   a rejected run. The same file, settings and parser version are not tried again until
//!   [`forget_failure`].

use std::sync::Arc;

use anyhow::Result;
use picket_rules::classify::{Item, Line};
use picket_rules::formats::PARSER_VERSION;
use picket_rules::{Kind, RuleType};
use rusqlite::{Connection, params};

use super::ingest::{MAX_RAW, ParseFailed, STEP_BYTES};
use super::store::{self, RunRow};
use super::types::{IngestParams, RunKind, RunStatus, TypeCounts};
use crate::config::model::{FeedFormat, Mode};
use crate::store::feed::{FeedView, type_index};
use crate::store::record::{Rec, Sect, Seen};
use crate::store::run::{LineCheck, Listing, Observed, Replay, Stage, StoredLine};
use crate::store::view::Merge;

/// Entries of the store between two progress reports of [`Survey::stage`].
const SURVEY_ENTRIES: u64 = 4096;

/// What a replay of a feed reads: its accepted state when the run was set up.
#[derive(Clone, Debug)]
pub(super) struct Due {
    /// The newest accepted run, whose entries the replay corrects.
    pub head: RunRow,
    /// The accepted run whose file is read again. `None` for a feed that has only imports.
    pub source: Option<RunRow>,
}

impl Due {
    /// The run that read the file from its source: a replayed file keeps it.
    pub fn observed(&self) -> Option<i64> {
        self.source.as_ref().map(|r| r.observed_run.unwrap_or(r.id))
    }
}

/// The parser replay the feed waits for with settings `want`: `None` when the current parser
/// read its entries, or when this replay has failed before.
pub(super) fn due(c: &Connection, feed: &str, want: &IngestParams) -> Result<Option<Due>> {
    let Some(head) = store::latest_applied(c, feed)? else {
        return Ok(None);
    };
    // A rebuild may have brought back entries of an earlier parser version.
    let rebuilt = head.kind == Some(RunKind::Rebuild);
    if !outdated(&head) && !(rebuilt && store::unreprocessed(c, feed)?.total() > 0) {
        return Ok(None);
    }
    let due = Due {
        source: store::latest_applied_source(c, feed)?,
        head,
    };
    let failed = store::newest_replay(c, feed)?.is_some_and(|last| {
        last.status == Some(RunStatus::Rejected)
            && last.gate.as_deref() != Some("superseded")
            && !outdated(&last)
            && last.observed_run == due.observed()
            && last
                .params
                .as_ref()
                .is_some_and(|p| !p.reads_differently(want) && p.update_gates == want.update_gates)
            && !(rebuilt && due.head.id > last.id)
    });
    Ok((!failed).then_some(due))
}

/// True when another parser version read the entries accepted run `head` left.
pub(super) fn outdated(head: &RunRow) -> bool {
    head.parser_version != Some(PARSER_VERSION)
}

/// Lets a replay that failed run again: its reason may be gone. The row stays as history.
pub(super) fn forget_failure(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    let n = c.execute(
        "UPDATE feed_runs SET gate = 'superseded' WHERE feed_id = ?1 AND kind = 'replay' AND status = 'rejected'",
        [feed],
    )?;
    Ok(n > 0)
}

/// Stores a replay whose job failed, as run `run`: its attempt, so the same one does not start
/// again at once or at the next start. False when the feed is gone or the run was stored.
pub(super) fn record_failure(
    c: &mut Connection,
    feed: &str,
    run: i64,
    want: &IngestParams,
    error: &str,
    now: &str,
) -> Result<bool> {
    let tx = c.transaction()?;
    if !store::run_open(&tx, run)? || store::purge_pending(&tx, feed)? {
        return Ok(false);
    }
    let Some(due) = due(&tx, feed, want)? else {
        return Ok(false);
    };
    let zero = serde_json::to_string(&TypeCounts::default())?;
    tx.execute(
        "INSERT INTO feed_runs(id, feed_id, downloaded_at, status, added_json, removed_json, total_json, error, kind,
            params_json, gate, parser_version, observed_run, replayed_at)
         VALUES (?1, ?2, ?3, 'rejected', ?4, ?4, ?4, ?5, 'replay', ?6, 'replay_failed', ?7, ?8, ?9)",
        params![
            run,
            feed,
            due.source.as_ref().and_then(|r| r.downloaded_at.clone()),
            zero,
            error,
            serde_json::to_string(want)?,
            PARSER_VERSION,
            due.observed(),
            now,
        ],
    )?;
    tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run])?;
    tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run])?;
    tx.commit()?;
    Ok(true)
}

/// The feeds whose entries another parser version read: the ones a bundle still has members of.
pub fn outdated_feeds(c: &Connection) -> rusqlite::Result<std::collections::BTreeSet<String>> {
    let mut st = c.prepare(
        "SELECT f.id FROM feeds f WHERE (
            SELECT r.parser_version IS NOT ?1 FROM feed_runs r
            WHERE r.feed_id = f.id AND r.status = 'accepted' ORDER BY r.id DESC LIMIT 1)",
    )?;
    st.query_map([PARSER_VERSION], |r| r.get(0))?.collect()
}

/// The check of a stored entry by its own line with settings `params`. `known`: every entry of
/// the feed was read with these format settings.
///
/// The line replaces the entry only when it is whole, is one rule for the current parser without
/// anything around it in the file, still names the entry's key, and was the entry's line the
/// last time a run listed it (a later run may have listed the rule by another line, which is not
/// kept).
pub(super) fn stored_line(params: &IngestParams, known: bool) -> StoredLine {
    let by_line = matches!(
        params.format,
        FeedFormat::Adblock | FeedFormat::Hosts | FeedFormat::Plain
    );
    let params = params.clone();
    let policy = params.policy();
    Arc::new(move |rec: &Rec| {
        // `cut` may stop up to three bytes short of the limit.
        if !known || !by_line || rec.raw.len() + 3 >= MAX_RAW {
            return LineCheck::Unknown;
        }
        let line = picket_rules::formats::parse_line_with(
            params.rules_format(),
            params.rules_domains_as(),
            &rec.raw,
            false,
            params.strict_hostnames,
        );
        let Line::Items(items) = line else {
            return LineCheck::Unknown;
        };
        let same = items.iter().any(|i| match i {
            Item::Rule(r) => {
                r.rule_type == rec.rule_type
                    && r.kind == rec.kind
                    && r.key == rec.key
                    && r.flags.0 == rec.flags
                    && r.value_json() == rec.value_json
            }
            _ => false,
        });
        if same {
            return LineCheck::Same;
        }
        let own_line = match rec.seen {
            Seen::First => true,
            Seen::Run(r) => r.id <= rec.first_run.id,
            Seen::Every => false,
        };
        let mut rules = items.iter().filter(|i| !matches!(i, Item::Notice(_)));
        let (Some(Item::Rule(rule)), None) = (rules.next(), rules.next()) else {
            return LineCheck::Unknown;
        };
        if !own_line
            || rule.rule_type != rec.rule_type
            || params.mode(rule.rule_type) != Mode::Aggregate
            || !policy.dropping(rule).is_empty()
            || !names_key(rec)
        {
            return LineCheck::Unknown;
        }
        let mut staged = super::ingest::staged(rule, rec.raw.clone(), rec.line_no, rec.first_seen_us());
        staged.observed = Some(Observed {
            seen: match rec.seen {
                Seen::Run(r) => r,
                _ => rec.first_run,
            },
            dropped: rec.dropped,
        });
        LineCheck::Superseded(Box::new(staged))
    })
}

/// True when the entry's line holds its key as written.
fn names_key(rec: &Rec) -> bool {
    let key = match rec.kind {
        Kind::Name | Kind::HostMapping => picket_rules::name::reverse_dotted(&rec.key),
        _ => rec.key.clone(),
    };
    rec.raw.to_ascii_lowercase().contains(&key.to_ascii_lowercase())
}

/// The feed's entries a replay takes along with its file: their first-seen dates, by their
/// lines, and the replacements of superseded ones outside the file.
pub(super) struct Survey {
    pub view: Arc<FeedView>,
    pub replay: Replay,
    pub line: StoredLine,
}

impl Survey {
    pub fn of(view: Arc<FeedView>, listing: Listing, line: StoredLine) -> Option<Self> {
        match listing {
            Listing::Replay(replay) => Some(Self { view, replay, line }),
            _ => None,
        }
    }

    /// What the file's own entries carry: its listing.
    pub fn observed(&self) -> Option<Observed> {
        self.replay.observed.map(|seen| Observed { seen, dropped: None })
    }

    /// Reads the store's open entries into `stage`, reporting progress as reading a file does.
    pub fn stage(
        &self,
        stage: &mut Stage,
        mut progress: impl FnMut(u64) -> std::result::Result<(), ParseFailed>,
    ) -> std::result::Result<(), ParseFailed> {
        let staged = |e| ParseFailed::Other(format!("cannot stage the feed's entries: {e}"));
        let mut n = 0u64;
        for sect in Sect::ALL {
            let mut entries = Merge::streaming(&self.view.segs, sect);
            while let Some(rec) = entries.pull().map_err(ParseFailed::Store)? {
                n += 1;
                if n.is_multiple_of(SURVEY_ENTRIES) {
                    progress(STEP_BYTES / 16)?;
                }
                if !rec.is_open() {
                    continue;
                }
                stage
                    .push_date(&rec.raw, Some(rec.first_seen_us()))
                    .map_err(staged)?;
                let outside = !self.replay.replace_all && !self.replay.owns(&self.view, &rec);
                if outside && let LineCheck::Superseded(s) = (self.line)(&rec) {
                    stage.push(&s).map_err(staged)?;
                }
            }
        }
        Ok(())
    }
}

/// The types `params` kept in aggregate mode; every type when the settings are not known, which
/// closes nothing the file may not stand for.
pub(super) fn aggregated(params: Option<&IngestParams>) -> [bool; 3] {
    let mut out = [true; 3];
    if let Some(p) = params {
        for t in RuleType::ALL {
            out[type_index(t)] = p.mode(t) == Mode::Aggregate;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{FeedDef, ModeSpec};
    use crate::store::record::RunRef;

    const MON: RunRef = RunRef { id: 1, at: 1_000 };
    const TUE: RunRef = RunRef { id: 2, at: 2_000 };

    fn params(format: FeedFormat) -> IngestParams {
        let mut def = FeedDef {
            format,
            ..FeedDef::default()
        };
        for m in [&mut def.modes.dns, &mut def.modes.ip] {
            *m = ModeSpec {
                mode: Mode::Aggregate,
                ..ModeSpec::default()
            };
        }
        IngestParams::of(&def)
    }

    /// What `format` makes of `line`, as an entry that Monday's run added and Tuesday's no longer
    /// listed.
    fn entry(format: FeedFormat, line: &str) -> Rec {
        let p = params(format);
        let parsed = picket_rules::formats::parse_line(p.rules_format(), p.rules_domains_as(), line, false);
        let Line::Items(items) = parsed else {
            panic!("{line} is a comment")
        };
        let Some(Item::Rule(rule)) = items.first() else {
            panic!("{line} is no rule: {items:?}")
        };
        Rec {
            seen: Seen::Run(MON),
            dropped: Some(TUE),
            ..super::super::testkit::rule(1, rule, line, MON)
        }
    }

    fn check(format: FeedFormat, known: bool, rec: &Rec) -> LineCheck {
        stored_line(&params(format), known)(rec)
    }

    /// A parser that read a plain list's `*.exaapi.com` as a text pattern, as an Adblock list has
    /// it, matched `a.exaapi.com.evil.net` too.
    #[test]
    fn a_superseded_line_keeps_its_history() {
        let loose = entry(FeedFormat::Adblock, "*.exaapi.com");
        assert_eq!(loose.kind, Kind::Pattern);
        let LineCheck::Superseded(s) = check(FeedFormat::Plain, true, &loose) else {
            panic!("the line is another rule now");
        };
        assert_eq!((s.kind, s.key.as_str()), (Kind::Name, "com.exaapi"));
        assert_eq!(s.raw, loose.raw);
        assert_eq!(s.first_seen, MON.at);
        assert_eq!(
            s.observed,
            Some(Observed {
                seen: MON,
                dropped: Some(TUE)
            })
        );
    }

    #[test]
    fn a_line_that_cannot_tell_leaves_its_entry() {
        let unknown = |rec: &Rec, known: bool, why: &str| {
            let got = check(FeedFormat::Plain, known, rec);
            assert!(matches!(got, LineCheck::Unknown), "{why}");
        };
        let loose = || entry(FeedFormat::Adblock, "*.exaapi.com");
        assert!(matches!(
            check(FeedFormat::Plain, true, &entry(FeedFormat::Plain, "a.example")),
            LineCheck::Same
        ));
        unknown(&loose(), false, "read with settings that are not known");
        unknown(
            &Rec {
                seen: Seen::Run(TUE),
                ..loose()
            },
            true,
            "listed later, maybe by another line",
        );
        unknown(
            &Rec {
                key: "*.other.example".into(),
                ..loose()
            },
            true,
            "the line does not name the entry",
        );
        unknown(
            &Rec {
                raw: format!("*.exaapi.com # {}", "x".repeat(MAX_RAW)),
                ..loose()
            },
            true,
            "the line may have been cut",
        );
        unknown(
            &Rec {
                raw: "*.exaapi.com and more".into(),
                ..loose()
            },
            true,
            "the line is no rule now",
        );
        let hosts = Rec {
            raw: "0.0.0.0 exaapi.com other.example".into(),
            key: "com.exaapi".into(),
            kind: Kind::Pattern,
            ..loose()
        };
        assert!(
            matches!(check(FeedFormat::Hosts, true, &hosts), LineCheck::Unknown),
            "a line of several rules has siblings"
        );
    }
}
