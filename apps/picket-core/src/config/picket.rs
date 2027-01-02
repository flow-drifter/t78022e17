//! What Picket gives by default, apart from the admin's own (#3049, decision record 0220 "Picket's
//! defaults"). Each release may change it, and installs follow at their next start:
//!
//! - **The feeds of the system bundles** ([`entries`]). An entry is Picket's (`BundleDef::picket`) or the
//!   admin's; only Picket's come and go with a release. The admin keeps the order and each entry's settings,
//!   and switches Picket's off (`BundleDef::picket_off`).
//! - **The rules of Picket's lists** ([`LISTS`]): feeds that nobody else writes. Their files hold the rules
//!   that are on. The admin's lists are never read for Picket's rules, nor changed.
//! - A profile's upstream group is a live default like its other settings (`config::profile_live`).
//!
//! What is switched off is kept by id (table `picket_off`), also while a release lacks it, so an id always
//! means the same entry: `tests/picket_ids.txt` lists them all.
//!
//! [`settle`] brings an install in line at each start, in one transaction that changes nothing the second time.
//! An allow rule that is new to the install stays off when the admin blocks its name, since an allow beats every
//! block, and an alert says so.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;

use anyhow::Result;
use jiff::Timestamp;
use picket_rules::matcher::{BundleMatcher, Outcome};
use picket_rules::name::RuleName;
use picket_rules::{Rule, RuleType};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::{BundleDef, BundleFeed, EntityKind, FeedDef, Mode, Model};
use super::validate::{Issue, Severity};
use super::{journal, store, system};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity as AlertSeverity};
use crate::compiler::spec::Spec;
use crate::error::{CoreError, CoreResult};
use crate::feeds::exceptions::{MAX_CHECKED_RULES, block_uses};
use crate::feeds::types::{IngestParams, RunStatus};

/// One of Picket's lists: a feed in the system bundle that [`system::SYSTEM_BUNDLES`] gives it.
pub struct List {
    pub feed: &'static str,
    pub name: &'static str,
    pub rules: &'static [ListRule],
}

/// A rule of one of Picket's lists. Its id never changes and is never given to another rule.
pub struct ListRule {
    pub id: &'static str,
    /// In the list that allows, a plain name (`|name^` or `||name^`), so that the admin's blocks of it can be
    /// found.
    pub rule: &'static str,
    /// What it is for, in the console.
    pub about: &'static str,
}

const fn rule(id: &'static str, rule: &'static str, about: &'static str) -> ListRule {
    ListRule { id, rule, about }
}

pub const ALLOW_LIST: &str = "picket--allow";

pub const LISTS: &[List] = &[
    List {
        feed: ALLOW_LIST,
        name: "Names Picket allows",
        // The name exactly: only it has the answers of RFC 7050, which are in the reserved network 192.0.0.0/24.
        rules: &[rule(
            "nat64-discovery",
            "|ipv4only.arpa^",
            "Phones and computers look this name up to find out whether the network has NAT64. Address lists such as FireHOL level 1 block its answers.",
        )],
    },
    List {
        feed: "picket--block",
        name: "Names Picket blocks",
        // NXDOMAIN whatever `block_response` is: Firefox and Apple take 0.0.0.0 for an answer.
        rules: &[
            rule(
                "firefox-dns-over-https",
                "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;",
                "Asks Firefox not to turn on its own encrypted DNS by itself, which would go past Picket.",
            ),
            rule(
                "icloud-private-relay",
                "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;",
                "Asks Apple devices not to use iCloud Private Relay, which would go past Picket.",
            ),
            rule(
                "icloud-private-relay-h2",
                "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;",
                "The second name that Apple devices use for iCloud Private Relay.",
            ),
        ],
    },
    List {
        feed: "picket--lookup-exclude",
        name: "Names Picket keeps from lookups",
        rules: &[
            rule(
                "local",
                "||local^",
                "Names of devices on the local network (mDNS).",
            ),
            rule("lan", "||lan^", "Names that many routers give local devices."),
            rule(
                "arpa",
                "||arpa^",
                "Lookups of a name by its address, local ones included.",
            ),
            rule(
                "home-arpa",
                "||home.arpa^",
                "The domain reserved for home networks.",
            ),
        ],
    },
];

pub fn list(feed: &str) -> Option<&'static List> {
    LISTS.iter().find(|l| l.feed == feed)
}

/// Picket's feed for a list, without its rules.
pub fn list_feed(l: &List) -> FeedDef {
    FeedDef {
        picket: true,
        ..system::manual_feed(l.feed, l.name)
    }
}

// ---------------------------------------------------------------------------------------------
// The feeds of the system bundles

/// The feeds that this release gives bundle `id`, less one whose id another feed has: one of the admin's that of a
/// list, or a provider's that of a manual feed.
fn entries(id: &str, m: &Model) -> Vec<&'static str> {
    let ours = |f: &&&str| match list(f) {
        Some(_) => m.feeds.get(**f).is_some_and(|d| d.picket),
        None => m.feeds.get(**f).is_none_or(FeedDef::is_manual),
    };
    system::default_feeds(id).iter().filter(ours).copied().collect()
}

/// Settles whose the entries of `b`, as a save has it, are: Picket's stay Picket's and the admin's the admin's.
/// Returns Picket's entries that `b` leaves out without switching them off, which stay. `off_given`: the save
/// says what is off; else that stays as it is. A feed that `b` names is on in any case.
pub fn keep_entries(
    m: &Model,
    old: Option<&BundleDef>,
    b: &mut BundleDef,
    off_given: bool,
) -> CoreResult<Vec<String>> {
    let Some(old) = old else {
        // A copy of a system bundle is the admin's.
        (b.picket, b.picket_off) = (Vec::new(), Vec::new());
        return Ok(Vec::new());
    };
    let defaults = entries(&b.id, m);
    let named = |b: &BundleDef, f: &str| b.feeds.iter().any(|x| x.feed == f);
    let own = |f: &str| named(old, f) && !old.picket.iter().any(|x| x == f);
    if !off_given {
        b.picket_off.clone_from(&old.picket_off);
    } else if let Some(x) = b
        .picket_off
        .iter()
        .find(|x| !defaults.contains(&x.as_str()) && !old.picket_off.contains(x) && !old.picket.contains(x))
    {
        return Err(CoreError::Invalid(format!(
            "picket_off: {x:?} isn't an entry that Picket gives this bundle; take your own entries out of feeds"
        )));
    }
    let mut off = std::mem::take(&mut b.picket_off);
    off.retain(|x| own(x) || !named(b, x));
    let mut kept = Vec::new();
    // In their old order, so that each comes back to its place. One that isn't there yet comes with a start.
    for (at, f) in old.feeds.iter().enumerate() {
        let d = f.feed.as_str();
        if named(b, d) || !defaults.contains(&d) || off.iter().any(|x| x == d) {
            continue;
        }
        if own(d) {
            // Taking the admin's entry out doesn't put Picket's in its place.
            off.push(d.into());
            continue;
        }
        b.feeds.insert(at.min(b.feeds.len()), f.clone());
        kept.push(m.feeds.get(d).map_or(d, |f| &f.name).to_owned());
    }
    off.sort();
    off.dedup();
    b.picket_off = off;
    let feeds = b.feeds.iter().map(|f| f.feed.clone());
    b.picket = feeds
        .filter(|f| defaults.contains(&f.as_str()) && !own(f))
        .collect();
    Ok(kept)
}

/// `b` as this release has it: Picket's entries that it no longer gives are gone, and new ones come last.
fn with_entries(m: &Model, b: &BundleDef) -> BundleDef {
    let defaults = entries(&b.id, m);
    let mut next = b.clone();
    next.feeds
        .retain(|f| !b.picket.contains(&f.feed) || defaults.contains(&f.feed.as_str()));
    next.picket.retain(|f| defaults.contains(&f.as_str()));
    for d in defaults {
        if next.picket_off.iter().any(|x| x == d) || next.feeds.iter().any(|f| f.feed == d) {
            continue;
        }
        next.feeds.push(BundleFeed {
            feed: d.into(),
            ..BundleFeed::default()
        });
        next.picket.push(d.into());
    }
    next
}

// ---------------------------------------------------------------------------------------------
// The rules of Picket's lists

/// Why a rule is off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "PicketRuleOff")]
pub enum Why {
    /// The admin switched it off.
    #[default]
    Admin,
    /// The update that brought the list changed nothing that was there.
    Upgrade,
    /// A list of the admin's blocks the name it allows.
    Blocked,
    /// A list of the admin's couldn't be read, or keeps rules that its file no longer has: it may block the name.
    Unreadable,
}

fn off_rules(c: &Connection, feed: &str) -> rusqlite::Result<BTreeMap<String, Why>> {
    c.prepare_cached("SELECT entry_id, why FROM picket_off WHERE owner_kind = 'feed' AND owner_id = ?1")?
        .query_map([feed], |r| {
            Ok((r.get(0)?, store::parse_enum(&r.get::<_, String>(1)?)))
        })?
        .collect()
}

fn set_off(tx: &Transaction<'_>, feed: &str, rule: &str, why: Option<Why>) -> rusqlite::Result<usize> {
    match why {
        Some(why) => tx.execute(
            "INSERT OR REPLACE INTO picket_off(owner_kind, owner_id, entry_id, why) VALUES ('feed', ?1, ?2, ?3)",
            params![feed, rule, store::enum_str(&why)],
        ),
        None => tx.execute(
            "DELETE FROM picket_off WHERE owner_kind = 'feed' AND owner_id = ?1 AND entry_id = ?2",
            params![feed, rule],
        ),
    }
}

fn text_of(l: &List, off: &BTreeMap<String, Why>) -> String {
    let on = l.rules.iter().filter(|r| !off.contains_key(r.id));
    on.map(|r| format!("! {}\n{}\n", r.about, r.rule)).collect()
}

/// The name that a rule of the list that allows is about.
fn allowed_name(r: &ListRule) -> &'static str {
    r.rule.trim_start_matches('|').trim_end_matches('^')
}

/// Writes the list's file, if the rules that are on changed. Its run follows: at a start, or through
/// `Feeds::trigger_manual`.
fn write_list(
    tx: &Transaction<'_>,
    now: Timestamp,
    data_dir: &Path,
    l: &List,
    old: Option<&str>,
    source: (Option<&str>, &str),
) -> Result<bool> {
    let text = text_of(l, &off_rules(tx, l.feed)?);
    if old == Some(text.as_str()) {
        return Ok(false);
    }
    store::write_manual_file(tx, now, data_dir, l.feed, text.as_bytes())?;
    let on = |t: &str, r: &ListRule| t.lines().any(|x| x == r.rule);
    let old = old.unwrap_or_default();
    let changed = |now_on: bool| -> Vec<&str> {
        let rules = l
            .rules
            .iter()
            .filter(|r| on(&text, r) == now_on && on(old, r) != now_on);
        rules.map(|r| r.rule).collect()
    };
    let diff = json!({"op": "update", "file": "picket", "release": picket_api::release_version(),
        "rules_on": changed(true), "rules_off": changed(false)});
    journal::record(tx, now, source.0, source.1, EntityKind::Feed, l.feed, &diff)?;
    Ok(true)
}

fn read_list(tx: &Transaction<'_>, data_dir: &Path, feed: &str) -> Result<Option<String>> {
    let text = store::read_manual_file(tx, data_dir, feed)?;
    Ok(text.map(String::from_utf8).transpose()?)
}

// ---------------------------------------------------------------------------------------------
// The admin's blocks

/// The names of `names` that feed `feed`'s file (`text`) blocks or answers otherwise in a block bundle, for
/// any query: a rule for one device or one query type counts.
pub fn blocked_names<'a, R: BufRead>(
    m: &Model,
    feed: &str,
    text: impl Fn() -> std::io::Result<R>,
    names: &[&'a str],
) -> std::io::Result<Vec<&'a str>> {
    let Some(def) = m.feeds.get(feed) else {
        return Ok(Vec::new());
    };
    let params = IngestParams::of(def);
    if params.mode(RuleType::Dns) == Mode::Drop
        || !block_uses(m, feed).iter().any(|t| t.contains(&RuleType::Dns))
    {
        return Ok(Vec::new());
    }
    let takes = crate::feeds::exceptions::takes(&params, &[RuleType::Dns]);
    let reversed: Vec<String> = names
        .iter()
        .map(|n| picket_rules::name::reverse_dotted(n))
        .collect();
    let mut rules: Vec<Rule> = Vec::new();
    let mut past = false;
    let cfg = crate::feeds::ingest::parse_config(&params, Timestamp::UNIX_EPOCH);
    picket_rules::formats::parse_feed(&text, &cfg, |e| {
        let r = &e.rule;
        // A rule with a name in it, which is kept reversed, counts only if it can hold one of these.
        let other = crate::compiler::source::domain_key(r).is_some_and(|key| {
            !reversed.iter().any(|n| {
                n.strip_prefix(key.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
            })
        });
        if other || !takes(r) {
            return;
        }
        past |= rules.len() >= MAX_CHECKED_RULES;
        if !past {
            rules.push(e.rule);
        }
    })?;
    if past {
        return Err(std::io::Error::other("too many rules to check"));
    }
    let matcher = BundleMatcher::new(picket_rules::BundlePurpose::Block, rules)
        .with_public_suffix_list(crate::psl::rules_list());
    let blocks = |n: &&str| {
        RuleName::parse(n).is_ok_and(|n| {
            matches!(
                matcher.match_key_any(&n).outcome,
                Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
            )
        })
    };
    Ok(names.iter().copied().filter(blocks).collect())
}

/// Whether a manual list of the admin's blocks `name`, and which.
fn own_block(tx: &Transaction<'_>, data_dir: &Path, m: &Model, name: &str) -> Option<(Why, String)> {
    // One that is off counts too: its entries stay in effect.
    for f in m.feeds.values().filter(|f| f.is_manual() && !f.picket) {
        let blocks = || -> Result<bool> {
            let Some((blob, ..)) = crate::feeds::store::manual_file(tx, &f.id)? else {
                return Ok(false);
            };
            let text = || crate::blobs::open_text(data_dir, &blob).map(std::io::BufReader::new);
            let found = !blocked_names(m, &f.id, text, &[name])?.is_empty();
            // Rules that the file no longer has may still be in effect: an aggregating list keeps them, and a
            // list that is off, or whose run failed, hasn't read its file yet.
            let run = crate::feeds::store::newest_download(tx, &f.id)?;
            let edited = crate::feeds::store::format_edit_waits(tx, &f.id, f.format, &f.format_options)?;
            let read = !edited
                && run.is_none_or(|r| {
                    r.status == Some(RunStatus::Accepted) && r.blob.as_deref() == Some(blob.as_str())
                });
            anyhow::ensure!(
                found || read && f.modes.dns.mode != Mode::Aggregate || block_uses(m, &f.id).is_empty(),
                "it may have rules in effect that are not in its file"
            );
            Ok(found)
        };
        match blocks() {
            Ok(false) => {}
            Ok(true) => return Some((Why::Blocked, f.id.clone())),
            Err(e) => {
                tracing::warn!(feed = %f.id, error = %format!("{e:#}"), "can't tell whether a list blocks a name that Picket allows");
                return Some((Why::Unreadable, f.id.clone()));
            }
        }
    }
    None
}

/// The warnings of a save of feed `feed`'s file: names that it blocks and Picket allows, so that the block
/// has no effect.
pub fn allowed_anyway<R: BufRead>(
    c: &Connection,
    m: &Model,
    feed: &str,
    text: impl Fn() -> std::io::Result<R>,
) -> Result<Vec<Issue>> {
    let Some(l) = list(ALLOW_LIST).filter(|l| m.feeds.get(l.feed).is_some_and(|f| f.picket && f.id != feed))
    else {
        return Ok(Vec::new());
    };
    let takes_dns = |bundles: &[String], feed: &str| {
        bundles.iter().filter_map(|b| m.bundles.get(b)).any(|b| {
            let s = Spec::of(b, m);
            let mut members = s.members.iter().filter(|x| x.feed == feed);
            members.any(|x| s.compiled_types(x).contains(&RuleType::Dns))
        })
    };
    let in_use = m
        .profiles
        .values()
        .any(|p| takes_dns(&p.edge.allow, l.feed) && takes_dns(&p.edge.block, feed));
    let off = off_rules(c, l.feed)?;
    let on: Vec<&ListRule> = l
        .rules
        .iter()
        .filter(|r| in_use && !off.contains_key(r.id))
        .collect();
    if on.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<&str> = on.iter().map(|r| allowed_name(r)).collect();
    let blocked = blocked_names(m, feed, text, &names)?;
    Ok(blocked
        .into_iter()
        .map(|n| Issue {
            severity: Severity::Warning,
            entity: "feed".into(),
            id: feed.into(),
            field: Some("file".into()),
            code: "picket_allows".into(),
            message: format!(
                "This list blocks {n}, but Picket allows it, so the block has no effect where a profile uses both. To block it, switch its rule off in the list \u{201c}{}\u{201d}.",
                l.name
            ),
        })
        .collect())
}

// ---------------------------------------------------------------------------------------------
// The alert for rules that start off

const ALERT: &str = "picket_rules_off";

/// The rules the open alert names.
fn alerted(tx: &Transaction<'_>) -> rusqlite::Result<Vec<Value>> {
    let details: Option<String> = tx
        .query_row(
            "SELECT details_json FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
            [ALERT],
            |r| r.get(0),
        )
        .optional()?;
    let details: Value = details
        .and_then(|d| serde_json::from_str(&d).ok())
        .unwrap_or_default();
    Ok(details["rules"].as_array().cloned().unwrap_or_default())
}

fn raise(tx: &Transaction<'_>, alerts: &Alerts, l: &List, new: Vec<Value>, ch: &mut Changes) -> Result<()> {
    let mut rules = alerted(tx)?;
    rules.retain(|r| !new.iter().any(|n| n["id"] == r["id"]));
    rules.extend(new);
    let title = match &rules[..] {
        [one] => format!(
            "New Picket rule for {} is off",
            one["name"].as_str().unwrap_or_default()
        ),
        many => format!("{} new Picket rules are off", many.len()),
    };
    let mut spec = RaiseSpec::new(
        ALERT,
        AlertSeverity::Warning,
        ALERT,
        title,
        json!({"release": picket_api::release_version(), "rules": rules}),
    );
    spec.feed_id = Some(l.feed.into());
    alerts.raise_in(tx, &spec, ch)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// At a start, and when the admin switches a rule

/// Brings an install in line with this release. Nothing here stops Core from starting but a failed read or write
/// of its own database.
pub fn settle(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    now: Timestamp,
    data_dir: &Path,
    ch: &mut Changes,
) -> Result<()> {
    let mut m = store::load_selected(tx, None, &Default::default())?;
    for l in LISTS {
        if m.feeds.get(l.feed).is_some_and(|f| !f.picket) {
            tracing::warn!(feed = %l.feed, list = %l.name, "a feed of your own has the id of one of Picket's lists, so this install goes without that list; delete the feed or make it again with another id");
        }
    }
    for (id, purpose, _) in system::SYSTEM_BUNDLES {
        // One of another purpose is the admin's, from before the id was Picket's.
        let Some(b) = m.bundles.get(*id).filter(|b| b.purpose == *purpose) else {
            continue;
        };
        let next = with_entries(&m, b);
        if next != *b {
            store::write_bundle(tx, &next)?;
            let (was, is) = (serde_json::to_value(b)?, serde_json::to_value(&next)?);
            let mut diff = journal::diff(Some(&was), Some(&is));
            diff["release"] = json!(picket_api::release_version());
            journal::record(tx, now, None, "release", EntityKind::Bundle, id, &diff)?;
            tracing::info!(bundle = %id, "a system bundle follows this release's defaults");
            m.bundles.insert(next.id.clone(), next);
        }
    }
    for l in LISTS
        .iter()
        .filter(|l| m.feeds.get(l.feed).is_some_and(|f| f.picket))
    {
        let old = match read_list(tx, data_dir, l.feed) {
            Ok(old) => old,
            Err(e) => {
                // Its rules stay as they are: which of them are new can't be told now.
                tracing::warn!(feed = %l.feed, error = %format!("{e:#}"), "can't read one of Picket's lists; the next start tries again");
                continue;
            }
        };
        let off = off_rules(tx, l.feed)?;
        let mut stay_off = Vec::new();
        if l.feed == ALLOW_LIST {
            let known = |r: &ListRule| old.iter().flat_map(|t| t.lines()).any(|x| x == r.rule);
            for r in l.rules.iter().filter(|r| !off.contains_key(r.id) && !known(r)) {
                if let Some((why, feed)) = own_block(tx, data_dir, &m, allowed_name(r)) {
                    set_off(tx, l.feed, r.id, Some(why))?;
                    stay_off.push(json!({"id": r.id, "name": allowed_name(r), "why": why, "feed": feed}));
                }
            }
        }
        write_list(tx, now, data_dir, l, old.as_deref(), (None, "release"))?;
        if !stay_off.is_empty() {
            raise(tx, alerts, l, stay_off, ch)?;
        }
    }
    Ok(())
}

/// A rule of one of Picket's lists, as the console shows it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(rename = "PicketRule")]
pub struct RuleView {
    pub id: String,
    pub rule: String,
    /// What it is for.
    pub about: String,
    pub on: bool,
    /// Why it is off; null while it is on.
    pub why: Option<Why>,
}

/// `GET feeds/{id}/picket-rules`.
pub fn rules(c: &Connection, feed: &str) -> CoreResult<Vec<RuleView>> {
    let l = picket_list(c, feed)?;
    let off = off_rules(c, feed).map_err(anyhow::Error::from)?;
    let view = |r: &ListRule| RuleView {
        id: r.id.into(),
        rule: r.rule.into(),
        about: r.about.into(),
        on: !off.contains_key(r.id),
        why: off.get(r.id).copied(),
    };
    Ok(l.rules.iter().map(view).collect())
}

fn picket_list(c: &Connection, feed: &str) -> CoreResult<&'static List> {
    let def = store::load_feed(c, feed)?.filter(|f| f.picket);
    def.and_then(|_| list(feed))
        .ok_or_else(|| CoreError::NotFound(format!("{feed:?} isn't one of Picket's lists")))
}

/// `PUT feeds/{id}/picket-rules/{rule}`. The caller starts the list's run.
pub fn switch(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    now: Timestamp,
    data_dir: &Path,
    (feed, rule, on): (&str, &str, bool),
    actor: &super::Actor,
    ch: &mut Changes,
) -> CoreResult<Vec<RuleView>> {
    let l = picket_list(tx, feed)?;
    if !l.rules.iter().any(|r| r.id == rule) {
        return Err(CoreError::NotFound(format!("the list has no rule {rule:?}")));
    }
    let off = off_rules(tx, feed).map_err(anyhow::Error::from)?;
    if on == off.contains_key(rule) {
        let old = Some(text_of(l, &off));
        set_off(tx, feed, rule, (!on).then_some(Why::Admin)).map_err(anyhow::Error::from)?;
        write_list(
            tx,
            now,
            data_dir,
            l,
            old.as_deref(),
            (actor.ip.as_deref(), &actor.source),
        )?;
    }
    if feed == ALLOW_LIST {
        let off = off_rules(tx, feed).map_err(anyhow::Error::from)?;
        let left = alerted(tx).map_err(anyhow::Error::from)?;
        if !left.is_empty()
            && !left
                .iter()
                .any(|r| r["id"].as_str().is_some_and(|id| off.contains_key(id)))
        {
            alerts
                .resolve_in(tx, ALERT, None, ch)
                .map_err(anyhow::Error::from)?;
        }
    }
    rules(tx, feed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::store::{Actor, Op, SaveOpts, apply_with};
    use std::collections::BTreeSet;

    struct Install {
        dir: tempfile::TempDir,
        c: Connection,
        alerts: Alerts,
    }

    /// A new install after its first start.
    fn install() -> Install {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let alerts = Alerts::new(db, crate::state::UiEvents::new(), Default::default());
        let mut i = Install { dir, c, alerts };
        i.start();
        i
    }

    impl Install {
        fn start(&mut self) {
            let tx = self.c.transaction().unwrap();
            let now = Timestamp::now();
            system::ensure(&tx, now, self.dir.path()).unwrap();
            settle(&tx, &self.alerts, now, self.dir.path(), &mut Changes::default()).unwrap();
            tx.commit().unwrap();
        }

        fn model(&self) -> Model {
            store::load_model(&self.c).unwrap()
        }

        fn bundle(&self, id: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
            let b = self.model().bundles[id].clone();
            (
                b.feeds.into_iter().map(|f| f.feed).collect(),
                b.picket,
                b.picket_off,
            )
        }

        fn save(&mut self, kind: EntityKind, op: Op) -> CoreResult<Vec<String>> {
            let tx = self.c.transaction().unwrap();
            let out = apply_with(
                &tx,
                Timestamp::now(),
                kind,
                op,
                &Actor::cli(),
                SaveOpts::default(),
            )?;
            tx.commit().unwrap();
            Ok(out.warnings.into_iter().map(|w| w.code).collect())
        }

        fn put(&mut self, feeds: Value, off: Option<Value>) -> CoreResult<Vec<String>> {
            let mut b = json!({"id": "block-common", "name": "Blocks", "purpose": "block", "feeds": feeds});
            if let Some(off) = off {
                b["picket_off"] = off;
            }
            self.save(EntityKind::Bundle, Op::Update("block-common".into(), b))
        }

        fn file(&mut self, feed: &str, text: Option<&str>) -> String {
            let tx = self.c.transaction().unwrap();
            if let Some(t) = text {
                store::write_manual_file(&tx, Timestamp::now(), self.dir.path(), feed, t.as_bytes()).unwrap();
            }
            let now = read_list(&tx, self.dir.path(), feed).unwrap().unwrap();
            tx.commit().unwrap();
            now
        }

        fn switch(&mut self, rule: &str, on: bool) -> Vec<RuleView> {
            let tx = self.c.transaction().unwrap();
            let (by, ch) = (Actor::cli(), &mut Changes::default());
            let rules = switch(
                &tx,
                &self.alerts,
                Timestamp::now(),
                self.dir.path(),
                (ALLOW_LIST, rule, on),
                &by,
                ch,
            );
            tx.commit().unwrap();
            rules.unwrap()
        }

        fn count(&self, sql: &str) -> i64 {
            self.c.query_row(sql, [], |r| r.get(0)).unwrap()
        }

        fn open_alerts(&self) -> i64 {
            self.count("SELECT count(*) FROM alerts WHERE kind = 'picket_rules_off' AND state = 'open'")
        }
    }

    /// Installs remember what is off by these ids.
    #[test]
    fn the_ids_of_picket_s_defaults_are_the_listed_ones() {
        let listed = include_str!("../../tests/picket_ids.txt");
        let lines = |gone: bool| -> BTreeSet<&str> {
            let all = listed.lines().filter(|l| !l.starts_with('#') && !l.is_empty());
            all.filter_map(|l| {
                if gone {
                    l.strip_prefix("gone ")
                } else {
                    (!l.starts_with("gone ")).then_some(l)
                }
            })
            .collect()
        };
        let mut now = BTreeSet::new();
        for (b, _, feeds) in system::SYSTEM_BUNDLES {
            now.extend(feeds.iter().map(|f| format!("bundle {b} {f}")));
        }
        for l in LISTS {
            now.extend(
                l.rules
                    .iter()
                    .map(|r| format!("feed {} {} {}", l.feed, r.id, r.rule)),
            );
        }
        let now: BTreeSet<&str> = now.iter().map(String::as_str).collect();
        assert_eq!(now, lines(false), "see the head of tests/picket_ids.txt");
        let id = |l: &str| l.split(' ').take(3).map(str::to_owned).collect::<Vec<_>>();
        let gone: BTreeSet<_> = lines(true).into_iter().map(id).collect();
        assert!(now.iter().all(|l| !gone.contains(&id(l))), "an id is used again");
    }

    /// Only then can the admin's blocks of it be found. Nothing warns of a broad allow in a manual feed either.
    #[test]
    fn picket_allows_plain_names_only() {
        for r in list(ALLOW_LIST).unwrap().rules {
            let name = allowed_name(r);
            assert!(
                r.rule == format!("|{name}^") || r.rule == format!("||{name}^"),
                "{}",
                r.rule
            );
            assert!(RuleName::parse(name).is_ok() && name.contains('.'), "{name}");
        }
    }

    /// An install that is older than Picket's lists got their rules switched off by the update that brought them
    /// (`Why::Upgrade`), and has those rows for good.
    #[test]
    fn rules_that_came_switched_off_stay_off() {
        let mut i = install();
        for l in LISTS {
            for r in l.rules {
                let row = "INSERT INTO picket_off(owner_kind, owner_id, entry_id, why) VALUES ('feed', ?1, ?2, 'upgrade')";
                i.c.execute(row, [l.feed, r.id]).unwrap();
            }
        }
        i.c.execute("DELETE FROM manual_files WHERE feed_id LIKE 'picket--%'", [])
            .unwrap();
        for _ in 0..2 {
            i.start();
            for l in LISTS {
                let rules = rules(&i.c, l.feed).unwrap();
                let off = |r: &RuleView| !r.on && matches!(r.why, Some(Why::Upgrade));
                assert!(!rules.is_empty() && rules.iter().all(off), "{}", l.feed);
                let text = i.file(l.feed, None);
                assert!(l.rules.iter().all(|r| !text.contains(r.rule)), "{text}");
            }
            assert_eq!(i.open_alerts(), 0);
        }
    }

    #[test]
    fn a_second_start_changes_nothing() {
        let mut i = install();
        assert_eq!(
            i.bundle("allow-common"),
            (
                vec!["manual-allow".into(), ALLOW_LIST.into()],
                vec!["manual-allow".into(), ALLOW_LIST.into()],
                vec![]
            )
        );
        assert!(i.file(ALLOW_LIST, None).contains("\n|ipv4only.arpa^\n"));
        assert_eq!(i.file("manual-allow", None), "");
        let rows = "SELECT (SELECT count(*) FROM config_changes) * 1000 + (SELECT count(*) FROM picket_off)";
        let before = i.count(rows);
        i.start();
        assert_eq!((i.count(rows), i.open_alerts()), (before, 0));
    }

    #[test]
    fn a_save_keeps_whose_an_entry_is() {
        let mut i = install();
        let own = json!({"feed": "own", "tier": "cold"});
        i.save(EntityKind::Feed, Op::Create(json!({"id": "own", "name": "Own"})))
            .unwrap();
        // What a client read and sends back stays Picket's, in the client's order.
        let all = json!([{"feed": "picket--block", "tier": "auto"}, own, {"feed": "manual-block"}]);
        assert!(!i.put(all, None).unwrap().contains(&"picket_entry_kept".into()));
        let (feeds, picket, off) = i.bundle("block-common");
        assert_eq!(feeds, ["picket--block", "own", "manual-block"]);
        assert_eq!((picket.len(), off.len()), (2, 0));
        // One left out stays where it was, with its settings.
        assert!(
            i.put(json!([own]), None)
                .unwrap()
                .contains(&"picket_entry_kept".into())
        );
        assert_eq!(
            i.bundle("block-common").0,
            ["picket--block", "own", "manual-block"]
        );
        let tier = i.model().bundles["block-common"].feeds[0].tier;
        assert_eq!(tier, Some(crate::config::model::Tier::Auto));
        // Several of them, each in its place.
        i.put(
            json!([{"feed": "picket--block"}, {"feed": "manual-block"}, own]),
            None,
        )
        .unwrap();
        i.put(json!([own]), None).unwrap();
        assert_eq!(
            i.bundle("block-common").0,
            ["picket--block", "manual-block", "own"]
        );
        // Switched off, and left alone by a later save and a start.
        i.put(json!([own]), Some(json!(["picket--block"]))).unwrap();
        i.put(json!([own, {"feed": "manual-block"}]), None).unwrap();
        i.start();
        let (feeds, _, off) = i.bundle("block-common");
        assert_eq!(
            (feeds.join(" "), off.join(" ")),
            ("own manual-block".into(), "picket--block".into())
        );
        // Named again, it is on and Picket's.
        i.put(
            json!([own, {"feed": "manual-block"}, {"feed": "picket--block"}]),
            None,
        )
        .unwrap();
        let (_, picket, off) = i.bundle("block-common");
        assert_eq!(
            (picket.join(" "), off.len()),
            ("manual-block picket--block".into(), 0)
        );
        // On, whatever a copy of an older `picket_off` says.
        i.put(
            json!([own, {"feed": "picket--block"}]),
            Some(json!(["manual-block", "picket--block"])),
        )
        .unwrap();
        let (feeds, _, off) = i.bundle("block-common");
        assert_eq!(
            (feeds.join(" "), off.join(" ")),
            ("own picket--block".into(), "manual-block".into())
        );
        // An own entry is taken out of `feeds`, not switched off.
        assert!(i.put(json!([own]), Some(json!(["own"]))).is_err());
    }

    /// An entry that the admin added before Picket did stays when a release takes Picket's away, and one that is
    /// off stays off through releases without it.
    #[test]
    fn a_release_changes_only_picket_s_entries() {
        let mut i = install();
        i.save(EntityKind::Feed, Op::Create(json!({"id": "old", "name": "Old"})))
            .unwrap();
        // As a release that gave `old` and not `manual-block`, which the admin had added, left it.
        i.c.execute_batch(
            "INSERT INTO bundle_feeds(bundle_id, feed_id, tier, position, picket) VALUES ('block-common', 'old', 'hot', 7, 1);
             UPDATE bundle_feeds SET picket = 0 WHERE feed_id = 'manual-block';
             DELETE FROM bundle_feeds WHERE feed_id = 'picket--block';
             INSERT INTO picket_off VALUES ('bundle', 'block-common', 'dropped-once', 'admin');",
        )
        .unwrap();
        i.start();
        let (feeds, picket, off) = i.bundle("block-common");
        assert_eq!(feeds, ["manual-block", "picket--block"]);
        assert_eq!(
            (picket.join(" "), off.join(" ")),
            ("picket--block".into(), "dropped-once".into())
        );
        let told = "SELECT count(*) FROM config_changes WHERE entity_id = 'block-common' AND json_extract(diff_json, '$.source') = 'release' AND json_extract(diff_json, '$.release') IS NOT NULL";
        assert_eq!(i.count(told), 1);
        // The admin takes their own entry out, and Picket's doesn't come in its place.
        i.put(json!([{"feed": "picket--block"}]), None).unwrap();
        i.start();
        let (feeds, _, off) = i.bundle("block-common");
        assert_eq!(
            (feeds.join(" "), off.join(" ")),
            ("picket--block".into(), "dropped-once manual-block".into())
        );
    }

    #[test]
    fn a_copy_of_a_system_bundle_is_the_admin_s() {
        let mut i = install();
        let mut copy = serde_json::to_value(&i.model().bundles["block-common"]).unwrap();
        (copy["id"], copy["name"], copy["picket_off"]) = (json!("copy"), json!("Copy"), json!(["x"]));
        i.save(EntityKind::Bundle, Op::Create(copy)).unwrap();
        let (feeds, picket, off) = i.bundle("copy");
        assert_eq!((feeds.len(), picket.len(), off.len()), (2, 0, 0));
    }

    #[test]
    fn nobody_else_writes_picket_s_lists() {
        let mut i = install();
        let edit = json!({"id": ALLOW_LIST, "name": "Mine"});
        assert!(
            i.save(EntityKind::Feed, Op::Update(ALLOW_LIST.into(), edit))
                .is_err()
        );
        assert!(i.save(EntityKind::Feed, Op::Delete(ALLOW_LIST.into())).is_err());
    }

    /// A feed of the admin's that has the id already stays as it is, and the rest works without the list.
    #[test]
    fn a_feed_with_a_list_s_id_stays_the_admin_s() {
        let mut i = install();
        i.c.execute_batch(
            "DELETE FROM bundle_feeds WHERE feed_id = 'picket--block';
             UPDATE feeds SET picket = 0, name = 'Mine' WHERE id = 'picket--block';",
        )
        .unwrap();
        i.file("picket--block", Some("||mine.example^\n"));
        i.start();
        assert_eq!(i.file("picket--block", None), "||mine.example^\n");
        assert_eq!(i.bundle("block-common").0, ["manual-block"]);
        let f = &i.model().feeds["picket--block"];
        assert!(!f.picket && !f.system);
        let edit = json!({"id": "picket--block", "name": "Still mine"});
        i.save(EntityKind::Feed, Op::Update("picket--block".into(), edit))
            .unwrap();
        i.save(EntityKind::Feed, Op::Delete("picket--block".into()))
            .unwrap();
        let taken = json!({"id": "picket--block", "name": "Again"});
        assert!(i.save(EntityKind::Feed, Op::Create(taken)).is_err());
    }

    /// A bundle or a feed of the admin's that has an id of the ignores already stays what it is, and what the
    /// feed blocks isn't ignored.
    #[test]
    fn what_has_the_ids_of_the_ignores_stays_the_admin_s() {
        let (bundle, feed) = (system::DEFAULT_IGNORE_BUNDLE, system::IGNORE_FEED);
        let before = "DELETE FROM bundle_feeds WHERE bundle_id = 'ignore-common';
             DELETE FROM bundles WHERE id = 'ignore-common';";
        let mut i = install();
        i.c.execute_batch(before).unwrap();
        i.file(feed, Some("||mine.example^\n"));
        i.start();
        i.start();
        assert_eq!(i.bundle(bundle), (vec![], vec![], vec![feed.to_string()]));
        assert_eq!(i.file(feed, None), "||mine.example^\n");

        let mut i = install();
        i.c.execute_batch(before).unwrap();
        let tx = i.c.transaction().unwrap();
        let own = BundleDef {
            id: bundle.into(),
            name: "Mine".into(),
            ..BundleDef::default()
        };
        store::write_bundle(&tx, &own).unwrap();
        tx.commit().unwrap();
        i.start();
        let m = i.model();
        assert_eq!(m.bundles[bundle], own);
        assert_eq!(m.ignore_bundle(&m.bundles["block-common"]), None);
        // As an ignore bundle it would be the default of every block bundle.
        let edit = json!({"id": bundle, "name": "Mine", "purpose": "ignore"});
        assert!(
            i.save(EntityKind::Bundle, Op::Update(bundle.into(), edit))
                .is_err()
        );
        let edit = json!({"id": bundle, "name": "Still mine"});
        i.save(EntityKind::Bundle, Op::Update(bundle.into(), edit))
            .unwrap();
        i.save(EntityKind::Bundle, Op::Delete(bundle.into())).unwrap();
        // The next start makes Picket's. The feed was there before it, so the admin switches it on.
        i.start();
        assert_eq!(i.bundle(bundle), (vec![], vec![], vec![feed.to_string()]));

        // A provider's list with the feed's id is no ignore list, and can still be deleted.
        let mut i = install();
        i.c.execute_batch(before).unwrap();
        i.c.execute_batch(
            "DELETE FROM manual_files WHERE feed_id = 'manual-ignore';
             UPDATE feeds SET provider_id = 'lists', file = 'bad.txt' WHERE id = 'manual-ignore';",
        )
        .unwrap();
        i.start();
        assert_eq!(i.bundle(bundle), (vec![], vec![], vec![feed.to_string()]));
        i.c.execute("DELETE FROM picket_off WHERE owner_id = ?1", [bundle])
            .unwrap();
        i.start();
        assert_eq!(i.bundle(bundle), (vec![], vec![], vec![]));
        assert!(!i.model().feeds[feed].system);
        let file = "SELECT count(*) FROM manual_files WHERE feed_id = 'manual-ignore'";
        assert_eq!(i.c.query_row(file, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }

    /// A rule of the list that allows, new to this install, against the admin's blocks.
    #[test]
    fn an_own_block_keeps_a_new_allow_off_and_an_alert_says_so() {
        for (own, blocked) in [
            ("||arpa^\n", true),
            ("/^ipv4only\\./\n", true),
            ("||ipv4only.arpa^$client=192.0.2.7\n", true),
            ("||other.arpa^\n", false),
            ("||arpa^\n@@||ipv4only.arpa^\n", false),
        ] {
            let mut i = install();
            i.file("manual-block", Some(own));
            i.file(ALLOW_LIST, Some(""));
            i.start();
            assert_eq!(i.open_alerts(), i64::from(blocked), "{own}");
            assert_eq!(i.file(ALLOW_LIST, None).is_empty(), blocked, "{own}");
            if !blocked {
                continue;
            }
            // Neither a start nor a confirmation by hand brings it back.
            i.start();
            assert_eq!(
                i.count("SELECT count FROM alerts WHERE kind = 'picket_rules_off'"),
                1
            );
            let rules = i.switch("nat64-discovery", true);
            assert!(rules[0].on && rules[0].why.is_none());
            assert_eq!(i.open_alerts(), 0);
            // The admin chose: a start leaves it on.
            i.start();
            assert!(i.file(ALLOW_LIST, None).contains("|ipv4only.arpa^"));
            assert_eq!(i.switch("nat64-discovery", false)[0].why, Some(Why::Admin));
            i.start();
            assert_eq!((i.file(ALLOW_LIST, None).as_str(), i.open_alerts()), ("", 0));
        }
    }

    /// Neither a list that is off nor one that keeps old rules may be overridden.
    #[test]
    fn a_list_s_rules_count_while_they_are_in_effect() {
        for (edit, why) in [
            (json!({"enabled": false}), Why::Blocked),
            (json!({"modes": {"dns": {"mode": "aggregate"}}}), Why::Unreadable),
        ] {
            let mut i = install();
            let text = if why == Why::Blocked { "||arpa^\n" } else { "" };
            i.file("manual-block", Some(text));
            let mut f = json!({"id": "manual-block", "name": "Manual block"});
            f.as_object_mut()
                .unwrap()
                .extend(edit.as_object().unwrap().clone());
            i.save(EntityKind::Feed, Op::Update("manual-block".into(), f))
                .unwrap();
            i.file(ALLOW_LIST, Some(""));
            i.start();
            assert_eq!(rules(&i.c, ALLOW_LIST).unwrap()[0].why, Some(why));
        }
    }

    /// A list that was off when its block was taken out of the file still has the block.
    #[test]
    fn a_file_that_no_run_has_read_says_nothing() {
        for (blob, status, why) in [
            ("the file's", "accepted", None),
            ("the file's", "rejected", Some(Why::Unreadable)),
            ("another", "accepted", Some(Why::Unreadable)),
        ] {
            let mut i = install();
            i.file("manual-block", Some("||x.example^\n"));
            i.c.execute(
                "INSERT INTO feed_runs(feed_id, kind, status, blob)
                 SELECT feed_id, 'save', ?1, iif(?2 = 'another', ?2, blob) FROM manual_files WHERE feed_id = 'manual-block'",
                [status, blob],
            )
            .unwrap();
            i.file(ALLOW_LIST, Some(""));
            i.start();
            assert_eq!(rules(&i.c, ALLOW_LIST).unwrap()[0].why, why, "{blob} {status}");
        }
    }

    /// Nor does one that was read with other settings than the list has now.
    #[test]
    fn a_list_whose_edit_waits_keeps_a_new_allow_off() {
        for (format, why) in [("adblock", None), ("hosts", Some(Why::Unreadable))] {
            let mut i = install();
            let read = serde_json::to_string(&IngestParams::of(&i.model().feeds["manual-block"])).unwrap();
            i.c.execute(
                "INSERT INTO feed_runs(feed_id, kind, status, blob, params_json)
                 SELECT feed_id, 'save', 'accepted', blob, ?1 FROM manual_files WHERE feed_id = 'manual-block'",
                [read],
            )
            .unwrap();
            let f = json!({"id": "manual-block", "name": "Manual block", "format": format});
            i.save(EntityKind::Feed, Op::Update("manual-block".into(), f))
                .unwrap();
            i.file(ALLOW_LIST, Some(""));
            i.start();
            assert_eq!(rules(&i.c, ALLOW_LIST).unwrap()[0].why, why, "{format}");
        }
    }

    /// What can't be read isn't new: a rule that the admin switched on over their own block stays on.
    #[test]
    fn an_unreadable_list_of_picket_s_keeps_its_rules() {
        let mut i = install();
        i.file("manual-block", Some("||arpa^\n"));
        i.file(ALLOW_LIST, Some(""));
        i.start();
        i.switch("nat64-discovery", true);
        let blob = "SELECT blob FROM manual_files WHERE feed_id = 'picket--allow'";
        let blob: String = i.c.query_row(blob, [], |r| r.get(0)).unwrap();
        std::fs::remove_file(crate::blobs::gz_path(i.dir.path(), &blob).unwrap()).unwrap();
        i.start();
        assert!(rules(&i.c, ALLOW_LIST).unwrap()[0].on);
        assert_eq!(i.open_alerts(), 0);
    }

    #[test]
    fn a_list_that_cannot_be_read_keeps_a_new_allow_off() {
        let mut i = install();
        i.file("manual-block", Some("||x.example^\n"));
        i.c.execute(
            "UPDATE manual_files SET blob = ?1 WHERE feed_id = 'manual-block'",
            ["0".repeat(64)],
        )
        .unwrap();
        i.file(ALLOW_LIST, Some(""));
        i.start();
        assert_eq!(rules(&i.c, ALLOW_LIST).unwrap()[0].why, Some(Why::Unreadable));
        assert_eq!(i.open_alerts(), 1);
    }

    #[test]
    fn a_save_warns_of_a_block_that_picket_allows_anyway() {
        let mut i = install();
        let model = |i: &Install| {
            let mut m = i.model();
            m.profiles.insert("default".into(), system::default_profile());
            m
        };
        let warned_in = |i: &Install, m: &Model, feed: &str, text: &'static str| {
            let found = allowed_anyway(&i.c, m, feed, || Ok(text.as_bytes())).unwrap();
            found.len()
        };
        let warned = |i: &Install, feed: &str, text| warned_in(i, &model(i), feed, text);
        assert_eq!(warned(&i, "manual-block", "||ipv4only.arpa^\n"), 1);
        assert_eq!(warned(&i, "manual-block", "||x.example^\n"), 0);
        assert_eq!(
            warned(&i, "manual-allow", "||ipv4only.arpa^\n"),
            0,
            "no block bundle has it"
        );
        // Only an allow bundle that takes the list's DNS rules allows, and only where a profile has both.
        let mut m = model(&i);
        let allows = m.bundles.get_mut("allow-common").unwrap();
        for f in &mut allows.feeds {
            f.rule_types = Some(vec![crate::config::model::RuleType::Ip]);
        }
        assert_eq!(warned_in(&i, &m, "manual-block", "||ipv4only.arpa^\n"), 0);
        let mut m = model(&i);
        let mut other = m.profiles["default"].clone();
        other.edge.allow.clear();
        m.profiles.insert("other".into(), other);
        m.profiles.get_mut("default").unwrap().edge.block.clear();
        assert_eq!(warned_in(&i, &m, "manual-block", "||ipv4only.arpa^\n"), 0);
        i.switch("nat64-discovery", false);
        assert_eq!(warned(&i, "manual-block", "||ipv4only.arpa^\n"), 0);
    }
}
