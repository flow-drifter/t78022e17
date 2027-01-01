//! Bundled feed presets, shipped in `data/feed-presets.json` and compiled in:
//! each a feed provider with its feeds (HaGeZi TIF and Ultimate as two feeds of one `gitlab`
//! provider; OISD big and the AdGuard DNS filter, `github` providers; the alphaMountain community
//! threat 1000 list with `dns: aggregate`; FireHOL level 1; Emerging Threats Open, an
//! `emerging_threats` provider over the ET Open Suricata ruleset shared by the blocklist, IDS
//! alert, and IDS-only presets), each provider's `files` selecting just its own feeds,
//! and the two rebinding presets, `plain` manual feeds with the private IPv4 and IPv6 ranges.
//! Most presets go in `block-common`; the IDS presets go in `ids-common`.
//!
//! The UI offers them as editable starting points. Installing one creates its provider (whose
//! `files` create its feeds) or manual feed (and its file) when missing, and adds the feeds to
//! the bundle; a preset feed the admin deleted is restored by installing it again (its file
//! leaves the provider's `exclude`), as is a preset manual feed whose file is gone. An existing
//! provider or feed is otherwise never changed: the admin's edits stay.
//!
//! A provider that discovers files at check time (such as GitHub or Emerging Threats Open) creates
//! its feeds only once it has listed its files, after the install returns. So the install keeps its
//! intent ([`Pending`], table `preset_pending`, one row per `(provider_id, preset_id)` so multiple
//! presets sharing one provider track their own bundle and files independently): the preset's files
//! still without a feed and the bundle they go in. Whenever a provider's selection creates feeds
//! ([`super::select::apply_in`]: its first listing, a retry, a restart's next check), the same
//! transaction adds each preset file's feed to the bundle ([`complete_in`]) and drops the file from
//! the intent; the row goes once every file has its feed. Only those feeds, only that bundle: other
//! new files of the provider stay for review, and a feed the admin takes out of the bundle
//! afterwards stays out until the preset is installed again. The intent stops, and says why, when
//! the provider's source changes, the bundle is gone or refuses the feeds; a file the provider no
//! longer selects leaves it.
//!
//! A provider with a preset's id is that preset only when it reads the preset's source
//! ([`same_source`]): the same module and the same normalized source (the module's
//! [`epoch_key`](crate::modules::download::DownloadModule::epoch_key): a GitHub repository's
//! owner and name, case-insensitively, and its branch, the default branch when none is set; an
//! `http` provider's canonical URL). Any other provider with the id (the admin's own, of another
//! module or another source) isn't shown installed, and installing the preset is refused with
//! `409 Conflict` before anything changes: ids never change, so the admin keeps theirs or
//! deletes it first. The decision and the provider's update are one config transaction, so a
//! concurrent edit of the provider's source can't slip between them.

use std::sync::OnceLock;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::model::{BundleFeed, EntityKind, FeedProviderDef};
use crate::config::{Actor, Op};
use crate::error::{CoreError, CoreResult};
use crate::state::SharedState;

const PRESETS_JSON: &str = include_str!("../../data/feed-presets.json");

/// One preset.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Preset {
    pub id: String,
    pub title: String,
    pub description: String,
    /// The feed provider it creates (editable), whose `files` select its feeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Value>,
    /// The number of the account that its provider's repository belongs to, at the repository's host. A
    /// check reads nothing of another one's ([`super::source`]).
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub account: Option<u64>,
    /// Where the same files are too, for when the first source can't be read.
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub backup: Option<Backup>,
    /// A manual preset's feed definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<Value>,
    /// A manual preset's file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The bundle the feeds go in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
}

/// A preset's other source. What a module keeps of its provider and files has to mean the same to the other's
/// module: `github` and `gitlab` both keep git's ids (`picket_git`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub module: String,
    pub config: Value,
    pub account: u64,
}

/// Every preset.
pub fn all() -> &'static [Preset] {
    static P: OnceLock<Vec<Preset>> = OnceLock::new();
    P.get_or_init(|| match serde_json::from_str(PRESETS_JSON) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "the bundled feed presets don't parse");
            vec![]
        }
    })
}

pub fn get(id: &str) -> Option<&'static Preset> {
    all().iter().find(|p| p.id == id)
}

/// A preset with whether it is installed (its provider or manual feed exists).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PresetView {
    #[serde(flatten)]
    pub preset: Preset,
    pub installed: bool,
    /// The install's feeds not yet in the bundle (the provider hasn't listed them yet), or why
    /// they won't be; absent once every feed is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
}

/// What an install did.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Installed {
    /// The provider it installed (null for a manual preset).
    pub provider: Option<String>,
    /// Its feeds that exist now (each in the bundle, unless `pending` says why not).
    pub feeds: Vec<String>,
    /// The provider or manual feed was created.
    pub created: bool,
    pub bundle_added: bool,
    pub file_restored: bool,
    /// The preset's files whose feeds the provider adds once it lists them (each then joins the
    /// bundle), or why they won't; absent when the install is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
}

/// A preset install waiting for its provider's feeds: each joins the bundle when the provider's
/// listing adds it (module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Pending {
    /// The bundle the feeds go in.
    pub bundle: String,
    /// The preset's files with no feed yet.
    pub files: Vec<String>,
    pub state: PendingState,
    /// What refused the feeds (`refused`): the bundle's first validation error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Where a pending preset install stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PendingState {
    /// Each file's feed joins the bundle when the provider's listing adds it.
    Waiting,
    /// The provider now reads another source: nothing more is added (install the preset again
    /// for its source, or add the feeds by hand).
    SourceChanged,
    /// The bundle is gone: nothing is added (create it and install the preset again).
    BundleMissing,
    /// Adding the feeds would make the bundle invalid (`detail` says why).
    Refused,
}

impl PendingState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::SourceChanged => "source_changed",
            Self::BundleMissing => "bundle_missing",
            Self::Refused => "refused",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "source_changed" => Self::SourceChanged,
            "bundle_missing" => Self::BundleMissing,
            "refused" => Self::Refused,
            _ => Self::Waiting,
        }
    }
}

/// A provider's source as the intent records it: its module and the module's normalized source
/// identity ([`same_source`]).
fn source_key(reg: &picket_download::Registry, p: &FeedProviderDef) -> String {
    let key = reg
        .built_in(&p.module)
        .map(|m| m.epoch_key(&p.config))
        .unwrap_or_default();
    format!("{}\n{key}", p.module)
}

/// The stored intent of `preset`'s install on `provider`, if any.
pub fn pending(
    conn: &rusqlite::Connection,
    provider: &str,
    preset: &str,
) -> rusqlite::Result<Option<Pending>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT bundle_id, files_json, state, detail FROM preset_pending
             WHERE provider_id = ?1 AND preset_id = ?2",
            rusqlite::params![provider, preset],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?
        .map(|(bundle, files, state, detail)| Pending {
            bundle,
            files: serde_json::from_str(&files).unwrap_or_default(),
            state: PendingState::parse(&state),
            detail,
        }))
}

/// Every stored preset intent, keyed by `preset_id`.
pub fn all_pending(
    conn: &rusqlite::Connection,
) -> anyhow::Result<std::collections::BTreeMap<String, Pending>> {
    let mut st =
        conn.prepare("SELECT preset_id, bundle_id, files_json, state, detail FROM preset_pending")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;
    let mut out = std::collections::BTreeMap::new();
    for row in rows {
        let (preset_id, bundle, files, state, detail) = row?;
        out.insert(
            preset_id,
            Pending {
                bundle,
                files: serde_json::from_str(&files).unwrap_or_default(),
                state: PendingState::parse(&state),
                detail,
            },
        );
    }
    Ok(out)
}

/// The id of a preset's provider (none for a manual preset).
pub fn provider_id(p: &Preset) -> Option<String> {
    p.provider.as_ref()?.get("id")?.as_str().map(str::to_string)
}

/// Records (or renews: installing again asks again) the intent to put `def`'s preset files'
/// feeds in `bundle`, in `tx`.
fn intend_in(
    reg: &picket_download::Registry,
    tx: &rusqlite::Transaction<'_>,
    now: jiff::Timestamp,
    preset: &str,
    def: &FeedProviderDef,
    bundle: &str,
) -> anyhow::Result<()> {
    let files: Vec<&str> = def.files.iter().map(|f| f.pattern.as_str()).collect();
    tx.execute(
        "INSERT INTO preset_pending(provider_id, preset_id, bundle_id, source, files_json, state, detail, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'waiting', NULL, ?6)
         ON CONFLICT(provider_id, preset_id) DO UPDATE SET bundle_id = excluded.bundle_id,
             source = excluded.source, files_json = excluded.files_json, state = 'waiting', detail = NULL,
             created_at = excluded.created_at",
        rusqlite::params![
            def.id,
            preset,
            bundle,
            source_key(reg, def),
            serde_json::to_string(&files)?,
            crate::util::ts(&now)
        ],
    )?;
    Ok(())
}

fn stop_in(
    tx: &rusqlite::Transaction<'_>,
    provider: &str,
    preset: &str,
    state: PendingState,
    detail: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE preset_pending SET state = ?3, detail = ?4 WHERE provider_id = ?1 AND preset_id = ?2",
        rusqlite::params![provider, preset, state.as_str(), detail],
    )?;
    Ok(())
}

/// Completes what it can of `provider`'s waiting preset installs, in `tx` (module docs): each
/// preset file whose feed exists leaves its intent, its feed added to its bundle (journaled, and
/// no longer announced for review); a file the provider no longer selects leaves it too; the row
/// goes once no file is left. An intent stops instead when the provider is gone or reads another
/// source, the bundle is gone, or the bundle with the feeds wouldn't validate. Returns the feeds
/// added to bundles. Reads the stored configuration (callers may hold a partial model), so it sees
/// everything written in `tx` so far.
pub fn complete_in(
    tx: &rusqlite::Transaction<'_>,
    now: jiff::Timestamp,
    provider: &str,
    modules: &crate::modules::Catalogues,
) -> anyhow::Result<Vec<String>> {
    use crate::config::validate::{self, Severity};
    let rows: Vec<(String, String, Pending)> = {
        let mut st = tx.prepare(
            "SELECT preset_id, source, bundle_id, files_json, state, detail
             FROM preset_pending
             WHERE provider_id = ?1 AND state = 'waiting'
             ORDER BY created_at, preset_id",
        )?;
        st.query_map([provider], |r| {
            let files: String = r.get(3)?;
            let state: String = r.get(4)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                Pending {
                    bundle: r.get(2)?,
                    files: serde_json::from_str(&files).unwrap_or_default(),
                    state: PendingState::parse(&state),
                    detail: r.get(5)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    if rows.is_empty() {
        return Ok(vec![]);
    }
    let mut model = crate::config::store::load_selected(tx, None, modules)?;
    let reg = &modules.downloads;
    let Some(p) = model.feed_providers.get(provider).cloned() else {
        tx.execute("DELETE FROM preset_pending WHERE provider_id = ?1", [provider])?;
        return Ok(vec![]);
    };
    let module = reg.get(&p.module);
    let current_source = source_key(reg, &p);
    let mut all_added = Vec::new();
    for (preset_id, source, want) in rows {
        if current_source != source {
            stop_in(tx, provider, &preset_id, PendingState::SourceChanged, None)?;
            continue;
        }
        let Some(before) = model.bundles.get(&want.bundle).cloned() else {
            stop_in(tx, provider, &preset_id, PendingState::BundleMissing, None)?;
            continue;
        };
        let mut left = Vec::new();
        let mut feeds = Vec::new();
        for file in &want.files {
            let feed = model.feeds.values().find(|f| {
                f.provider.as_deref() == Some(provider) && f.file.as_deref() == Some(file.as_str())
            });
            match feed {
                Some(f) => feeds.push(f.id.clone()),
                // Still selected: its feed comes with a listing. Deselected by the admin (an edit
                // of `files` or `exclude`, or the feed deleted): no feed will come.
                None if module
                    .as_ref()
                    .is_some_and(|m| super::select::selects(&p, m.as_ref(), file).is_some()) =>
                {
                    left.push(file.clone())
                }
                None => {}
            }
        }
        let mut bundle = before.clone();
        let mut added = Vec::new();
        for f in feeds {
            if !bundle.feeds.iter().any(|x| x.feed == f) {
                bundle.feeds.push(BundleFeed {
                    feed: f.clone(),
                    rule_types: None,
                    tier: None,
                });
                added.push(f);
            }
        }
        if !added.is_empty() {
            let errors = |m: &crate::config::Model| -> Vec<validate::Issue> {
                validate::model_issues(m, now)
                    .into_iter()
                    .filter(|i| i.severity == Severity::Error && i.entity == "bundle" && i.id == want.bundle)
                    .collect()
            };
            let had = errors(&model);
            let without = model.clone();
            model.bundles.insert(want.bundle.clone(), bundle.clone());
            if let Some((found, _)) = super::attach::review(tx, &without, &model)? {
                let why = CoreError::SubdomainsReview(Box::new(found)).to_string();
                model.bundles.insert(want.bundle.clone(), before);
                stop_in(tx, provider, &preset_id, PendingState::Refused, Some(&why))?;
                continue;
            }
            let has = errors(&model);
            if has.len() > had.len() {
                model.bundles.insert(want.bundle.clone(), before);
                // Name an error the attachment brings, not one the bundle already had.
                stop_in(
                    tx,
                    provider,
                    &preset_id,
                    PendingState::Refused,
                    has.iter().find(|i| !had.contains(i)).map(|i| i.message.as_str()),
                )?;
                continue;
            }
            crate::config::store::write_bundle(tx, &bundle)?;
            crate::config::journal::record(
                tx,
                now,
                None,
                "system",
                EntityKind::Bundle,
                &want.bundle,
                &crate::config::journal::diff(
                    serde_json::to_value(&before).ok().as_ref(),
                    serde_json::to_value(&bundle).ok().as_ref(),
                ),
            )?;
            for f in &added {
                // In its bundle: nothing to review.
                tx.execute("UPDATE feed_state SET added_pending = 0 WHERE feed_id = ?1", [f])?;
            }
            all_added.extend(added);
        }
        if left.is_empty() {
            tx.execute(
                "DELETE FROM preset_pending WHERE provider_id = ?1 AND preset_id = ?2",
                rusqlite::params![provider, preset_id],
            )?;
        } else if left != want.files {
            tx.execute(
                "UPDATE preset_pending SET files_json = ?3 WHERE provider_id = ?1 AND preset_id = ?2",
                rusqlite::params![provider, preset_id, serde_json::to_string(&left)?],
            )?;
        }
    }
    Ok(all_added)
}

fn id_of(v: &Value) -> CoreResult<String> {
    v.get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| CoreError::Other(anyhow::anyhow!("a preset has no id")))
}

/// True when `cur` (a provider with a preset provider's id) reads the preset's source: the same
/// module and the same normalized source identity, the module's `epoch_key` (GitHub: owner and
/// repository, case-insensitively, and the branch: the default branch when none is set, which no
/// explicit branch matches, not even `HEAD`; `http`: the canonical URL). Names, credentials,
/// headers and the selection are the admin's and never count.
///
/// Presets are of built-in modules. Theirs says it, also while a plugin is in its place, which would have to be
/// asked first.
pub fn same_source(reg: &picket_download::Registry, preset: &FeedProviderDef, cur: &FeedProviderDef) -> bool {
    cur.module == preset.module
        && reg.built_in(&preset.module).is_some_and(|m| {
            let key = m.epoch_key(&preset.config);
            !key.is_empty() && m.epoch_key(&cur.config) == key
        })
}

/// A provider's source, for a conflict message: the module's location, and for a provider that
/// follows a branch, which.
fn source_label(reg: &picket_download::Registry, p: &FeedProviderDef) -> String {
    let loc = reg
        .built_in(&p.module)
        .map(|m| m.location(&p.config))
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "an unknown source".into());
    match (p.module.as_str(), p.config.get("branch").and_then(Value::as_str)) {
        (_, Some(b)) => format!("{loc} (branch {b})"),
        ("github" | "gitlab", None) => format!("{loc} (default branch)"),
        _ => loc,
    }
}

/// The preset's provider definition.
fn provider_def(p: &Preset, pv: &Value) -> CoreResult<FeedProviderDef> {
    serde_json::from_value(pv.clone()).map_err(|e| CoreError::Other(anyhow::anyhow!("preset {}: {e}", p.id)))
}

/// What installing the preset saves as a new provider (#70, `config::feed_live`): its own fields
/// (`files` copied once) and a reference to the preset, whose `config` and `trigger` it then
/// inherits, as this release and later ones ship them.
fn install_body(p: &Preset, pv: &Value) -> Value {
    let mut body = pv.clone();
    if let Some(o) = body.as_object_mut() {
        o.remove("config");
        o.remove("trigger");
        o.insert("preset".into(), serde_json::json!({"id": p.id}));
    }
    body
}

/// Whether a `files` template drops DNS and/or IP rules: `(dns_dropped, ip_dropped)`.
fn template_drops(entry: &crate::config::model::FileSelect) -> (bool, bool) {
    let Some(modes) = entry.feed.as_ref().and_then(|f| f.get("modes")) else {
        return (false, false);
    };
    (
        modes.pointer("/dns/mode").and_then(Value::as_str) == Some("drop"),
        modes.pointer("/ip/mode").and_then(Value::as_str) == Some("drop"),
    )
}

/// Whether a live feed drops DNS and/or IP rules: `(dns_dropped, ip_dropped)`.
fn feed_drops(feed: &crate::config::model::FeedDef) -> (bool, bool) {
    use crate::config::model::Mode;
    (
        feed.modes.dns.mode == Mode::Drop,
        feed.modes.ip.mode == Mode::Drop,
    )
}

/// The live feed created for `pid` + `pat`, if any.
fn live_feed<'a>(
    m: &'a crate::config::Model,
    pid: &str,
    pat: &str,
) -> Option<&'a crate::config::model::FeedDef> {
    m.feeds
        .values()
        .find(|fd| fd.provider.as_deref() == Some(pid) && fd.file.as_deref() == Some(pat))
}

/// First `exclude` entry on `cur` that matches `pat` (literal or glob).
fn matching_exclusion<'a>(cur: &'a FeedProviderDef, pat: &str) -> Option<&'a str> {
    cur.exclude
        .iter()
        .find(|x| x.as_str() == pat || crate::modules::download::glob::matches(x, pat))
        .map(String::as_str)
}

/// An `exclude` pattern other than the exact literal `pat` that still matches `pat` (e.g. a glob
/// such as `rules/*`), so removing literal `pat` from `exclude` would leave `pat` excluded.
fn broad_exclusion<'a>(cur: &'a FeedProviderDef, pat: &str) -> Option<&'a str> {
    cur.exclude
        .iter()
        .find(|x| x.as_str() != pat && crate::modules::download::glob::matches(x, pat))
        .map(String::as_str)
}

/// Effective `(dns_dropped, ip_dropped)` for `pat` on shared provider `pid`: the live feed's
/// actual modes once created, otherwise the non-excluded template's modes in `cur.files`.
fn effective_drops(
    m: &crate::config::Model,
    pid: &str,
    cur: &FeedProviderDef,
    pat: &str,
) -> Option<(bool, bool)> {
    if let Some(fd) = live_feed(m, pid, pat) {
        return Some(feed_drops(fd));
    }
    if matching_exclusion(cur, pat).is_some() {
        return None;
    }
    cur.files.iter().find(|x| x.pattern == pat).map(template_drops)
}

/// True when more than one bundled preset targets the same provider id.
fn shares_provider(pid: &str) -> bool {
    all()
        .iter()
        .filter(|p| provider_id(p).as_deref() == Some(pid))
        .count()
        > 1
}

/// True when the preset's provider (of its module and source, [`same_source`]: another provider
/// with its id is no install of it; when multiple presets share a provider id, every file of this
/// preset must also be selected in a compatible mode) or manual feed exists.
pub fn installed(p: &Preset, m: &crate::config::Model) -> bool {
    match (&p.provider, &p.feed) {
        (Some(pv), _) => {
            let Ok(def) = provider_def(p, pv) else {
                return false;
            };
            m.feed_providers.get(&def.id).is_some_and(|cur| {
                same_source(&m.modules.downloads, &def, cur)
                    && (!shares_provider(&def.id)
                        || def
                            .files
                            .iter()
                            .all(|f| effective_drops(m, &def.id, cur, &f.pattern) == Some(template_drops(f))))
            })
        }
        (None, Some(f)) => f
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| m.feeds.contains_key(id)),
        _ => false,
    }
}

/// What the provider step of an install found and did (in one config transaction).
enum ProviderStep {
    Created,
    /// The preset's provider exists (possibly updated to select the preset's files again).
    Present,
}

/// The feeds in `bundle` as stored in `tx` (none when it's gone).
fn bundle_members(tx: &rusqlite::Transaction<'_>, bundle: &str) -> anyhow::Result<Vec<String>> {
    let m = crate::config::store::load_kind(tx, EntityKind::Bundle)?;
    Ok(m.bundles
        .get(bundle)
        .map(|b| b.feeds.iter().map(|f| f.feed.clone()).collect())
        .unwrap_or_default())
}

fn format_extra(count: usize) -> String {
    match count.saturating_sub(1) {
        0 => String::new(),
        extra => format!(" (and {extra} more)"),
    }
}

/// Refuses installing a preset onto a shared provider when overlapping files are active in
/// incompatible DNS/IP modes or remain blocked by a broad glob exclusion.
fn check_shared_preset_conflicts(
    model: &crate::config::Model,
    pid: &str,
    cur: &FeedProviderDef,
    def: &FeedProviderDef,
) -> CoreResult<()> {
    let conflicts: Vec<(&str, (bool, bool))> = def
        .files
        .iter()
        .filter_map(|f| {
            let want = template_drops(f);
            let got = effective_drops(model, pid, cur, &f.pattern)?;
            (got != want).then_some((f.pattern.as_str(), want))
        })
        .collect();
    if let Some((first, want)) = conflicts.first().copied() {
        let others = format_extra(conflicts.len());
        let want_label = if want == (true, true) {
            "IDS alerts only"
        } else {
            "blocking"
        };
        return Err(CoreError::Conflict(format!(
            "feed provider {pid:?} already selects {first:?}{others} in a different mode than this preset ({want_label}): delete {pid:?} first to switch presets, or keep the current setup"
        )));
    }
    let broad: Vec<(&str, &str)> = def
        .files
        .iter()
        .filter_map(|f| {
            if live_feed(model, pid, &f.pattern).is_some() {
                return None;
            }
            broad_exclusion(cur, &f.pattern).map(|glob| (f.pattern.as_str(), glob))
        })
        .collect();
    if let Some((first, glob)) = broad.first().copied() {
        let others = format_extra(broad.len());
        return Err(CoreError::Conflict(format!(
            "feed provider {pid:?} excludes {first:?}{others} via {glob:?}: narrow or remove that exclusion first to install this preset"
        )));
    }
    Ok(())
}

/// Creates the preset's provider, or brings back the preset's files on the existing provider of
/// the same source, in `tx`; refuses a provider with the id that reads another source.
fn provider_step(
    modules: &crate::modules::Catalogues,
    tx: &rusqlite::Transaction<'_>,
    now: jiff::Timestamp,
    pv: &Value,
    def: &FeedProviderDef,
    actor: &Actor,
) -> CoreResult<(ProviderStep, bool)> {
    let model = crate::config::store::load_selected(tx, None, modules).map_err(CoreError::Other)?;
    let pid = &def.id;
    let Some(cur) = model.feed_providers.get(pid) else {
        crate::config::store::apply_selected(
            tx,
            now,
            EntityKind::FeedProvider,
            Op::Create(pv.clone()),
            actor,
            Default::default(),
            modules,
        )?;
        return Ok((ProviderStep::Created, true));
    };
    // Another module's or another source's provider with the preset's id (the admin's) isn't
    // merged into: the install is refused and says so (ids never change).
    if cur.module != def.module {
        return Err(CoreError::Conflict(format!(
            "a feed provider {pid:?} exists with another module ({:?}, not this preset's {:?}): delete it first to install the preset, or keep it",
            cur.module, def.module
        )));
    }
    if !same_source(&modules.downloads, def, cur) {
        return Err(CoreError::Conflict(format!(
            "a feed provider {pid:?} exists with another source ({}, not this preset's {}): delete it first to install the preset, or keep it",
            source_label(&modules.downloads, cur),
            source_label(&modules.downloads, def)
        )));
    }
    if shares_provider(pid) {
        check_shared_preset_conflicts(&model, pid, cur, def)?;
    }
    // A preset feed the admin deleted comes back: its files leave `exclude`, and a files entry
    // the admin removed (or left behind under an excluded incompatible shared-preset mode) is
    // added or updated to match this preset.
    let mut next = cur.clone();
    for f in &def.files {
        let was_excluded = cur.exclude.contains(&f.pattern);
        next.exclude.retain(|x| x != &f.pattern);
        if let Some(existing) = next.files.iter_mut().find(|x| x.pattern == f.pattern) {
            if was_excluded
                && shares_provider(pid)
                && live_feed(&model, pid, &f.pattern).is_none()
                && template_drops(existing) != template_drops(f)
            {
                *existing = f.clone();
            }
        } else {
            next.files.push(f.clone());
        }
    }
    if next == *cur {
        return Ok((ProviderStep::Present, false));
    }
    // Its intent with the files back (#70): what it inherits stays inherited.
    let body = crate::config::feed_live::provider_body(&next)?;
    crate::config::store::apply_selected(
        tx,
        now,
        EntityKind::FeedProvider,
        Op::Update(pid.clone(), body),
        actor,
        Default::default(),
        modules,
    )?;
    Ok((ProviderStep::Present, true))
}

/// Installs (or restores) a preset.
pub async fn install(state: &SharedState, id: &str, actor: Actor) -> CoreResult<Installed> {
    let p = get(id).ok_or_else(|| CoreError::NotFound(format!("no feed preset {id:?}")))?;
    let mut out = Installed::default();
    let model = state.config.model().await?;
    if let Some(pv) = &p.provider {
        let def = provider_def(p, pv)?;
        let pid = def.id.clone();
        let (pv, a) = (install_body(p, pv), actor.clone());
        let def2 = def.clone();
        let modules = state.config.modules.clone();
        crate::config::feed_live::ask_about(&modules, &pv).await;
        let bundle = p.bundle.clone();
        let clock = state.clock.clone();
        // One transaction: the intent, the provider, and the feeds that exist now in the bundle
        // (a listing that commits before it left its feeds for this; one after completes it).
        let (step, _, added, waiting) = state
            .config
            .change_when(
                move |tx| {
                    let now = clock.now();
                    let members_before = match &bundle {
                        Some(b) => bundle_members(tx, b).map_err(CoreError::Other)?,
                        None => Vec::new(),
                    };
                    if let Some(b) = &bundle {
                        intend_in(&modules.downloads, tx, now, &p.id, &def2, b).map_err(CoreError::Other)?;
                    }
                    // A provider created or brought back whose feeds come with it (a fixed-file
                    // module's) completes the intent in its own save (`select::apply_in`), so
                    // the call after it finds nothing left to add (issue 116).
                    let (step, changed) = provider_step(&modules, tx, now, &pv, &def2, &a)?;
                    complete_in(tx, now, &def2.id, &modules).map_err(CoreError::Other)?;
                    let waiting = pending(tx, &def2.id, &p.id).map_err(|e| CoreError::Other(e.into()))?;
                    // Its feeds from the same snapshot as `waiting`, so the two agree.
                    let mut st =
                        tx.prepare("SELECT id, file FROM feeds WHERE provider_id = ?1 ORDER BY id")?;
                    let rows = st.query_map([&def2.id], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                    })?;
                    let mut feeds = Vec::new();
                    for row in rows {
                        let (id, file) = row?;
                        if def2
                            .files
                            .iter()
                            .any(|x| file.as_deref() == Some(x.pattern.as_str()))
                        {
                            feeds.push(id);
                        }
                    }
                    // Whether this install put any of its feeds in the bundle, by whichever step.
                    let added = match &bundle {
                        Some(b) => {
                            let now = bundle_members(tx, b).map_err(CoreError::Other)?;
                            feeds
                                .iter()
                                .any(|f| now.contains(f) && !members_before.contains(f))
                        }
                        None => false,
                    };
                    Ok((step, changed || added, added, (waiting, feeds)))
                },
                |(_, changed, _, _)| *changed,
            )
            .await?;
        let (waiting, feeds) = waiting;
        match step {
            ProviderStep::Created => out.created = true,
            ProviderStep::Present => {}
        }
        out.bundle_added = added;
        out.pending = waiting;
        // Its feeds (a module that lists files adds them with its first listing, named by the
        // files entries' templates then). A feed still on its default name (its file's, or its
        // provider's) takes the preset's; a name the admin gave stays.
        let model = state.config.model().await?;
        let pname = model
            .feed_providers
            .get(&pid)
            .map(|x| x.name.clone())
            .unwrap_or_default();
        for f in model
            .feeds
            .values()
            .filter(|f| f.provider.as_deref() == Some(pid.as_str()))
        {
            let Some(entry) = def
                .files
                .iter()
                .find(|x| f.file.as_deref() == Some(x.pattern.as_str()))
            else {
                continue;
            };
            let preset_name = entry
                .feed
                .as_ref()
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str);
            let default = f.file.as_deref() == Some(f.name.as_str()) || f.name == pname;
            if let Some(name) = preset_name.filter(|n| default && *n != f.name) {
                // Its intent with the preset's name, read in the save's own transaction (#70).
                let (id, name) = (f.id.clone(), name.to_string());
                state
                    .config
                    .apply_from(EntityKind::Feed, actor.clone(), Default::default(), move |m| {
                        let cur = m
                            .feeds
                            .get(&id)
                            .ok_or_else(|| CoreError::NotFound(format!("no feed {id:?}")))?;
                        let mut next = cur.clone();
                        next.name = name;
                        Ok(Op::Update(id, crate::config::feed_live::feed_body(&next)?))
                    })
                    .await?;
            }
        }
        out.feeds = feeds;
        out.provider = Some(pid);
        return Ok(out);
    }
    if let Some(fv) = &p.feed {
        let feed_id = id_of(fv)?;
        if !model.feeds.contains_key(&feed_id) {
            state
                .config
                .apply(EntityKind::Feed, Op::Create(fv.clone()), actor.clone(), None)
                .await?;
            out.created = true;
        }
        if let Some(text) = &p.file {
            let has = super::manual::file_info(state, &feed_id).await?.is_some();
            if !has {
                // The runtime learns of the new feed from the config watcher; make sure it has.
                state.feeds.reload(state).await;
                write_text(state, &feed_id, text, actor.clone()).await?;
                out.file_restored = true;
            }
        }
        out.feeds = vec![feed_id];
    }
    bundle_feeds(state, p, out, actor).await
}

/// Adds a manual preset's feed to the preset's bundle (a provider's go with [`complete_in`]).
async fn bundle_feeds(
    state: &SharedState,
    p: &Preset,
    mut out: Installed,
    actor: Actor,
) -> CoreResult<Installed> {
    if let Some(b) = &p.bundle
        && !out.feeds.is_empty()
    {
        let bundle_id = b.clone();
        let feeds = out.feeds.clone();
        let updated = state
            .config
            .apply_if(EntityKind::Bundle, actor, Default::default(), move |model| {
                let Some(bundle) = model.bundles.get(&bundle_id) else {
                    return Ok(None);
                };
                let mut bundle = bundle.clone();
                let mut added = false;
                for f in &feeds {
                    if !bundle.feeds.iter().any(|x| &x.feed == f) {
                        bundle.feeds.push(BundleFeed {
                            feed: f.clone(),
                            rule_types: None,
                            tier: None,
                        });
                        added = true;
                    }
                }
                if !added {
                    return Ok(None);
                }
                let body = serde_json::to_value(&bundle).map_err(|e| CoreError::Other(e.into()))?;
                Ok(Some(Op::Update(bundle_id, body)))
            })
            .await?;
        out.bundle_added = updated.is_some();
    }
    Ok(out)
}

/// Saves a small text as a manual feed's file through the normal save path.
async fn write_text(state: &SharedState, feed: &str, text: &str, actor: Actor) -> CoreResult<()> {
    let body = axum::body::Body::from(text.to_string());
    match super::manual::save(state, feed, None, false, body, None, actor).await {
        Ok(_) => Ok(()),
        Err(super::manual::SaveError::Conflict { .. }) => Ok(()), // saved meanwhile
        Err(super::manual::SaveError::Other(e)) => Err(CoreError::Other(e)),
        Err(e) => Err(CoreError::Other(anyhow::anyhow!("{e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::FeedDef;

    fn provider(module: &str, config: Value) -> FeedProviderDef {
        serde_json::from_value(
            serde_json::json!({"id": "x", "name": "Mine", "module": module, "config": config}),
        )
        .unwrap()
    }

    #[test]
    fn same_source_compares_the_normalized_source_only() {
        let gh = |c: Value| provider("github", c);
        let preset = gh(serde_json::json!({"owner": "hagezi", "repo": "dns-blocklists"}));
        // GitHub names are case-insensitive; names, tokens and selections never count.
        let mut mine =
            gh(serde_json::json!({"owner": "HaGeZi", "repo": "DNS-Blocklists", "token": "${secret:gh}"}));
        mine.name = "Something else".into();
        mine.exclude = vec!["adblock/*".into()];
        assert!(same_source(crate::modules::download::builtin(), &preset, &mine));
        // Another owner or repository is another source.
        assert!(!same_source(
            crate::modules::download::builtin(),
            &preset,
            &gh(serde_json::json!({"owner": "someone", "repo": "dns-blocklists"}))
        ));
        assert!(!same_source(
            crate::modules::download::builtin(),
            &preset,
            &gh(serde_json::json!({"owner": "hagezi", "repo": "other"}))
        ));
        // The default branch (none set) is not an explicit branch, which could be any other.
        assert!(!same_source(
            crate::modules::download::builtin(),
            &preset,
            &gh(serde_json::json!({"owner": "hagezi", "repo": "dns-blocklists", "branch": "main"}))
        ));
        let on_main = gh(serde_json::json!({"owner": "o", "repo": "r", "branch": "main"}));
        assert!(same_source(
            crate::modules::download::builtin(),
            &on_main,
            &gh(serde_json::json!({"owner": "O", "repo": "R", "branch": "main"}))
        ));
        assert!(!same_source(
            crate::modules::download::builtin(),
            &on_main,
            &gh(serde_json::json!({"owner": "o", "repo": "r", "branch": "dev"}))
        ));
        assert!(!same_source(
            crate::modules::download::builtin(),
            &on_main,
            &gh(serde_json::json!({"owner": "o", "repo": "r"}))
        ));
        // An explicit `HEAD` is a branch of that name, not the default branch.
        assert!(!same_source(
            crate::modules::download::builtin(),
            &gh(serde_json::json!({"owner": "hagezi", "repo": "dns-blocklists"})),
            &gh(serde_json::json!({"owner": "hagezi", "repo": "dns-blocklists", "branch": "HEAD"}))
        ));
        // alphamountain: its URL keyed as http keys one.
        let am = |c: Value| provider("alphamountain_threat_1000", c);
        assert!(same_source(
            crate::modules::download::builtin(),
            &am(serde_json::json!({})),
            &am(
                serde_json::json!({"url": "https://FILES.ALPHAMOUNTAIN.AI:443/alphaMountain-community-threat-1000.csv"})
            )
        ));
        // http: the canonical URL (host case and the default port don't count, the path does).
        let http = |u: &str| provider("http", serde_json::json!({"url": u}));
        let preset = http("https://iplists.firehol.org/files/firehol_level1.netset");
        assert!(same_source(
            crate::modules::download::builtin(),
            &preset,
            &http("https://IPLISTS.firehol.org:443/files/firehol_level1.netset")
        ));
        assert!(!same_source(
            crate::modules::download::builtin(),
            &preset,
            &http("https://iplists.firehol.org/files/firehol_level2.netset")
        ));
        // emerging_threats: suricata_version and normalized base_url determine the source.
        let et = |c: Value| provider("emerging_threats", c);
        assert!(same_source(
            crate::modules::download::builtin(),
            &et(serde_json::json!({"suricata_version": "8.0.7"})),
            &et(serde_json::json!({
                "suricata_version": "8.0.7",
                "base_url": "https://RULES.EMERGINGTHREATS.NET:443/"
            }))
        ));
        assert!(!same_source(
            crate::modules::download::builtin(),
            &et(serde_json::json!({"suricata_version": "8.0.7"})),
            &et(serde_json::json!({"suricata_version": "7.0.3"}))
        ));
        // Another module is never the same source.
        assert!(!same_source(
            crate::modules::download::builtin(),
            &preset,
            &gh(serde_json::json!({"owner": "o", "repo": "r"}))
        ));
    }

    #[test]
    fn installed_needs_the_presets_source() {
        let p = get("hagezi").unwrap();
        let mut m = crate::config::Model::default();
        assert!(!installed(p, &m));
        let mut cur = provider("gitlab", serde_json::json!({"project": "someone/lists"}));
        cur.id = "hagezi".into();
        m.feed_providers.insert("hagezi".into(), cur.clone());
        assert!(!installed(p, &m), "same id and module, another project");
        cur.config = serde_json::json!({"project": "HaGeZi/mirror", "folder": "dns-blocklists"});
        m.feed_providers.insert("hagezi".into(), cur);
        assert!(installed(p, &m));
    }

    #[test]
    fn shared_provider_presets_report_installed_independently() {
        let block = get("emerging-threats-open").unwrap();
        let alerts = get("emerging-threats-open-alerts").unwrap();
        let ids = get("emerging-threats-open-ids").unwrap();
        let mut m = crate::config::Model::default();
        assert!(!installed(block, &m));
        assert!(!installed(alerts, &m));
        assert!(!installed(ids, &m));

        let block_def = provider_def(block, block.provider.as_ref().unwrap()).unwrap();
        let alerts_def = provider_def(alerts, alerts.provider.as_ref().unwrap()).unwrap();
        let ids_def = provider_def(ids, ids.provider.as_ref().unwrap()).unwrap();

        // Only blocklist preset installed.
        m.feed_providers
            .insert("emerging-threats".into(), block_def.clone());
        assert!(installed(block, &m));
        assert!(!installed(alerts, &m));
        assert!(!installed(ids, &m));

        // Both blocklist and alerts merged onto one provider.
        let mut combined = block_def;
        combined.files.extend(alerts_def.files.clone());
        m.feed_providers.insert("emerging-threats".into(), combined);
        assert!(installed(block, &m));
        assert!(installed(alerts, &m));
        assert!(!installed(ids, &m), "block files are not alert-only");

        // IDS-only preset installed instead.
        m.feed_providers.insert("emerging-threats".into(), ids_def);
        assert!(!installed(block, &m));
        assert!(installed(alerts, &m));
        assert!(installed(ids, &m));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn excluded_shared_preset_files_do_not_block_switching_modes() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        // Install the blocklist preset, then exclude all 12 of its files as if the admin deleted its feeds.
        let r = install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap();
        assert!(r.created);
        state
            .config
            .apply_from(EntityKind::FeedProvider, Actor::cli(), Default::default(), |m| {
                let mut p = m.feed_providers["emerging-threats"].clone();
                p.exclude = p.files.iter().map(|f| f.pattern.clone()).collect();
                Ok(Op::Update(
                    "emerging-threats".into(),
                    crate::config::feed_live::provider_body(&p).unwrap(),
                ))
            })
            .await
            .unwrap();
        let model = state.config.model().await.unwrap();
        assert!(!installed(get("emerging-threats-open").unwrap(), &model));

        // Installing IDS-only now succeeds and replaces the excluded blocklist templates with alert-only ones.
        let switched = install(&state, "emerging-threats-open-ids", Actor::cli())
            .await
            .unwrap();
        assert!(!switched.created);
        let model = state.config.model().await.unwrap();
        assert!(installed(get("emerging-threats-open-ids").unwrap(), &model));
        assert!(!installed(get("emerging-threats-open").unwrap(), &model));
        let p = &model.feed_providers["emerging-threats"];
        for f in &get("emerging-threats-open-ids")
            .unwrap()
            .provider
            .as_ref()
            .unwrap()["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["match"].as_str().unwrap())
            .collect::<Vec<_>>()
        {
            let entry = p.files.iter().find(|x| x.pattern == *f).unwrap();
            assert_eq!(
                template_drops(entry),
                (true, true),
                "{f} should have been switched to alert-only"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn partial_mode_mismatch_refuses_shared_preset() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap();
        // Keep only rules/botcc.rules active with IP drop + DNS replace so both blocklist and
        // IDS-only conflict specifically on the partial mode mismatch.
        state
            .config
            .apply_from(EntityKind::FeedProvider, Actor::cli(), Default::default(), |m| {
                let mut p = m.feed_providers["emerging-threats"].clone();
                p.exclude = p
                    .files
                    .iter()
                    .filter(|f| f.pattern != "rules/botcc.rules")
                    .map(|f| f.pattern.clone())
                    .collect();
                let botcc = p
                    .files
                    .iter_mut()
                    .find(|f| f.pattern == "rules/botcc.rules")
                    .unwrap();
                botcc.feed = Some(serde_json::json!({
                    "format": "suricata",
                    "category": "security",
                    "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "drop"}}
                }));
                Ok(Op::Update(
                    "emerging-threats".into(),
                    crate::config::feed_live::provider_body(&p).unwrap(),
                ))
            })
            .await
            .unwrap();

        let model = state.config.model().await.unwrap();
        assert!(!installed(get("emerging-threats-open").unwrap(), &model));
        assert!(!installed(get("emerging-threats-open-ids").unwrap(), &model));

        let err = install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(ref m) if m.contains("rules/botcc.rules")));
        let err = install(&state, "emerging-threats-open-ids", Actor::cli())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(ref m) if m.contains("rules/botcc.rules")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn glob_exclusion_refuses_shared_preset_naming_glob() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap();
        state
            .config
            .apply_from(EntityKind::FeedProvider, Actor::cli(), Default::default(), |m| {
                let mut p = m.feed_providers["emerging-threats"].clone();
                p.exclude = vec!["rules/*".into()];
                Ok(Op::Update(
                    "emerging-threats".into(),
                    crate::config::feed_live::provider_body(&p).unwrap(),
                ))
            })
            .await
            .unwrap();

        let model = state.config.model().await.unwrap();
        assert!(!installed(get("emerging-threats-open").unwrap(), &model));

        let err = install(&state, "emerging-threats-open-ids", Actor::cli())
            .await
            .unwrap_err();
        match err {
            CoreError::Conflict(msg) => {
                assert!(msg.contains("rules/*"), "expected glob in conflict: {msg}");
                assert!(
                    !msg.contains("different mode"),
                    "should not misreport glob exclusion as mode conflict: {msg}"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
        let after = state.config.model().await.unwrap();
        assert_eq!(after.feed_providers["emerging-threats"].exclude, vec!["rules/*"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_feed_mode_overrides_template_for_shared_preset() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap();
        let files: Vec<String> = get("emerging-threats-open").unwrap().provider.as_ref().unwrap()["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["match"].as_str().unwrap().to_string())
            .collect();
        let listing = crate::modules::download::Listing {
            files,
            whole: true,
            adds: false,
        };
        let modules = state.config.modules.clone();
        let now = state.clock.now();
        state
            .config
            .change_when(
                move |tx| {
                    let mut m =
                        crate::config::store::load_selected(tx, None, &modules).map_err(CoreError::Other)?;
                    crate::feeds::select::apply_in(tx, now, &mut m, "emerging-threats", Some(&listing))
                        .map_err(CoreError::Other)?;
                    Ok(((), true))
                },
                |_| true,
            )
            .await
            .unwrap();

        // Editing the provider template to drop DNS/IP leaves the already-created live feeds
        // blocking, so IDS-only must still see the live blocking feeds and refuse with 409.
        state
            .config
            .apply_from(EntityKind::FeedProvider, Actor::cli(), Default::default(), |m| {
                let mut p = m.feed_providers["emerging-threats"].clone();
                for f in &mut p.files {
                    f.feed = Some(serde_json::json!({
                        "format": "suricata",
                        "category": "security",
                        "modes": {"dns": {"mode": "drop"}, "ip": {"mode": "drop"}}
                    }));
                }
                Ok(Op::Update(
                    "emerging-threats".into(),
                    crate::config::feed_live::provider_body(&p).unwrap(),
                ))
            })
            .await
            .unwrap();

        let model = state.config.model().await.unwrap();
        assert!(installed(get("emerging-threats-open").unwrap(), &model));
        assert!(!installed(get("emerging-threats-open-ids").unwrap(), &model));
        let err = install(&state, "emerging-threats-open-ids", Actor::cli())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(ref m) if m.contains("different mode")));

        // Conversely, editing a live feed to alert-only makes blocklist report not-installed and
        // refuse reinstall with 409 even if the template is restored to blocking.
        let malware_id = model
            .feeds
            .values()
            .find(|fd| {
                fd.provider.as_deref() == Some("emerging-threats")
                    && fd.file.as_deref() == Some("rules/emerging-malware.rules")
            })
            .unwrap()
            .id
            .clone();
        state
            .config
            .apply_from(EntityKind::Feed, Actor::cli(), Default::default(), move |m| {
                let mut fd = m.feeds[&malware_id].clone();
                fd.modes.dns.mode = crate::config::model::Mode::Drop;
                fd.modes.ip.mode = crate::config::model::Mode::Drop;
                Ok(Op::Update(malware_id.clone(), serde_json::to_value(&fd).unwrap()))
            })
            .await
            .unwrap();
        let model = state.config.model().await.unwrap();
        assert!(!installed(get("emerging-threats-open").unwrap(), &model));
        let err = install(&state, "emerging-threats-open", Actor::cli())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Conflict(ref m) if m.contains("rules/emerging-malware.rules")));
    }

    #[test]
    fn presets_parse_and_validate() {
        let p = all();
        assert_eq!(p.len(), 10);
        let mut providers_by_preset: std::collections::BTreeMap<String, FeedProviderDef> = Default::default();
        let reg = crate::modules::download::builtin();
        let mut cats: Vec<(String, String)> = Vec::new();
        for x in p {
            // The IDS ET Open presets go in the IDS bundle; every other preset blocks.
            let bundle = if matches!(
                x.id.as_str(),
                "emerging-threats-open-alerts" | "emerging-threats-open-ids"
            ) {
                "ids-common"
            } else {
                "block-common"
            };
            assert_eq!(x.bundle.as_deref(), Some(bundle), "{}", x.id);
            let module = x.provider.as_ref().and_then(|p| p["module"].as_str());
            let on_git_host = matches!(module, Some("github" | "gitlab"));
            assert_eq!(x.account.is_some(), on_git_host, "{}", x.id);
            if let Some(b) = &x.backup {
                assert!(on_git_host && ["github", "gitlab"].contains(&b.module.as_str()));
                assert!(reg.normalize(&b.module, &b.config).is_ok(), "{}", x.id);
            }
            match (&x.provider, &x.feed) {
                (Some(pv), None) => {
                    // A provider inherits its preset's trigger (#70): never an SQS one, so an
                    // inherited trigger change never starts or stops an SQS task (decision
                    // record 0220).
                    assert!(pv.get("trigger").is_none_or(|t| t["kind"] != "sqs"), "{}", x.id);
                    let d: FeedProviderDef = serde_json::from_value(pv.clone()).unwrap();
                    assert!(!d.has_globs(), "{}", x.id);
                    let n = reg.normalize(&d.module, &d.config);
                    assert!(n.is_ok(), "{}: {n:?}", x.id);
                    let module = reg.get(&d.module).unwrap();
                    for f in &d.files {
                        assert!(
                            module.check_file(&d.config, &f.pattern, true).is_ok(),
                            "{}: {}",
                            x.id,
                            f.pattern
                        );
                        assert!(
                            crate::feeds::select::check_template(f.feed.as_ref()).is_ok(),
                            "{}",
                            x.id
                        );
                        let fmt_str = f
                            .feed
                            .as_ref()
                            .and_then(|t| t.get("format"))
                            .and_then(Value::as_str)
                            .unwrap();
                        let fmt: crate::config::model::FeedFormat =
                            serde_json::from_value(serde_json::json!(fmt_str)).unwrap();
                        assert!(
                            module.formats().contains(&fmt),
                            "{}: {} format {:?} not allowed by {}",
                            x.id,
                            f.pattern,
                            fmt,
                            d.module
                        );
                        let cat = f.feed.as_ref().unwrap()["category"].as_str().unwrap().to_string();
                        cats.push((format!("{}:{}", x.id, f.pattern), cat));
                        // Each preset feed has a readable name: its files entry's, or (a provider
                        // of one fixed file) its provider's.
                        let name = match module.fixed_file() {
                            Some(_) => Some(d.name.as_str()),
                            None => f.feed.as_ref().and_then(|t| t["name"].as_str()),
                        };
                        assert!(
                            name.is_some_and(|n| !n.trim().is_empty() && n != f.pattern && n != d.id),
                            "{}: {}",
                            x.id,
                            f.pattern
                        );
                    }
                    assert!(x.file.is_none());
                    providers_by_preset.insert(x.id.clone(), d);
                }
                (None, Some(fv)) => {
                    let f: FeedDef = serde_json::from_value(fv.clone()).unwrap();
                    assert!(f.is_manual() && x.file.is_some(), "{}", x.id);
                    cats.push((f.id.clone(), f.category.as_str().into()));
                }
                _ => panic!("{}: a provider or a manual feed", x.id),
            }
        }
        for (k, cat) in [
            ("hagezi:adblock/tif.txt", "security"),
            ("alphamountain-threat-1000:community-threat-1000", "security"),
            ("firehol-level1:response", "security"),
            ("emerging-threats-open:rules/emerging-malware.rules", "security"),
            ("emerging-threats-open:rules/botcc.rules", "security"),
            ("emerging-threats-open:rules/compromised-ips.txt", "security"),
            ("emerging-threats-open-alerts:rules/ciarmy.rules", "security"),
            (
                "emerging-threats-open-alerts:rules/emerging-info.rules",
                "security",
            ),
            (
                "emerging-threats-open-alerts:rules/emerging-dns.rules",
                "security",
            ),
            (
                "emerging-threats-open-alerts:rules/emerging-adware_pup.rules",
                "security",
            ),
            (
                "emerging-threats-open-alerts:rules/emerging-worm.rules",
                "security",
            ),
            // These set flowbits that rules of other selected files check (#515).
            (
                "emerging-threats-open-alerts:rules/emerging-chat.rules",
                "security",
            ),
            (
                "emerging-threats-open-alerts:rules/emerging-exploit.rules",
                "security",
            ),
            (
                "emerging-threats-open-alerts:rules/emerging-web_specific_apps.rules",
                "security",
            ),
            (
                "emerging-threats-open-ids:rules/emerging-malware.rules",
                "security",
            ),
            ("emerging-threats-open-ids:rules/emerging-info.rules", "security"),
            ("private-ipv4", "security"),
            ("private-ipv6", "security"),
            ("adguard-dns-filter:Filters/filter.txt", "privacy"),
            ("hagezi:adblock/ultimate.txt", "mixed"),
            ("oisd-big:abp_big.txt", "mixed"),
        ] {
            assert!(cats.contains(&(k.to_string(), cat.to_string())), "{k} {cat}");
        }
        // All three ET Open presets share one provider id, module, Suricata version and trigger.
        let et_block = &providers_by_preset["emerging-threats-open"];
        let et_alerts = &providers_by_preset["emerging-threats-open-alerts"];
        let et_ids = &providers_by_preset["emerging-threats-open-ids"];
        assert_eq!(et_block.id, "emerging-threats");
        assert_eq!(et_alerts.id, "emerging-threats");
        assert_eq!(et_ids.id, "emerging-threats");
        assert_eq!(et_block.module, "emerging_threats");
        assert_eq!(et_alerts.module, "emerging_threats");
        assert_eq!(et_ids.module, "emerging_threats");
        assert_eq!(et_block.config["suricata_version"], "8.0.7");
        assert_eq!(et_block.config, et_alerts.config);
        assert_eq!(et_block.config, et_ids.config);
        assert_eq!(et_block.trigger, et_alerts.trigger);
        assert_eq!(et_block.trigger, et_ids.trigger);
        assert_eq!(et_block.files.len(), 12);
        assert_eq!(et_alerts.files.len(), 42);
        assert_eq!(et_ids.files.len(), 53);
        assert!(et_block.files.iter().all(|f| template_drops(f) == (false, false)));
        assert!(et_alerts.files.iter().all(|f| template_drops(f) == (true, true)));
        assert!(et_ids.files.iter().all(|f| template_drops(f) == (true, true)));
        // Blocklist and alerts presets have disjoint file sets so they merge onto one provider.
        for f in &et_block.files {
            assert!(
                !et_alerts.files.iter().any(|a| a.pattern == f.pattern),
                "unexpected overlap: {}",
                f.pattern
            );
        }
        assert!(
            get("private-ipv4")
                .unwrap()
                .file
                .as_deref()
                .unwrap()
                .contains("100.64.0.0/10")
        );
        let private_ipv6 = get("private-ipv6").unwrap().file.as_deref().unwrap();
        for net in ["::/128", "::1/128", "fc00::/7", "fe80::/10"] {
            assert!(private_ipv6.lines().any(|l| l == net), "{net}");
        }
    }

    use super::super::discovery::tests::{config_revision, hold_writer, wait_pending};

    async fn headless_state() -> (tempfile::TempDir, crate::run::Headless) {
        let dir = tempfile::tempdir().unwrap();
        crate::instance::init(&crate::instance::InitOptions {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let headless = crate::run::open_headless(
            dir.path(),
            tokio_util::sync::CancellationToken::new(),
            crate::run::StartOptions::default(),
        )
        .await
        .unwrap();
        for preset_id in ["private-ipv4", "private-ipv6"] {
            let fv = get(preset_id).unwrap().feed.clone().unwrap();
            headless
                .config
                .apply(EntityKind::Feed, Op::Create(fv), Actor::cli(), None)
                .await
                .unwrap();
        }
        headless
            .config
            .apply(
                EntityKind::Feed,
                Op::Create(serde_json::json!({
                    "id": "other-feed",
                    "name": "Other",
                    "category": "security",
                    "format": "plain"
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        (dir, headless)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_feeds_preserves_concurrent_bundle_edits() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let mut edited = state.config.model().await.unwrap().bundles["block-common"].clone();
        edited.name = "Edited by operator".into();
        edited.description = "Concurrent edit".into();
        edited.feeds.push(BundleFeed {
            feed: "other-feed".into(),
            rule_types: None,
            tier: None,
        });
        let edited_body = serde_json::to_value(&edited).unwrap();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let op_edit = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Update("block-common".into(), edited_body),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let preset_add = tokio::spawn(async move {
            let p = get("private-ipv4").unwrap();
            bundle_feeds(
                &s2,
                p,
                Installed {
                    feeds: vec!["private-ipv4".into()],
                    ..Default::default()
                },
                Actor::ui(None),
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        op_edit.await.unwrap().unwrap();
        let installed = preset_add.await.unwrap().unwrap();

        assert!(installed.bundle_added);
        let bundle = state.config.model().await.unwrap().bundles["block-common"].clone();
        assert_eq!(bundle.name, "Edited by operator");
        assert_eq!(bundle.description, "Concurrent edit");
        let feed_ids: Vec<&str> = bundle.feeds.iter().map(|f| f.feed.as_str()).collect();
        assert_eq!(
            feed_ids,
            vec!["manual-block", "picket--block", "other-feed", "private-ipv4"]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_feeds_skips_write_when_feed_already_added_concurrently() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let mut edited = state.config.model().await.unwrap().bundles["block-common"].clone();
        edited.name = "Operator added preset feed".into();
        edited.feeds.push(BundleFeed {
            feed: "private-ipv4".into(),
            rule_types: None,
            tier: None,
        });
        let edited_body = serde_json::to_value(&edited).unwrap();
        let rev_before = config_revision(&state).await;

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let op_edit = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Update("block-common".into(), edited_body),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let preset_add = tokio::spawn(async move {
            let p = get("private-ipv4").unwrap();
            bundle_feeds(
                &s2,
                p,
                Installed {
                    feeds: vec!["private-ipv4".into()],
                    ..Default::default()
                },
                Actor::ui(None),
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        op_edit.await.unwrap().unwrap();
        let installed = preset_add.await.unwrap().unwrap();

        assert!(!installed.bundle_added);
        assert_eq!(
            config_revision(&state).await,
            rev_before + 1,
            "only the operator edit should write a new configuration revision"
        );
        let bundle = state.config.model().await.unwrap().bundles["block-common"].clone();
        assert_eq!(bundle.name, "Operator added preset feed");
        let feed_ids: Vec<&str> = bundle.feeds.iter().map(|f| f.feed.as_str()).collect();
        assert_eq!(feed_ids, vec!["manual-block", "picket--block", "private-ipv4"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_feeds_preserves_concurrent_manual_preset_installs() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let v4 = tokio::spawn(async move {
            bundle_feeds(
                &s1,
                get("private-ipv4").unwrap(),
                Installed {
                    feeds: vec!["private-ipv4".into()],
                    ..Default::default()
                },
                Actor::ui(None),
            )
            .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let v6 = tokio::spawn(async move {
            bundle_feeds(
                &s2,
                get("private-ipv6").unwrap(),
                Installed {
                    feeds: vec!["private-ipv6".into()],
                    ..Default::default()
                },
                Actor::ui(None),
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        let r4 = v4.await.unwrap().unwrap();
        let r6 = v6.await.unwrap().unwrap();

        assert!(r4.bundle_added);
        assert!(r6.bundle_added);
        let bundle = state.config.model().await.unwrap().bundles["block-common"].clone();
        let feed_ids: Vec<&str> = bundle.feeds.iter().map(|f| f.feed.as_str()).collect();
        assert_eq!(
            feed_ids,
            vec!["manual-block", "picket--block", "private-ipv4", "private-ipv6"]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_feeds_is_noop_when_bundle_deleted_concurrently() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        state
            .config
            .apply(
                EntityKind::Bundle,
                Op::Create(serde_json::json!({
                    "id": "temp-block",
                    "name": "Temp",
                    "purpose": "block",
                    "feeds": []
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let delete = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Delete("temp-block".into()),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let preset_add = tokio::spawn(async move {
            let mut p = get("private-ipv4").unwrap().clone();
            p.bundle = Some("temp-block".into());
            bundle_feeds(
                &s2,
                &p,
                Installed {
                    feeds: vec!["private-ipv4".into()],
                    ..Default::default()
                },
                Actor::ui(None),
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        delete.await.unwrap().unwrap();
        let installed = preset_add.await.unwrap().unwrap();

        assert!(!installed.bundle_added);
        assert!(
            !state
                .config
                .model()
                .await
                .unwrap()
                .bundles
                .contains_key("temp-block")
        );
    }
}
