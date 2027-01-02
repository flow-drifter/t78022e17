//! Export and import of a feed's entries (feeds.md §4 "Export and import", api.md §7).
//!
//! - **Export** (`GET feeds/{id}/export`): a JSON file named after the feed, with the feed's settings (for a
//!   `misp-warninglist` feed, its list's `type` as `misp_type`), then each open entry as stored
//!   (`raw`, rule type, match kind, `first_seen_at`, `last_seen_at`), `entries` last, in order of
//!   `first_seen_at` and then `line_no`, but the `$dnsrewrite` rules among them in the feed's order. **Export as file** (`?as=file`): the entries as a file
//!   in the feed's format: a line format with comment lines naming the feed and its settings,
//!   a `picket-first-seen` directive before each run of entries that share a date and
//!   `picket-first-seen: none` at the end; a `misp-warninglist` feed as a MISP list with a
//!   `picket_first_seen` map and a `picket_feed` object. Both are streamed from a dedicated
//!   read connection, never held in RAM. A line like `@@||host/`, which gives a DNS rule and a
//!   browser rule but between `!#if` and `!#endif` only the first, is marked `conditional` in the
//!   first and stands between them in the second when the feed doesn't have the browser rule.
//!   A file has such a line once. A Suricata feed's entries and original signatures are listed
//!   apart where they differ, each marked for what it gives ([`Gives`]): a rule with several addresses
//!   is one short line per address and the rule as written, and a signature whose rules the feed lost
//!   doesn't bring them back.
//! - **Import** takes a JSON export (`Content-Type: application/json`, first key
//!   `picket_feed_export`) or a file as it is (`text/plain` or `application/octet-stream`: a file
//!   export, a MISP list or MISP export, or a plain list; read as a manual save reads its body,
//!   [`manual::stage_text`]), into a new manual feed, an existing manual feed (replacing or
//!   merging its file), or a provider feed (merging: an import run,
//!   [`super::ingest::Work::Import`]). The media type alone says which: a MISP list is JSON text
//!   but a file, and a JSON body that isn't an export is `422`; any other type is `415`.
//!   Whatever comes in is written as one file in the target's format: a manual feed saves it
//!   like any save; a provider feed's import run keeps it as its blob. The body is spooled first
//!   (like a manual save) and parsed as it is read; the file it makes must fit the download size
//!   cap, and so must a file body, sent or decompressed; a JSON export may be 32 times the cap
//!   after decompression ([`BODY_FACTOR`]: its entries carry their rule type, match kind and
//!   dates, several times their line), else `413`. Another format, `format_options` or MISP list
//!   `type`, or `replace` on a provider feed, is `422`; a taken id `409`; a stale `base_version`
//!   `409`. A new feed's settings come
//!   from the export; the query's `format`, `domains_as`, `bare_ips`, `literal_punycode`, `all_as_dns`, `important_all_as_dns`, `category`, `safety_check_against` and `rule_policy`
//!   switches are the admin's picks for a plain list file or a bare MISP list, and one that
//!   differs from what an export declares is `422` naming the field ([`QuerySettings`]). A
//!   manual target's reply carries the file's `saved_at`. A provider feed holds at most
//!   [`MAX_WAITING_IMPORTS_PER_FEED`] accepted import waiting for its run, and waiting imports
//!   at most [`MAX_WAITING_IMPORT_CAPS`] download caps of blobs in all (README §2 Bounded): an
//!   import past either is `503`. Nothing changes on a refusal.

use std::borrow::Cow;
use std::hash::BuildHasher;
use std::io::{BufRead, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::body::{self, BodyError, ExportEntry};
use super::manual::{self, SaveError};
use crate::config::model::{
    BareIps, Category, DomainsAs, FeedDef, FeedFormat, FormatOptions, Mode, ModeSpec, Modes, PolicyOption,
    RulePolicy,
};
use crate::config::{Actor, EntityKind, Op};
use crate::modules::download::ctx::{SyncStageWriter, stage_sync_in};
use crate::state::SharedState;
use crate::store::feed::{FeedView, Registry};
use crate::store::record::{Rec, has_conditions};
use crate::store::sort::{Spool, SpoolWriter, temp_name};
use crate::web::download::BodyWriter;
use picket_rules::formats::{DEFAULT_MAX_LINE_LEN, Gives, ReadLine, read_bounded_line};
use picket_rules::{Rule, RuleType};

/// A JSON export may be this many times the download size cap after decompression (api.md §7):
/// each entry carries its rule type, match kind and dates beside its line, and lines are JSON
/// strings. A file body has the cap itself.
pub const BODY_FACTOR: u64 = 32;

/// What an import body is, by its media type (api.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportBody {
    /// `application/json`: a feed export ([`body::parse_export`]).
    Export,
    /// `text/plain` or `application/octet-stream`: a file as it is ([`manual::stage_text`]).
    File,
}
/// The longest `raw` line an import reads.
pub const MAX_LINE: usize = 64 * 1024;

/// The settings an export carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExportSettings {
    pub id: String,
    pub name: String,
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub format: FeedFormat,
    pub format_options: FormatOptions,
    pub rule_policy: RulePolicy,
    /// How the feed keeps each rule type; `drop` only for one it has no entry of. A new feed made
    /// from the export drops those types too, so that a line which gives two rules doesn't bring one
    /// back.
    pub modes: Modes,
    pub category: Category,
    /// A `misp-warninglist` feed's list `type`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub misp_type: Option<String>,
    /// True when the exported feed's active entries span more than one format or effective
    /// `domains_as` setting from incremental imports before a full source update reconciled them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mixed_format_settings: bool,
    /// How many browser rules the export leaves out, because an import of their lines would also
    /// bring back a DNS or IP rule that the feed doesn't have any more.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_out: Option<u64>,
}

impl ExportSettings {
    /// The feed's settings, with the format its accepted entries were read in (#185): `run` is
    /// the run behind them ([`super::store::accepted_run_at`]). After a `format` or
    /// `format_options` edit and before the run that re-reads the feed in it is applied, the
    /// entries are still the previous format's lines, and an export says so; a `misp-warninglist`
    /// run's list `type` likewise. `open` counts the entries of each rule type, and `signatures` is
    /// whether the feed has original Suricata signatures: after an edit that drops a type, they stay
    /// until the feed is read again. The rule policy is the run's too, and [`keep_covering`]
    /// adds the options that cover a rule from an earlier one.
    fn of(
        def: &FeedDef,
        run: Option<&super::store::RunRow>,
        open: &crate::store::feed::PerType<u64>,
        signatures: bool,
    ) -> Self {
        use crate::store::feed::type_index;
        let has_open = open.iter().any(|&n| n > 0);
        let params = run.and_then(|r| r.params.as_ref());
        let (format, mut format_options) = match params {
            Some(p) if p.format_changed(&super::types::IngestParams::of(def)) => (p.format, p.format_options),
            _ => (def.format, def.format_options),
        };
        // Compatible mode can read entries accepted by either hostname policy.
        if has_open && params.is_some_and(|p| p.mixed_hostname_policies) {
            format_options.strict_hostnames = false;
        }
        let mixed_format_settings = has_open && params.is_some_and(|p| p.mixed_format_settings);
        let misp_type = (format == FeedFormat::MispWarninglist)
            .then(|| {
                run.and_then(|r| r.parse.as_ref())
                    .and_then(|p| p.misp_type.clone())
            })
            .flatten();
        let mut modes = params.map_or(&def.modes, |p| &p.modes).clone();
        for (spec, has) in [
            (&mut modes.dns, open[type_index(RuleType::Dns)] > 0),
            (&mut modes.ip, open[type_index(RuleType::Ip)] > 0),
            (&mut modes.browser, open[type_index(RuleType::Browser)] > 0),
            (&mut modes.suricata, signatures),
        ] {
            if has && spec.mode == Mode::Drop {
                spec.mode = Mode::Replace;
            }
        }
        Self {
            id: def.id.clone(),
            name: def.name.clone(),
            provider: def.provider.clone(),
            file: def.file.clone(),
            format,
            format_options,
            rule_policy: params
                .map_or(&def.rule_policy, |p| &p.rule_policy)
                .resolved(def.is_manual()),
            modes,
            category: def.category,
            misp_type,
            mixed_format_settings,
            left_out: None,
        }
    }

    /// The rule types stated as dropped that a line may bring back beside its browser rule. Never
    /// `browser`: a line left out for its browser rule would take a DNS block with it.
    fn dropped(&self) -> Vec<RuleType> {
        [(RuleType::Dns, &self.modes.dns), (RuleType::Ip, &self.modes.ip)]
            .into_iter()
            .filter(|(_, spec)| spec.mode == Mode::Drop)
            .map(|(t, _)| t)
            .collect()
    }
}

/// Sets each option of `policy` that covers the listed entry `r` to `keep`. After an edit to `drop`,
/// such an entry stays until the feed is read again, and a feed made from the export would drop it.
fn keep_covering(policy: &mut RulePolicy, r: &Rec) {
    use picket_rules::policy::PolicyOption as Covering;
    let keep = Some(PolicyOption::Keep);
    if [policy.redirects, policy.client_rules, policy.browser_changes] == [keep; 3] {
        return;
    }
    // No option covers a DNS or IP rule without a condition or an answer: most entries need no parse.
    if r.rule_type != RuleType::Browser && !has_conditions(&r.value_json) {
        return;
    }
    let Some((_, rule)) = crate::compiler::source::stored_rule(
        r.rule_type.as_str(),
        r.kind.as_str(),
        &r.key,
        i64::from(r.flags),
        &r.value_json,
    ) else {
        return;
    };
    for option in picket_rules::policy::covering(&rule) {
        match option {
            Covering::Redirects => policy.redirects = keep,
            Covering::ClientRules => policy.client_rules = keep,
            Covering::BrowserChanges => policy.browser_changes = keep,
        }
    }
}

fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

/// The comment marker of a line format's directives and header (`#` for hosts and Suricata).
pub fn comment(format: FeedFormat) -> &'static str {
    match format {
        FeedFormat::Hosts | FeedFormat::Suricata => "#",
        _ => "!",
    }
}

/// What opens or closes a `!#if` block of an `adblock` file before a line, given whether one is
/// `open` and whether the line is `conditional`. The feed's own condition isn't known any more; a
/// blocker that reads the file takes this one as false.
fn condition(open: &mut bool, conditional: bool) -> &'static str {
    match (std::mem::replace(open, conditional), conditional) {
        (false, true) => "!#if picket_unknown_condition\n",
        (true, false) => "!#endif\n",
        _ => "",
    }
}

/// The rules `line` of an `adblock` file gives, between `!#if` and `!#endif` when `conditional`.
fn rules_of(line: &str, read: picket_rules::formats::ReadOptions, conditional: bool) -> Vec<Rule> {
    use picket_rules::classify::{Item, Line};
    let format = picket_rules::formats::Format::Adblock;
    match picket_rules::formats::parse_line_with(format, read, line, conditional) {
        Line::Items(items) => items
            .into_iter()
            .filter_map(|i| match i {
                Item::Rule(r) => Some(r),
                _ => None,
            })
            .collect(),
        Line::Skipped => Vec::new(),
    }
}

/// True when `line` of an `adblock` file gives a browser rule and another one, of which only the
/// browser rule goes between `!#if` and `!#endif`. A `$all` line loses both there.
fn condition_drops_browser_rule(line: &str, read: picket_rules::formats::ReadOptions) -> bool {
    let browser = |r: &Rule| r.rule_type == RuleType::Browser;
    rules_of(line, read, false).iter().any(browser) && !rules_of(line, read, true).iter().all(browser)
}

/// `file`, an `adblock` file, without the lines that give a rule `unwanted` names, and how many
/// those are. A line's browser rule goes with it: Adblock syntax can't keep that one alone. A line
/// too long for a feed to read gives none, and is copied in pieces.
fn without_rules(
    file: &std::path::Path,
    read: picket_rules::formats::ReadOptions,
    unwanted: &dyn Fn(&Rule) -> bool,
    mut out: SyncStageWriter,
    max: u64,
) -> Result<(crate::modules::download::StagedFile, u64), SaveError> {
    let mut r = std::io::BufReader::new(std::fs::File::open(file).map_err(anyhow::Error::from)?);
    let (mut line, mut left_out, mut if_depth) = (Vec::new(), 0u64, 0u32);
    // In a line that is too long, after its first piece.
    let mut in_long = false;
    loop {
        line.clear();
        let mut piece = (&mut r).take(DEFAULT_MAX_LINE_LEN as u64 + 1);
        if piece.read_until(b'\n', &mut line).map_err(anyhow::Error::from)? == 0 {
            break;
        }
        let ends = line.ends_with(b"\n");
        if in_long || !ends && line.len() > DEFAULT_MAX_LINE_LEN {
            in_long = !ends;
            out.write(&line)
                .map_err(|e| manual::body_err(BodyError::write(e), max))?;
            continue;
        }
        // As the parser trims a line.
        let text = std::str::from_utf8(&line)
            .unwrap_or("")
            .trim_start_matches('\u{feff}')
            .trim();
        if let Some(d) = text.strip_prefix('!').map(str::trim_start) {
            if d.starts_with("#if") {
                if_depth = if_depth.saturating_add(1);
            } else if d.starts_with("#endif") {
                if_depth = if_depth.saturating_sub(1);
            }
        }
        if rules_of(text, read, if_depth > 0).iter().any(unwanted) {
            left_out = left_out.saturating_add(1);
            continue;
        }
        out.write(&line)
            .map_err(|e| manual::body_err(BodyError::write(e), max))?;
    }
    Ok((out.finish().map_err(anyhow::Error::from)?, left_out))
}

/// Takes an entry of an export, whether its line is conditional, and whether it is the first entry
/// of its line.
type OnLine<'a> = &'a mut dyn FnMut(super::browse::Line, bool, bool) -> Result<(), ()>;
/// Takes an original signature of an export.
type OnOriginal<'a> = &'a mut dyn FnMut(&Original) -> Result<(), ()>;

/// An original signature as an export lists it.
#[derive(Serialize, Deserialize)]
struct Original {
    gid: u32,
    sid: u32,
    /// The rule, after a `# ` when it is disabled: a line that an import reads as disabled again.
    raw: String,
    first_seen_at: String,
    last_seen_at: String,
}

/// The original signatures of a feed at an export's start, their texts in a spool under `staging/`.
struct Originals {
    texts: Option<Spool>,
    /// Those no line gave so far, by `(gid, sid)`: the hash of the text and first-seen time, since a
    /// feed can have millions.
    left: std::collections::HashMap<(u32, u32), u64>,
    hasher: std::hash::RandomState,
}

impl Originals {
    fn read(reg: &Registry, c: &rusqlite::Connection, feed: &str) -> anyhow::Result<Originals> {
        let mut st = c.prepare(
            "SELECT gid, sid, iif(disabled, '# ', '') || raw, first_seen_at, last_seen_at
             FROM feed_suricata_signatures
             WHERE feed_id = ?1 ORDER BY first_seen_at ASC, gid ASC, sid ASC",
        )?;
        let mut rows = st.query([feed])?;
        let mut texts = None;
        let mut left = std::collections::HashMap::new();
        let hasher = std::hash::RandomState::new();
        while let Some(r) = rows.next()? {
            let o = Original {
                gid: r.get(0)?,
                sid: r.get(1)?,
                raw: r.get(2)?,
                first_seen_at: r.get(3)?,
                last_seen_at: r.get(4)?,
            };
            left.insert((o.gid, o.sid), hasher.hash_one((&o.raw, &o.first_seen_at)));
            let out = match &mut texts {
                Some(out) => out,
                None => texts.insert(SpoolWriter::create(
                    reg.fs(),
                    reg.staging().join(temp_name("signatures")),
                    true,
                )?),
            };
            out.push(&serde_json::to_vec(&o)?)?;
        }
        Ok(Originals {
            texts: texts.map(SpoolWriter::finish).transpose()?,
            left,
            hasher,
        })
    }

    /// What `line`, first seen at `first_seen_at`, gives beside its rules: true for the first line
    /// that is a signature as the feed has it.
    fn take(&mut self, line: &str, first_seen_at: &str) -> bool {
        let Some(sig) = picket_rules::suricata::parse_original_signature(line) else {
            return false;
        };
        let key = (sig.gid, sig.sid);
        let same = self.left.get(&key) == Some(&self.hasher.hash_one((&sig.raw, first_seen_at)));
        if same {
            self.left.remove(&key);
        }
        same
    }

    /// The signatures no line gave.
    fn rest(&self, f: OnOriginal<'_>) -> Result<(), ()> {
        let Some(texts) = &self.texts else { return Ok(()) };
        let mut texts = texts.reader().map_err(|_| ())?;
        while let Some(o) = texts.pull().map_err(|_| ())? {
            let o: Original = serde_json::from_slice(o).map_err(|_| ())?;
            if self.left.contains_key(&(o.gid, o.sid)) {
                f(&o)?;
            }
        }
        Ok(())
    }
}

/// What an export reads of a feed, all from one publication of its store.
struct Accepted {
    view: Option<Arc<FeedView>>,
    run: Option<super::store::RunRow>,
    originals: Originals,
}

/// Tries to read one publication, 10 ms apart: a view is swapped right after its commit.
const SNAPSHOT_TRIES: u32 = 500;

fn accepted(reg: &Registry, c: &rusqlite::Connection, feed: &str) -> anyhow::Result<Accepted> {
    for _ in 0..SNAPSHOT_TRIES {
        let tx = c.unchecked_transaction()?;
        let view = super::browse::accepted(reg, &tx, feed)?;
        let row = crate::store::control::live_store(&tx, feed)?;
        let stored = row.map(|r| (r.dir, r.head_run));
        let behind = match &view {
            Some(v) => stored != Some((v.dir, v.head_run)),
            // A first run's commit, or a purge that waits.
            None => stored.is_some_and(|(_, head)| head != 0) && !super::store::purge_pending(&tx, feed)?,
        };
        if behind {
            drop(tx);
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let run = match &view {
            Some(v) => super::store::accepted_run_at(&tx, feed, v.head_run)?,
            None => None,
        };
        let originals = Originals::read(reg, &tx, feed)?;
        return Ok(Accepted { view, run, originals });
    }
    anyhow::bail!("the store of feed {feed} is behind its database")
}

/// What an export sends: its content type, file name and body.
pub struct Export {
    pub content_type: &'static str,
    pub filename: String,
    pub body: axum::body::Body,
}

/// Streams chunks a blocking writer produces.
struct Chunks {
    body: BodyWriter,
    idle: std::time::Duration,
    buf: Vec<u8>,
}

impl Chunks {
    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 64 * 1024 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.body
            .send_blocking(std::mem::take(&mut self.buf), self.idle)
            .map_err(|_| ())
    }
}

/// `GET feeds/{id}/export` (`as_file`: `?as=file`).
pub async fn export(
    state: &SharedState,
    def: &FeedDef,
    as_file: bool,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> anyhow::Result<Export> {
    let def = def.clone();
    let conn = state.db.stream_reader()?;
    let reg = state.entries.registry().clone();
    let (writer, body) = crate::web::download::body(8);
    let idle = state.recovery.stream_idle();
    let (head_tx, head_rx) = tokio::sync::oneshot::channel::<(&'static str, String)>();
    let feed = def.id.clone();
    let now = state.clock.now_ts();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut out = Chunks {
            body: writer,
            idle,
            buf: Vec::new(),
        };
        let r = (|| -> Result<(), ()> {
            // The entries, their dates and the signatures come from one publication of the feed's
            // store, and the settings are those of the run behind it, so an ingest meanwhile
            // can't mix two versions: an export is always one list. The response's type follows
            // the format read there.
            let Accepted {
                view,
                run,
                mut originals,
            } = accepted(&reg, &conn, &feed).map_err(|e| {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read a feed for its export");
            })?;
            let open = view.as_ref().map(|v| v.open).unwrap_or_default();
            let signatures = originals.texts.is_some();
            let mut settings = ExportSettings::of(&def, run.as_ref(), &open, signatures);
            let format = settings.format;
            let head = match (as_file, format) {
                (true, f) if f != FeedFormat::MispWarninglist => {
                    ("text/plain; charset=utf-8", file_name(&def.name, &feed, "txt"))
                }
                _ => ("application/json", file_name(&def.name, &feed, "json")),
            };
            head_tx.send(head).map_err(|_| ())?;
            // The accepted version's entries (#185) in (first seen, line, id) order.
            // A browser rule's line may also give a DNS or IP rule that the feed lost, or never took
            // (its half of the line is kept otherwise). An import would bring that one back, unless
            // the new feed drops its type, and such an exception lets a name through for every device.
            let read = settings.format_options.read(false);
            let dropped = settings.dropped();
            // Otherwise it stands with the entries of that rule from the same line, which may have been
            // read first where a condition dropped the browser rule.
            let place_of = |v: &FeedView, r: &Rec| {
                let mut place = (r.line_no.unwrap_or(0), r.id);
                if format != FeedFormat::Adblock || r.rule_type != RuleType::Browser {
                    return Ok(Some(place));
                }
                for rule in rules_of(&r.raw, read, false) {
                    if rule.rule_type == RuleType::Browser {
                        continue;
                    }
                    match super::browse::entry_of(v, &rule)? {
                        Some(e) if (&e.raw, e.first_seen_us()) == (&r.raw, r.first_seen_us()) => {
                            place = (e.line_no.unwrap_or(0), e.id);
                        }
                        None if !dropped.contains(&rule.rule_type) => return Ok(None),
                        _ => {}
                    }
                }
                Ok(Some(place))
            };
            let policy = std::cell::RefCell::new(settings.rule_policy.clone());
            let list = |v: &FeedView, r: &Rec| {
                place_of(v, r).inspect(|place| {
                    if place.is_some() {
                        keep_covering(&mut policy.borrow_mut(), r);
                    }
                })
            };
            let listed = match &view {
                Some(v) => Some(super::browse::Exported::read(&reg, v, &|r| list(v, r)).map_err(|e| {
                    let e = super::browse::failed(&reg, v, e);
                    tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read a feed for its export");
                })?),
                None => None,
            };
            settings.rule_policy = policy.into_inner();
            settings.left_out = listed.as_ref().map(|l| l.left_out).filter(|&n| n > 0);
            let rules_format = super::types::to_rules_format(format);
            // `f` takes each entry. A line is conditional when read by itself it would also give a
            // browser rule, which the feed doesn't have with it and a condition drops.
            let each = |f: OnLine<'_>| -> Result<(), ()> {
                let Some(listed) = &listed else { return Ok(()) };
                let mut lines = listed.lines().map_err(|_| ())?;
                let mut lines = std::iter::from_fn(|| lines.pull().transpose()).peekable();
                while let Some(line) = lines.next() {
                    // The entries of one line are listed one after the other.
                    let mut of_line = vec![line.map_err(|_| ())?];
                    while let Some(more) = lines.next_if(|n| {
                        n.as_ref().is_ok_and(|n| {
                            of_line
                                .first()
                                .is_some_and(|l| (&l.raw, l.first_seen) == (&n.raw, n.first_seen))
                        })
                    }) {
                        of_line.push(more.map_err(|_| ())?);
                    }
                    let conditional = format == FeedFormat::Adblock
                        && of_line.iter().all(|l| l.rule_type != RuleType::Browser)
                        && of_line
                            .first()
                            .is_some_and(|l| condition_drops_browser_rule(&l.raw, read));
                    for (i, mut line) in of_line.into_iter().enumerate() {
                        // The file may become a manual feed, which reads some rows differently.
                        if !def.is_manual()
                            && matches!(format, FeedFormat::Adblock | FeedFormat::Hosts)
                            && let Cow::Owned(row) =
                                picket_rules::classify::portable_line(rules_format, &line.raw)
                        {
                            line.raw = row;
                        }
                        // The parser drops a byte-order mark at the start of a line, where this one
                        // wasn't: kept away from there, the line reads as it did.
                        if format != FeedFormat::MispWarninglist && line.raw.starts_with('\u{feff}') {
                            line.raw.insert(0, ' ');
                        }
                        f(line, conditional, i == 0)?;
                    }
                }
                Ok(())
            };
            let ts_us = crate::entries::seg::ts_us;
            if !as_file {
                // `picket_feed_export` first and `entries` last, in this order.
                let h = format!(
                    "{{\"picket_feed_export\":1,\"exported_at\":{},\"feed\":{},\"entries\":[",
                    super::misp::quote(&now),
                    serde_json::to_string(&settings).map_err(|_| ())?
                );
                out.put(h.as_bytes())?;
                let mut first = true;
                each(&mut |l, conditional, _| {
                    let fs = ts_us(l.first_seen);
                    let signature = format == FeedFormat::Suricata && originals.take(&l.raw, &fs);
                    let mut e = json!({
                        "raw": l.raw,
                        "rule_type": l.rule_type.as_str(),
                        "kind": l.kind.as_str(),
                        "first_seen_at": fs,
                        "last_seen_at": ts_us(l.last_seen),
                    });
                    if conditional && let Some(e) = e.as_object_mut() {
                        e.insert("conditional".into(), Value::Bool(true));
                    }
                    if signature && let Some(e) = e.as_object_mut() {
                        e.insert("signature".into(), Value::Bool(true));
                    }
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    out.put(e.to_string().as_bytes())
                })?;
                if format == FeedFormat::Suricata {
                    originals.rest(&mut |o| {
                        let e = json!({
                            "raw": o.raw,
                            "rule_type": "suricata",
                            "kind": "suricata",
                            "first_seen_at": o.first_seen_at,
                            "last_seen_at": o.last_seen_at,
                        });
                        if !first {
                            out.put(b",")?;
                        }
                        first = false;
                        out.put(e.to_string().as_bytes())
                    })?;
                }
                out.put(b"]}")?;
            } else if format == FeedFormat::MispWarninglist {
                let picket_feed = serde_json::to_string(&settings).map_err(|_| ())?;
                let head = format!(
                    "{{\"name\":{},\"type\":{},\"picket_feed\":{picket_feed},\"list\":[",
                    super::misp::quote(&settings.name),
                    super::misp::quote(settings.misp_type.as_deref().unwrap_or("hostname"))
                );
                out.put(head.as_bytes())?;
                let mut first = true;
                each(&mut |l, _, _| {
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    out.put(super::misp::quote(&l.raw).as_bytes())
                })?;
                out.put(b"],\"picket_first_seen\":{")?;
                first = true;
                each(&mut |l, _, _| {
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    let fs = ts_us(l.first_seen);
                    out.put(format!("{}:{}", super::misp::quote(&l.raw), super::misp::quote(&fs)).as_bytes())
                })?;
                out.put(b"}}")?;
            } else {
                let c = comment(format);
                let header = header_lines(c, &settings, &now);
                out.put(header.as_bytes())?;
                let mut current: Option<String> = None;
                let mut in_condition = false;
                let mut marked = Gives::Both;
                each(&mut |l, conditional, first| {
                    // A line stands once, whatever it gives.
                    if !first {
                        return Ok(());
                    }
                    let fs = ts_us(l.first_seen);
                    if format == FeedFormat::Suricata {
                        let gives = match originals.take(&l.raw, &fs) {
                            true => Gives::Both,
                            false => Gives::Rules,
                        };
                        out.put(gives.mark(&mut marked).as_bytes())?;
                    }
                    if current.as_deref() != Some(fs.as_str()) {
                        out.put(format!("{c} picket-first-seen: {fs}\n").as_bytes())?;
                        current = Some(fs);
                    }
                    out.put(condition(&mut in_condition, conditional).as_bytes())?;
                    out.put(l.raw.as_bytes())?;
                    out.put(b"\n")
                })?;
                if format == FeedFormat::Suricata {
                    originals.rest(&mut |o| {
                        out.put(Gives::Signature.mark(&mut marked).as_bytes())?;
                        if current.as_ref() != Some(&o.first_seen_at) {
                            out.put(format!("{c} picket-first-seen: {}\n", o.first_seen_at).as_bytes())?;
                            current = Some(o.first_seen_at.clone());
                        }
                        out.put(o.raw.as_bytes())?;
                        out.put(b"\n")
                    })?;
                    out.put(Gives::Both.mark(&mut marked).as_bytes())?;
                }
                out.put(condition(&mut in_condition, false).as_bytes())?;
                out.put(format!("{c} picket-first-seen: none\n").as_bytes())?;
            }
            out.flush()
        })();
        if r.is_ok() {
            out.body.finish();
        }
    });
    let (content_type, filename) = head_rx
        .await
        .map_err(|_| anyhow::anyhow!("the export could not read the feed"))?;
    Ok(Export {
        content_type,
        filename,
        body,
    })
}

/// The comment lines at the top of a line-format file export.
fn header_lines(c: &str, s: &ExportSettings, now: &str) -> String {
    let clean = |v: &str| crate::util::sanitize_for_message(v, 512);
    let j = |v: &dyn erased::Ser| v.json();
    let mut h = String::new();
    h.push_str(&format!("{c} picket-feed-export: 1\n"));
    h.push_str(&format!("{c} feed: {}\n", clean(&s.id)));
    h.push_str(&format!("{c} name: {}\n", clean(&s.name)));
    h.push_str(&format!(
        "{c} provider: {}\n",
        clean(s.provider.as_deref().unwrap_or(""))
    ));
    h.push_str(&format!("{c} exported_at: {now}\n"));
    h.push_str(&format!("{c} format: {}\n", enum_str(&s.format)));
    h.push_str(&format!("{c} format_options: {}\n", j(&s.format_options)));
    if s.mixed_format_settings {
        h.push_str(&format!("{c} mixed_format_settings: true\n"));
    }
    h.push_str(&format!("{c} rule_policy: {}\n", j(&s.rule_policy)));
    h.push_str(&format!("{c} modes: {}\n", j(&s.modes)));
    h.push_str(&format!("{c} category: {}\n", s.category.as_str()));
    if let Some(n) = s.left_out {
        h.push_str(&format!("{c} left_out: {n}\n"));
    }
    h
}

mod erased {
    pub trait Ser {
        fn json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn json(&self) -> String {
            serde_json::to_string(self).unwrap_or_else(|_| "null".into())
        }
    }
}

/// Reads a line-format file export's header (the comment lines at its top): the settings it
/// names, if it is one. An error when a line of an export's header, which its first date line ends,
/// is too long: the settings would be read in part.
pub fn read_header<R: BufRead>(mut r: R) -> Result<Option<Value>, String> {
    let mut m = serde_json::Map::new();
    let mut is_export = false;
    let mut line = Vec::new();
    for _ in 0..64 {
        match read_bounded_line(&mut r, &mut line, DEFAULT_MAX_LINE_LEN) {
            Ok(ReadLine::Line) => {}
            Ok(ReadLine::TooLong) if is_export => {
                return Err(format!(
                    "a line of the export's header is longer than {DEFAULT_MAX_LINE_LEN} bytes"
                ));
            }
            _ => break,
        }
        let Ok(t) = std::str::from_utf8(&line) else { break };
        let t = t.trim();
        let Some(rest) = t.strip_prefix('!').or_else(|| t.strip_prefix('#')) else {
            break;
        };
        let rest = rest.trim();
        let Some((k, v)) = rest.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "picket-feed-export" => is_export = true,
            "picket-first-seen" => break,
            "feed" => {
                m.insert("id".into(), Value::String(v.into()));
            }
            "name" | "provider" | "format" | "category" | "exported_at" => {
                m.insert(k.into(), Value::String(v.into()));
            }
            "format_options" | "rule_policy" | "modes" | "mixed_format_settings" | "left_out" => {
                if let Ok(x) = serde_json::from_str::<Value>(v) {
                    m.insert(k.into(), x);
                }
            }
            _ => {}
        }
    }
    Ok(is_export.then_some(Value::Object(m)))
}

/// The feed settings an import's query names (api.md §7). Into a new manual feed
/// (`POST feeds/import`) they are the admin's picks for a plain list file or a bare MISP list;
/// an export declares its own (feeds.md §4: a new feed's settings come from the export), so a
/// query setting that differs from what the export declares is refused (`422` naming the field),
/// one equal to it is fine, and one the export leaves out fills it. Into an existing feed each
/// must be the feed's own (replacing and merging need the same format and `format_options`; the
/// feed keeps its settings).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QuerySettings {
    pub format: Option<FeedFormat>,
    pub domains_as: Option<DomainsAs>,
    pub bare_ips: Option<BareIps>,
    pub literal_punycode: Option<bool>,
    pub all_as_dns: Option<bool>,
    pub important_all_as_dns: Option<bool>,
    pub strict_hostnames: Option<bool>,
    pub category: Option<Category>,
    pub redirects: Option<PolicyOption>,
    pub client_rules: Option<PolicyOption>,
    pub browser_changes: Option<PolicyOption>,
}

/// Where an import goes (api.md §7).
#[derive(Clone, Debug)]
pub enum Target {
    /// A new manual feed (`POST feeds/import`): `id` and `name` from the query, else from the
    /// export; the other settings as [`QuerySettings`] says.
    NewManual {
        id: Option<String>,
        name: Option<String>,
        settings: QuerySettings,
    },
    /// An existing feed (`POST feeds/{id}/import?mode=…`).
    Existing {
        feed: String,
        replace: bool,
        base_version: Option<String>,
        settings: QuerySettings,
    },
}

/// What an import did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Imported {
    pub feed: String,
    /// A new manual feed was created.
    pub created: bool,
    /// A manual feed's file version afterwards.
    pub version: Option<String>,
    /// When a manual feed's file was saved (the `saved_at` of `GET feeds/{id}/file`, and the
    /// `updated_at` of the run that reads it): this import's save, or the unchanged file's.
    pub saved_at: Option<String>,
    /// False when a manual feed's file didn't change (no run).
    pub changed: bool,
    /// A provider feed's import run went to the heavy lane.
    pub run_queued: bool,
    /// Entries in a JSON export.
    pub entries: Option<u64>,
    /// Lines of the export left out of an existing feed: each would have added a DNS or IP rule, a
    /// type that this feed keeps and the exported one doesn't have.
    pub left_out: u64,
    /// As a save of the file answers them (`SaveResult`).
    pub warnings: Vec<crate::config::validate::Issue>,
}

fn invalid(m: impl Into<String>) -> SaveError {
    SaveError::Invalid(m.into())
}

/// The settings an import found (a JSON export's `feed`, a file header, a MISP `picket_feed`).
fn settings_of(v: &Value) -> Result<ExportSettings, SaveError> {
    serde_json::from_value(v.clone())
        .map_err(|e| invalid(format!("the export's feed settings are invalid: {e}")))
}

/// The file an import made, with what it knew about where it came from.
struct Made {
    file: crate::modules::download::StagedFile,
    settings: Option<ExportSettings>,
    /// An export's settings as it declares them (a JSON export's `feed`, a file export's header,
    /// a MISP export's `picket_feed` with its format): which keys it names. `None` for a plain
    /// list file or a bare MISP list.
    declared: Option<serde_json::Map<String, Value>>,
    entries: Option<u64>,
}

/// What [`make_file`] keeps while the body streams.
struct Making {
    w: SyncStageWriter,
    map: SyncStageWriter,
    settings: Option<ExportSettings>,
    declared: Option<serde_json::Map<String, Value>>,
    fmt: Option<FeedFormat>,
    current: Option<Option<String>>,
    in_condition: bool,
    gives: Gives,
    first_value: bool,
    first_date: bool,
    started: bool,
}

impl Making {
    fn misp_start(&mut self) -> std::io::Result<()> {
        if !self.started {
            let ty = self
                .settings
                .as_ref()
                .and_then(|s| s.misp_type.clone())
                .unwrap_or_else(|| "hostname".into());
            self.w
                .write(format!("{{\"type\":{},\"list\":[", super::misp::quote(&ty)).as_bytes())?;
            self.started = true;
        }
        Ok(())
    }

    fn entry(&mut self, e: ExportEntry<'_>) -> std::io::Result<()> {
        let format = self.fmt.unwrap_or(FeedFormat::Adblock);
        if format == FeedFormat::MispWarninglist {
            self.misp_start()?;
            if !self.first_value {
                self.w.write(b",")?;
            }
            self.first_value = false;
            self.w.write(super::misp::quote(e.raw).as_bytes())?;
            if let Some(d) = e.first_seen_at {
                if !self.first_date {
                    self.map.write(b",")?;
                }
                self.first_date = false;
                self.map
                    .write(format!("{}:{}", super::misp::quote(e.raw), super::misp::quote(d)).as_bytes())?;
            }
            return Ok(());
        }
        let c = comment(format);
        let want = e.first_seen_at.map(str::to_string);
        if self.current.as_ref() != Some(&want) {
            match &want {
                Some(d) => self.w.write(format!("{c} picket-first-seen: {d}\n").as_bytes())?,
                None => self
                    .w
                    .write(format!("{c} picket-first-seen: none\n").as_bytes())?,
            }
            self.current = Some(want);
        }
        if format == FeedFormat::Suricata {
            self.w.write(e.gives.mark(&mut self.gives).as_bytes())?;
        }
        let conditional = e.conditional && format == FeedFormat::Adblock;
        self.w
            .write(condition(&mut self.in_condition, conditional).as_bytes())?;
        self.w.write(e.raw.as_bytes())?;
        self.w.write(b"\n")
    }
}

/// Writes an import body as one file in `format` (feeds.md §4 "As a file"), on a blocking thread.
fn make_file(
    reader: Box<dyn Read + Send>,
    kind: ImportBody,
    format: Option<FeedFormat>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<Made, SaveError> {
    match kind {
        ImportBody::Export => from_export(reader, format, staging, feed, max),
        ImportBody::File => from_file(manual::stage_text(reader, staging, feed, max)?, format),
    }
}

/// A JSON export written as a file in its format (feeds.md §4 "As a file").
fn from_export(
    reader: Box<dyn Read + Send>,
    format: Option<FeedFormat>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<Made, SaveError> {
    let st = std::cell::RefCell::new(Making {
        w: stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?,
        map: stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?,
        settings: None,
        declared: None,
        fmt: format,
        current: None,
        in_condition: false,
        gives: Gives::Both,
        first_value: true,
        first_date: true,
        started: false,
    });
    let werr = |e: std::io::Error| manual::body_err(BodyError::write(e), max);
    let body = body::parse_export(
        reader,
        MAX_LINE,
        &mut |f| {
            let s = settings_of(f).map_err(|e| BodyError::Invalid(e.to_string()))?;
            let mut m = st.borrow_mut();
            if m.fmt.is_none() {
                m.fmt = Some(s.format);
            }
            m.settings = Some(s);
            m.declared = f.as_object().cloned();
            Ok(())
        },
        &mut |e: ExportEntry<'_>| st.borrow_mut().entry(e).map_err(BodyError::write),
    )
    .map_err(|e| manual::body_err(e, max))?;
    let mut m = st.into_inner();
    if m.settings.is_none() {
        m.settings = Some(settings_of(&body.feed)?);
        m.declared = body.feed.as_object().cloned();
    }
    let format = m.fmt.unwrap_or(FeedFormat::Adblock);
    if format == FeedFormat::MispWarninglist {
        m.misp_start().map_err(werr)?;
        // Record the effective type written by `misp_start` so `same_format` validates it
        // even when a JSON export omitted `misp_type`.
        if let Some(s) = m.settings.as_mut()
            && s.misp_type.is_none()
        {
            s.misp_type = Some("hostname".into());
        }
        m.w.write(b"],\"picket_first_seen\":{").map_err(werr)?;
        let map = m.map.finish().map_err(anyhow::Error::from)?;
        copy(map.path(), &mut m.w, max)?;
        m.w.write(b"}}").map_err(werr)?;
    } else {
        m.w.write(condition(&mut m.in_condition, false).as_bytes())
            .map_err(werr)?;
        m.w.write(Gives::Both.mark(&mut m.gives).as_bytes())
            .map_err(werr)?;
        // Lines appended later keep the default date.
        m.w.write(format!("{} picket-first-seen: none\n", comment(format)).as_bytes())
            .map_err(werr)?;
    }
    Ok(Made {
        file: m.w.finish().map_err(anyhow::Error::from)?,
        settings: m.settings.take(),
        declared: m.declared.take(),
        entries: Some(body.entries),
    })
}

/// A file (feeds.md §4): what it declares wins over the format expected, so a conflict with it
/// is refused (api.md §7: another format → 422) rather than the file read as something it
/// isn't. A MISP export (one with `picket_feed`) is one whatever was expected. A file that is
/// neither a MISP export nor a readable MISP list is read for a line-format export's header
/// even where a MISP list was expected: a `.txt` export sent to a MISP feed, or with
/// `format=misp-warninglist`, is that export, never a MISP list it can't be read as. Else a
/// MISP list (expected, or nothing was and it reads as one) or a plain list file.
fn from_file(
    file: crate::modules::download::StagedFile,
    format: Option<FeedFormat>,
) -> Result<Made, SaveError> {
    let picket_feed = misp_picket_feed(file.path());
    let list_type = super::misp::open(file.path()).and_then(super::misp::list_type);
    let header = if picket_feed.is_none() && list_type.is_err() {
        match std::fs::File::open(file.path()) {
            Ok(f) => read_header(std::io::BufReader::new(f)).map_err(invalid)?,
            Err(_) => None,
        }
    } else {
        None
    };
    let misp = header.is_none()
        && (format == Some(FeedFormat::MispWarninglist)
            || picket_feed.is_some()
            || (format.is_none() && list_type.is_ok()));
    let mut declared = None;
    let settings = if let Some(h) = header {
        declared = h.as_object().cloned();
        Some(settings_of(&h)?)
    } else if misp {
        let ty = list_type.ok().flatten();
        let mut s = match &picket_feed {
            Some(h) => settings_of(h)?,
            None => ExportSettings::default(),
        };
        s.format = FeedFormat::MispWarninglist;
        s.misp_type = ty;
        declared = picket_feed.and_then(|h| h.as_object().cloned()).map(|mut d| {
            d.insert(
                "format".into(),
                Value::String(enum_str(&FeedFormat::MispWarninglist)),
            );
            d
        });
        Some(s)
    } else {
        None
    };
    Ok(Made {
        file,
        settings,
        declared,
        entries: None,
    })
}

/// A MISP export's `picket_feed` object, if the file is one.
fn misp_picket_feed(path: &std::path::Path) -> Option<Value> {
    let f = super::misp::open(path).ok()?;
    super::misp::picket_feed(f).ok().flatten()
}

fn copy(path: &std::path::Path, out: &mut SyncStageWriter, max: u64) -> Result<(), SaveError> {
    let mut r = std::fs::File::open(path).map_err(anyhow::Error::from)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(anyhow::Error::from)?;
        if n == 0 {
            return Ok(());
        }
        out.write(&buf[..n])
            .map_err(|e| manual::body_err(BodyError::write(e), max))?;
    }
}

/// How many `!#if`s the adblock list at `path` leaves without their `!#endif`.
fn open_conditions(path: &std::path::Path) -> std::io::Result<u32> {
    use picket_rules::formats::track_condition;
    let mut r = std::io::BufReader::new(std::fs::File::open(path)?);
    let (mut line, mut depth) = (Vec::new(), 0);
    loop {
        match read_bounded_line(&mut r, &mut line, DEFAULT_MAX_LINE_LEN)? {
            ReadLine::Eof => return Ok(depth),
            ReadLine::TooLong => {}
            ReadLine::Line => {
                let text = std::str::from_utf8(&line).unwrap_or_default();
                if let Some(comment) = text.trim_start_matches('\u{feff}').trim().strip_prefix('!') {
                    track_condition(comment, &mut depth);
                }
            }
        }
    }
}

/// Merges an imported file into a manual feed's current one: line formats add the imported lines
/// between `picket-first-seen: none` lines, so neither side's dates (nor, in a `suricata` file, what
/// its lines give) reach the other's lines; MISP lists join their lists and `picket_first_seen` maps
/// (the earlier date wins).
fn merge_files(
    current: Option<&std::path::Path>,
    imported: &std::path::Path,
    format: FeedFormat,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<crate::modules::download::StagedFile, SaveError> {
    let mut out = stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?;
    let werr = |e: std::io::Error| manual::body_err(BodyError::write(e), max);
    if format == FeedFormat::MispWarninglist {
        merge_misp(current, imported, staging, feed, max, &mut out)?;
        return Ok(out.finish().map_err(anyhow::Error::from)?);
    }
    let c = comment(format);
    if let Some(cur) = current {
        let mut r = std::fs::File::open(cur).map_err(anyhow::Error::from)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut last = None;
        loop {
            let n = r.read(&mut buf).map_err(anyhow::Error::from)?;
            if n == 0 {
                break;
            }
            last = buf.get(n - 1).copied();
            out.write(&buf[..n]).map_err(werr)?;
        }
        if last.is_some_and(|b| b != b'\n') {
            out.write(b"\n").map_err(werr)?;
        }
        if format == FeedFormat::Adblock {
            // An `!#if` left open would take in the imported lines.
            for _ in 0..open_conditions(cur).map_err(anyhow::Error::from)? {
                out.write(b"!#endif\n").map_err(werr)?;
            }
        }
    }
    let mut reset = format!("{c} picket-first-seen: none\n");
    if format == FeedFormat::Suricata {
        reset.push_str(&Gives::Both.line());
    }
    out.write(reset.as_bytes()).map_err(werr)?;
    copy(imported, &mut out, max)?;
    let mut tail = [0u8; 1];
    let ends_nl = std::fs::File::open(imported)
        .ok()
        .and_then(|mut f| {
            use std::io::Seek;
            let len = f.metadata().ok()?.len();
            if len == 0 {
                return Some(true);
            }
            f.seek(std::io::SeekFrom::Start(len - 1)).ok()?;
            f.read_exact(&mut tail).ok()?;
            Some(tail[0] == b'\n')
        })
        .unwrap_or(true);
    if !ends_nl {
        out.write(b"\n").map_err(werr)?;
    }
    out.write(reset.as_bytes()).map_err(werr)?;
    Ok(out.finish().map_err(anyhow::Error::from)?)
}

/// Pages of a MISP merge's scratch database kept in memory (8 MiB: README §2 Bounded).
const MERGE_CACHE_KIB: i64 = 8 * 1024;

/// A MISP merge's scratch database in `staging/`, deleted when dropped (and at start).
struct Scratch {
    conn: Option<rusqlite::Connection>,
    path: std::path::PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(self.conn.take());
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A failed read of a MISP list into the scratch database: a file that isn't the JSON it should be, or
/// else the database's failure.
fn misp_err(e: std::io::Error, max: u64) -> SaveError {
    let e = if e.kind() == std::io::ErrorKind::InvalidData {
        BodyError::from(e)
    } else {
        BodyError::write(e)
    };
    manual::body_err(e, max)
}

/// Joins two MISP lists (feeds.md §4): their `list` values in order, duplicates collapsing, and
/// their `picket_first_seen` maps, the earlier date winning (a date that parses over one that
/// doesn't). Streamed through a scratch SQLite file whose page cache is bounded, so a list near
/// the download cap never sits in RAM (core.md §1 peak RAM; README §2 Bounded).
fn merge_misp(
    current: Option<&std::path::Path>,
    imported: &std::path::Path,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
    out: &mut SyncStageWriter,
) -> Result<(), SaveError> {
    let werr = |e: std::io::Error| manual::body_err(BodyError::write(e), max);
    let path = staging.join(format!(
        "merge-{}-{}.sqlite",
        feed.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect::<String>(),
        crate::util::random_hex(8)
    ));
    let mut scratch = Scratch {
        conn: Some(rusqlite::Connection::open(&path).map_err(anyhow::Error::from)?),
        path,
    };
    let c = scratch
        .conn
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("no scratch database"))?;
    c.execute_batch(&format!(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = FILE;
         PRAGMA cache_size = -{MERGE_CACHE_KIB};
         CREATE TABLE v (seq INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE);
         CREATE TABLE d (k TEXT PRIMARY KEY, d TEXT NOT NULL);"
    ))
    .map_err(anyhow::Error::from)?;
    let mut ty: Option<String> = None;
    let mut budget = max;
    let io = |e: rusqlite::Error| std::io::Error::other(e.to_string());
    let has_current = current.is_some();
    for (i, p) in current.into_iter().chain(std::iter::once(imported)).enumerate() {
        let tx = c.transaction().map_err(anyhow::Error::from)?;
        {
            let mut ins = tx
                .prepare("INSERT OR IGNORE INTO v(value) VALUES (?1)")
                .map_err(anyhow::Error::from)?;
            let t = super::misp::open(p)
                .and_then(|f| {
                    super::misp::values(f, |v| {
                        budget = budget.saturating_sub(v.len() as u64 + 4);
                        if budget == 0 {
                            return Err(std::io::Error::new(std::io::ErrorKind::FileTooLarge, "too large"));
                        }
                        ins.execute([&v]).map_err(io)?;
                        Ok(())
                    })
                })
                .map_err(|e| misp_err(e, max))?;
            // The merged list keeps the current file's type, so the import must have it too: the
            // current file may be a newer save than the run the import was accepted against.
            if has_current
                && i == 1
                && let Some(cur) = ty.as_deref()
                && t.as_deref() != Some(cur)
            {
                return Err(misp_type_refusal(t.as_deref(), cur, "the feed's file"));
            }
            if ty.is_none() {
                ty = t;
            }
            let mut get = tx
                .prepare("SELECT d FROM d WHERE k = ?1")
                .map_err(anyhow::Error::from)?;
            let mut put = tx
                .prepare("INSERT INTO d(k, d) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET d = excluded.d")
                .map_err(anyhow::Error::from)?;
            super::misp::open(p)
                .and_then(|f| {
                    super::misp::first_seen(f, |k, d| {
                        budget = budget.saturating_sub((k.len() + d.len()) as u64 + 6);
                        if budget == 0 {
                            return Err(std::io::Error::new(std::io::ErrorKind::FileTooLarge, "too large"));
                        }
                        let old: Option<String> = get.query_row([&k], |r| r.get(0)).optional().map_err(io)?;
                        let parsed = picket_rules::formats::parse_rfc3339(d.trim());
                        let keep_old = match &old {
                            Some(o) => {
                                picket_rules::formats::parse_rfc3339(o)
                                    .zip(parsed)
                                    .is_some_and(|(o, n)| o <= n)
                                    || parsed.is_none()
                            }
                            None => false,
                        };
                        if !keep_old {
                            put.execute([&k, &d]).map_err(io)?;
                        }
                        Ok(())
                    })
                })
                .map_err(|e| misp_err(e, max))?;
        }
        tx.commit().map_err(anyhow::Error::from)?;
    }
    out.write(
        format!(
            "{{\"type\":{},\"list\":[",
            super::misp::quote(ty.as_deref().unwrap_or("hostname"))
        )
        .as_bytes(),
    )
    .map_err(werr)?;
    {
        let mut st = c
            .prepare("SELECT value FROM v ORDER BY seq")
            .map_err(anyhow::Error::from)?;
        let mut rows = st.query([]).map_err(anyhow::Error::from)?;
        let mut first = true;
        while let Some(r) = rows.next().map_err(anyhow::Error::from)? {
            let v: String = r.get(0).map_err(anyhow::Error::from)?;
            if !first {
                out.write(b",").map_err(werr)?;
            }
            first = false;
            out.write(super::misp::quote(&v).as_bytes()).map_err(werr)?;
        }
    }
    out.write(b"],\"picket_first_seen\":{").map_err(werr)?;
    {
        let mut st = c
            .prepare("SELECT k, d FROM d ORDER BY k")
            .map_err(anyhow::Error::from)?;
        let mut rows = st.query([]).map_err(anyhow::Error::from)?;
        let mut first = true;
        while let Some(r) = rows.next().map_err(anyhow::Error::from)? {
            let (k, d): (String, String) = (
                r.get(0).map_err(anyhow::Error::from)?,
                r.get(1).map_err(anyhow::Error::from)?,
            );
            if !first {
                out.write(b",").map_err(werr)?;
            }
            first = false;
            out.write(format!("{}:{}", super::misp::quote(&k), super::misp::quote(&d)).as_bytes())
                .map_err(werr)?;
        }
    }
    out.write(b"}}").map_err(werr)?;
    Ok(())
}

/// Refuses an import whose format, effective `format_options` or MISP list `type` differ from
/// the target feed's (feeds.md §4: `422`): a `plain` export without `domains_as` reads like one
/// with `exact`, so the two are the same setting (#195).
fn same_format(def: &FeedDef, made: &Made, target_type: Option<&str>) -> Result<(), SaveError> {
    let Some(s) = made.settings.as_ref() else {
        return Ok(());
    };
    if s.format != def.format {
        return Err(invalid(format!(
            "the import is {} and the feed {}: replacing and merging need the same format",
            enum_str(&s.format),
            enum_str(&def.format)
        )));
    }
    let (theirs, ours) = (
        s.format_options.effective(s.format),
        def.format_options.effective(def.format),
    );
    // A raw MISP file identifies its list type and has no feed hostname policy.
    if made.declared.is_some() && theirs.strict_hostnames != ours.strict_hostnames {
        return Err(invalid(
            "The import and feed must use the same format_options.strict_hostnames setting".to_string(),
        ));
    }
    if theirs.domains_as != ours.domains_as {
        let d = |o: &FormatOptions| o.domains_as.map(|d| enum_str(&d)).unwrap_or_default();
        return Err(invalid(format!(
            "the import's names match {} and the feed's {} (format_options.domains_as): replacing and merging need the same",
            d(&theirs),
            d(&ours)
        )));
    }
    if theirs.bare_ips != ours.bare_ips {
        let b = |o: &FormatOptions| o.bare_ips.map(|b| enum_str(&b)).unwrap_or_default();
        return Err(invalid(format!(
            "the import's setting for lines that are only an address is {} and the feed's {} (format_options.bare_ips): replacing and merging need the same",
            b(&theirs),
            b(&ours)
        )));
    }
    for (option, theirs, ours) in [
        ("literal_punycode", theirs.literal_punycode, ours.literal_punycode),
        ("all_as_dns", theirs.all_as_dns, ours.all_as_dns),
        (
            "important_all_as_dns",
            theirs.important_all_as_dns,
            ours.important_all_as_dns,
        ),
    ] {
        if theirs != ours {
            return Err(invalid(format!(
                "The import and feed must use the same format_options.{option} setting"
            )));
        }
    }
    // An untyped list stored into a manual feed of a known type would leave it a file the MISP
    // parser reads no rules from.
    if def.format == FeedFormat::MispWarninglist
        && let Some(b) = target_type
        && s.misp_type.as_deref().map_or(def.is_manual(), |a| a != b)
    {
        return Err(misp_type_refusal(s.misp_type.as_deref(), b, "the feed's"));
    }
    Ok(())
}

/// An import whose MISP list type (none: `import` untyped) differs from `target`'s (`422`).
fn misp_type_refusal(import: Option<&str>, target: &str, of: &str) -> SaveError {
    match import {
        Some(a) => invalid(format!(
            "the import is a MISP list of type {a:?} and {of} {target:?}: they need the same type"
        )),
        None => invalid(format!(
            "the import is a MISP list with no type and {of} is of type {target:?}: they need the same type"
        )),
    }
}

/// A query setting the import refuses: a `422` naming the field.
fn conflict(feed: &str, field: &str, message: String) -> SaveError {
    SaveError::Issues(vec![crate::config::validate::Issue {
        severity: crate::config::validate::Severity::Error,
        entity: "feed".into(),
        id: feed.into(),
        field: Some(field.into()),
        code: "import_setting_conflict".into(),
        message,
    }])
}

/// An import into an existing feed takes no settings of its own: each setting in the query must
/// be the feed's (replacing and merging need the same format and `format_options`, feeds.md §4;
/// the feed keeps its other settings), else `422` naming the field.
pub(super) fn existing_query(def: &FeedDef, q: &QuerySettings) -> Result<(), SaveError> {
    let refuse = |field: &str, feed: String, query: String| {
        conflict(
            &def.id,
            field,
            format!(
                "{field}: the feed's is {feed} and the query says {query}; an import keeps the feed's settings (edit the feed to change them)"
            ),
        )
    };
    if let Some(f) = q.format.filter(|f| *f != def.format) {
        return Err(refuse("format", enum_str(&def.format), enum_str(&f)));
    }
    if let Some(strict) = q
        .strict_hostnames
        .filter(|strict| *strict != def.format_options.strict_hostnames)
    {
        return Err(refuse(
            "format_options.strict_hostnames",
            def.format_options.strict_hostnames.to_string(),
            strict.to_string(),
        ));
    }
    let options = def.format_options.effective(def.format);
    let domains_as = options.domains_as.unwrap_or(DomainsAs::Exact);
    if let Some(d) = q.domains_as.filter(|d| *d != domains_as) {
        return Err(refuse(
            "format_options",
            format!("domains_as {}", enum_str(&domains_as)),
            format!("domains_as {}", enum_str(&d)),
        ));
    }
    let bare_ips = options.bare_ips.unwrap_or(BareIps::Keep);
    if let Some(b) = q.bare_ips.filter(|b| *b != bare_ips) {
        return Err(refuse(
            "format_options",
            format!("bare_ips {}", enum_str(&bare_ips)),
            format!("bare_ips {}", enum_str(&b)),
        ));
    }
    for (option, query, ours) in [
        ("literal_punycode", q.literal_punycode, options.literal_punycode),
        ("all_as_dns", q.all_as_dns, options.all_as_dns),
        (
            "important_all_as_dns",
            q.important_all_as_dns,
            options.important_all_as_dns,
        ),
    ] {
        let ours = ours.unwrap_or(false);
        if let Some(v) = query.filter(|v| *v != ours) {
            return Err(refuse(
                "format_options",
                format!("{option} {ours}"),
                format!("{option} {v}"),
            ));
        }
    }
    if let Some(c) = q.category.filter(|c| *c != def.category) {
        return Err(refuse("category", enum_str(&def.category), enum_str(&c)));
    }
    let policy = def.rule_policy.resolved(def.is_manual());
    for (field, query, current) in [
        ("redirects", q.redirects, policy.redirects),
        ("client_rules", q.client_rules, policy.client_rules),
        ("browser_changes", q.browser_changes, policy.browser_changes),
    ] {
        if let Some(v) = query.filter(|v| Some(*v) != current) {
            return Err(refuse(
                "rule_policy",
                format!("{field} {}", current.map(|c| enum_str(&c)).unwrap_or_default()),
                format!("{field} {}", enum_str(&v)),
            ));
        }
    }
    Ok(())
}

/// The format options of a new feed: the export's when it has them (`declared`), else the query's.
fn new_format_options(
    s: &ExportSettings,
    q: &QuerySettings,
    declared: bool,
    refuse: &dyn Fn(&str, String, String) -> SaveError,
) -> Result<FormatOptions, SaveError> {
    let mut format_options = if declared {
        s.format_options
    } else {
        FormatOptions::default()
    };
    if let Some(strict) = q.strict_hostnames {
        if declared && strict != format_options.strict_hostnames {
            return Err(refuse(
                "format_options.strict_hostnames",
                format_options.strict_hostnames.to_string(),
                strict.to_string(),
            ));
        }
        format_options.strict_hostnames = strict;
    }
    if let Some(d) = q.domains_as {
        let current = format_options.domains_as.unwrap_or(DomainsAs::Exact);
        if declared && current != d {
            return Err(refuse(
                "format_options",
                format!("domains_as {}", enum_str(&current)),
                format!("domains_as {}", enum_str(&d)),
            ));
        }
        if !declared {
            format_options.domains_as = Some(d);
        }
    }
    if let Some(b) = q.bare_ips {
        let current = format_options.bare_ips.unwrap_or(BareIps::Keep);
        if declared && current != b {
            return Err(refuse(
                "format_options",
                format!("bare_ips {}", enum_str(&current)),
                format!("bare_ips {}", enum_str(&b)),
            ));
        }
        if !declared {
            format_options.bare_ips = Some(b);
        }
    }
    for (option, query, slot) in [
        (
            "literal_punycode",
            q.literal_punycode,
            &mut format_options.literal_punycode,
        ),
        ("all_as_dns", q.all_as_dns, &mut format_options.all_as_dns),
        (
            "important_all_as_dns",
            q.important_all_as_dns,
            &mut format_options.important_all_as_dns,
        ),
    ] {
        let Some(v) = query else { continue };
        let current = slot.unwrap_or(false);
        if !declared {
            *slot = Some(v);
        } else if current != v {
            return Err(refuse(
                "format_options",
                format!("{option} {current}"),
                format!("{option} {v}"),
            ));
        }
    }
    Ok(format_options)
}

/// A new manual feed's definition from an import (feeds.md §4): `name`, `format`,
/// `format_options`, `rule_policy`, `category` and `safety_check_against` from the export where it declares
/// them, else from the query (the admin's picks for a plain list), else the manual-feed
/// defaults. A query setting that differs from one the export declares is refused, naming it;
/// one equal to it is fine. A rule type the export's `modes` drop is dropped, every other one is
/// `replace` (`browser` included), and the feed has no provider.
fn new_manual_def(
    id: &str,
    name: Option<String>,
    s: &ExportSettings,
    declared: Option<&serde_json::Map<String, Value>>,
    has_settings: bool,
    q: &QuerySettings,
) -> Result<FeedDef, SaveError> {
    let has = |k: &str| declared.is_some_and(|d| d.contains_key(k));
    let refuse = |field: &str, declared: String, query: String| {
        conflict(
            id,
            field,
            format!(
                "{field}: the export declares {declared} and the query says {query}; a new feed's settings come from its export"
            ),
        )
    };
    // format: an export's; else the query's, a bare MISP list's, adblock.
    let format = if has("format") {
        if let Some(f) = q.format.filter(|f| *f != s.format) {
            return Err(refuse("format", enum_str(&s.format), enum_str(&f)));
        }
        s.format
    } else {
        q.format
            .or(has_settings.then_some(s.format))
            .unwrap_or(FeedFormat::Adblock)
    };
    let format_options = new_format_options(s, q, has("format_options"), &refuse)?;
    let category = match q.category {
        Some(c) if has("category") && c != s.category => {
            return Err(refuse("category", enum_str(&s.category), enum_str(&c)));
        }
        Some(c) => c,
        None => s.category,
    };
    // rule_policy: each switch as it applies to a manual feed (left out: keep).
    let base = if has("rule_policy") {
        s.rule_policy.resolved(true)
    } else {
        RulePolicy::default().resolved(true)
    };
    let mut rule_policy = base.clone();
    for (field, query, current, slot) in [
        (
            "redirects",
            q.redirects,
            base.redirects,
            &mut rule_policy.redirects,
        ),
        (
            "client_rules",
            q.client_rules,
            base.client_rules,
            &mut rule_policy.client_rules,
        ),
        (
            "browser_changes",
            q.browser_changes,
            base.browser_changes,
            &mut rule_policy.browser_changes,
        ),
    ] {
        let Some(v) = query else { continue };
        if has("rule_policy") && Some(v) != current {
            return Err(refuse(
                "rule_policy",
                format!("{field} {}", current.map(|c| enum_str(&c)).unwrap_or_default()),
                format!("{field} {}", enum_str(&v)),
            ));
        }
        *slot = Some(v);
    }
    let mode = |exported: &ModeSpec| ModeSpec {
        mode: match exported.mode {
            Mode::Drop if has("modes") => Mode::Drop,
            _ => Mode::Replace,
        },
        expire_after: None,
    };
    let modes = Modes {
        dns: mode(&s.modes.dns),
        ip: mode(&s.modes.ip),
        browser: mode(&s.modes.browser),
        suricata: mode(&s.modes.suricata),
    };
    // The import chose how the file is read (#70, `feed_live`): those settings are the new
    // feed's own; its update gates follow the release's defaults.
    // Every read-time setting, as the format reads the file.
    let mut fo = format_options.spelled_out(format);
    // One the format doesn't read (a `domains_as` on a Suricata list) is kept, for the save to
    // refuse.
    fo.extend(format_options.set());
    let stored = serde_json::json!({
        "format_options": fo,
        "rule_policy": serde_json::to_value(&rule_policy).map_err(anyhow::Error::from)?,
        "modes": serde_json::to_value(&modes).map_err(anyhow::Error::from)?,
    });
    Ok(FeedDef {
        id: id.to_string(),
        name: name
            .or_else(|| (!s.name.is_empty()).then(|| s.name.clone()))
            .unwrap_or_else(|| id.to_string()),
        category,
        enabled: true,
        provider: None,
        file: None,
        format,
        format_options,
        rule_policy,
        modes,
        update_gates: Default::default(),
        system: false,
        picket: false,
        stored: Some(stored),
    })
}

/// Creates manual feed `id` as `body` says, and saves `file` to it.
async fn create_with_file(
    state: &SharedState,
    id: String,
    body: Value,
    misp_type: Option<String>,
    file: crate::modules::download::StagedFile,
    actor: Actor,
) -> Result<(String, manual::SaveResult), SaveError> {
    // The feed this import created is the one it may store its file into, while it reads
    // files as created: its source generation and how it reads files are read in the
    // transaction that creates it, so a deletion, a re-creation with its id or an edit
    // of its format before the file is stored refuses the import
    // (`manual::still_current`).
    let (_, (source_gen, binding)) = state
        .config
        .apply_reading(
            EntityKind::Feed,
            actor.clone(),
            crate::config::SaveOpts::default(),
            move |_| Ok(Op::Create(body)),
            move |tx, out| {
                let created = crate::config::store::load_feed(tx, &out.id)
                    .map_err(crate::error::CoreError::Other)?
                    .ok_or_else(|| {
                        crate::error::CoreError::Other(anyhow::anyhow!("the feed created isn't stored"))
                    })?;
                let binding = super::store::ImportBinding {
                    format: created.format,
                    format_options: created.format_options,
                    misp_type,
                };
                Ok((super::store::source_gen(tx, &out.id)?, binding))
            },
        )
        .await
        .map_err(|e| match e {
            crate::error::CoreError::Conflict(m) => SaveError::Conflict { current: m },
            crate::error::CoreError::Invalid(m) => SaveError::Invalid(m),
            // As an entity save's: each problem with its field. The query's rule_policy and
            // safety_check_against are validated as the feed's own fields.
            crate::error::CoreError::Validation(v) => SaveError::Issues(v),
            e => SaveError::Other(e.into()),
        })?;
    // Created without a file: one saved meanwhile refuses the import too.
    let base = manual::Base {
        source_gen,
        needs: manual::Needs::Reads(binding),
        blob: None,
    };
    state.feeds.reload(state).await;
    let lock = state.feeds.save_lock(&id);
    let _g = lock.lock().await;
    let r = manual::store_and_check(state, &id, file, None, base, actor).await?;
    Ok((id, r))
}

/// `POST feeds/import` and `POST feeds/{id}/import`: `body` is `kind`.
pub async fn import(
    state: &SharedState,
    target: Target,
    kind: ImportBody,
    body: axum::body::Body,
    encoding: Option<&str>,
    actor: Actor,
) -> Result<Imported, SaveError> {
    let (max, _) = manual::caps(state);
    let body_max = match kind {
        ImportBody::Export => max.saturating_mul(BODY_FACTOR),
        ImportBody::File => manual::file_body_cap(max),
    };
    let gzip = manual::gzip_of(encoding)?;
    // The target, checked before the body is read, with the source generation and MISP list
    // type it has in the same read (`manual::accept`): the import is stored only into that feed,
    // while it still reads files alike (feeds.md §4).
    let mut source_gen: Option<i64> = None;
    let mut target_type: Option<String> = None;
    let existing: Option<FeedDef> = match &target {
        Target::Existing {
            feed,
            replace,
            settings,
            ..
        } => {
            let operation = manual::Operation::Import {
                replace: *replace,
                settings: settings.clone(),
            };
            let accepted = manual::accept(state, feed, operation).await?;
            let def = accepted.def;
            source_gen = accepted.source_gen;
            target_type = accepted.misp_type;
            Some(def)
        }
        Target::NewManual { id: Some(id), .. } => {
            if state.feeds.def_or_reload(state, id).await.is_some() {
                return Err(SaveError::Conflict {
                    current: format!("feed {id:?} already exists"),
                });
            }
            None
        }
        Target::NewManual { .. } => None,
    };
    let mut upload = manual::admit(state, body_max)?;
    let tag = match &target {
        Target::Existing { feed, .. } => feed.clone(),
        Target::NewManual { id, .. } => id.clone().unwrap_or_else(|| "import".into()),
    };
    let spool = manual::spool_body(state, &tag, body, body_max, max, &mut upload.budget).await?;
    let staging = state.data_dir.join("staging");
    let dropped = Arc::new(AtomicBool::new(false));
    let _cancel = manual::CancelOnDrop(dropped.clone());
    let shutdown = state.shutdown.clone();
    let format = match (&existing, &target) {
        (Some(d), _) => Some(d.format),
        (None, Target::NewManual { settings, .. }) => settings.format,
        _ => None,
    };
    let (st2, tag2) = (staging.clone(), tag.clone());
    let mut made = tokio::task::spawn_blocking(move || -> Result<Made, SaveError> {
        let reader = manual::spool_reader(spool.path(), gzip, body_max, dropped, shutdown)
            .map_err(anyhow::Error::from)?;
        make_file(reader, kind, format, &st2, &tag2, max)
    })
    .await
    .map_err(|e| anyhow::anyhow!("the import failed: {e}"))??;
    if made.settings.as_ref().is_some_and(|s| s.mixed_format_settings) {
        return Err(invalid(
            "this export contains entries accepted under mixed format or format_options.domains_as settings \
             and cannot be imported as a single format; review the exported lines and import a reviewed, \
             export-header-free file or remove mixed_format_settings after confirming how they should be read",
        ));
    }
    let mut left_out = 0;
    if let Some(def) = &existing
        && def.format == FeedFormat::Adblock
        && made.declared.as_ref().is_some_and(|d| d.contains_key("modes"))
        && let Some(s) = &made.settings
    {
        // The exported feed has no rule of these types, and this one takes them.
        let params = super::types::IngestParams::of(def);
        let mut types = s.dropped();
        types.retain(|&t| match params.mode(t) {
            Mode::Aggregate => true,
            Mode::Replace => def.is_manual(),
            Mode::Drop => false,
        });
        if !types.is_empty() {
            let out = stage_sync_in(&staging, &tag, max).map_err(anyhow::Error::from)?;
            let path = made.file.path().to_path_buf();
            let (file, n) = tokio::task::spawn_blocking(move || {
                let unwanted = |r: &Rule| types.contains(&r.rule_type);
                without_rules(&path, params.read(), &unwanted, out, max)
            })
            .await
            .map_err(|e| anyhow::anyhow!("the import failed: {e}"))??;
            made.file = file;
            left_out = n;
        }
    }
    match (target, existing) {
        (
            Target::NewManual {
                id,
                name,
                settings: q,
            },
            _,
        ) => {
            let s = made.settings.clone().unwrap_or_default();
            let id = id
                .or_else(|| (!s.id.is_empty()).then(|| s.id.clone()))
                .ok_or_else(|| invalid("a new manual feed needs an id (?id=)"))?;
            let def = new_manual_def(&id, name, &s, made.declared.as_ref(), made.settings.is_some(), &q)?;
            let body = crate::config::feed_live::feed_body(&def).map_err(anyhow::Error::from)?;
            let own_type = s.misp_type.clone();
            let (state, entries) = (state.clone(), made.entries);
            // Its client may go away between the two: a task of its own does both, so that no empty feed
            // is left behind.
            let saved = tokio::spawn(async move {
                let _upload = upload;
                create_with_file(&state, id, body, own_type, made.file, actor).await
            });
            let (feed, r) = saved.await.map_err(anyhow::Error::from)??;
            Ok(Imported {
                feed,
                created: true,
                version: Some(r.version),
                saved_at: r.saved_at,
                changed: r.changed,
                run_queued: false,
                entries,
                left_out,
                warnings: r.warnings,
            })
        }
        (
            Target::Existing {
                feed,
                replace,
                base_version,
                ..
            },
            Some(def),
        ) => {
            same_format(&def, &made, target_type.as_deref())?;
            if !def.is_manual() {
                let binding = super::store::ImportBinding {
                    format: def.format,
                    format_options: def.format_options,
                    misp_type: target_type,
                };
                return merge_provider(state, &def, source_gen, binding, made, left_out, upload).await;
            }
            // What a manual feed must still read alike when the import is stored: its format and
            // options, and the import's own MISP list type, held against the feed's applied one
            // as at its acceptance ([`same_format`], [`reads_alike_for_import`]).
            let binding = super::store::ImportBinding {
                format: def.format,
                format_options: def.format_options,
                misp_type: made.settings.as_ref().and_then(|s| s.misp_type.clone()),
            };
            let lock = state.feeds.save_lock(&feed);
            let _g = lock.lock().await;
            // The feed the import was checked against, still reading files alike, before its
            // base_version is: a feed deleted meanwhile is `404`, one created again or edited
            // `409` (`manual::observe`).
            let needs = manual::Needs::Reads(binding);
            let (current, base) = manual::observe(state, &feed, source_gen, needs).await?;
            match (&current, &base_version) {
                (None, None) => {}
                (Some(c), Some(b)) if &c.version == b => {}
                (Some(c), _) => {
                    return Err(SaveError::Conflict {
                        current: c.version.clone(),
                    });
                }
                (None, Some(_)) => {
                    return Err(SaveError::Conflict {
                        current: String::new(),
                    });
                }
            }
            let file = if replace {
                made.file
            } else {
                let cur = current.as_ref().map(|c| c.blake3.clone());
                let (st3, f3) = (staging.clone(), feed.clone());
                let data_dir = state.data_dir.clone();
                let imported = made.file;
                tokio::task::spawn_blocking(move || {
                    // The current file's text, as a file the merge reads (more than once for a
                    // warninglist).
                    let cur = match cur {
                        None => None,
                        Some(b3) => {
                            let mut text =
                                crate::blobs::open_text(&data_dir, &b3).map_err(anyhow::Error::from)?;
                            let mut w = stage_sync_in(&st3, &f3, u64::MAX).map_err(anyhow::Error::from)?;
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                let n = text.read(&mut buf).map_err(anyhow::Error::from)?;
                                if n == 0 {
                                    break;
                                }
                                w.write(&buf[..n]).map_err(anyhow::Error::from)?;
                            }
                            Some(w.finish().map_err(anyhow::Error::from)?)
                        }
                    };
                    let r = merge_files(
                        cur.as_ref().map(|c| c.path()),
                        imported.path(),
                        def.format,
                        &st3,
                        &f3,
                        max,
                    );
                    drop(imported);
                    r
                })
                .await
                .map_err(|e| anyhow::anyhow!("the merge failed: {e}"))??
            };
            let r = manual::store_and_check(state, &feed, file, current, base, actor).await?;
            Ok(Imported {
                feed,
                created: false,
                version: Some(r.version),
                saved_at: r.saved_at,
                changed: r.changed,
                run_queued: false,
                entries: made.entries,
                left_out,
                warnings: r.warnings,
            })
        }
        (Target::Existing { feed, .. }, None) => Err(SaveError::NotFound(feed)),
    }
}

/// How long a provider-feed merge waits for the feed's run in progress.
const IMPORT_WAIT: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Accepted imports a provider feed may hold waiting for their runs (README §2 Bounded; policy
/// choice): one, so imports and their blobs can't pile up while its run waits for a retry.
pub const MAX_WAITING_IMPORTS_PER_FEED: i64 = 1;
/// The blob bytes accepted imports waiting for their runs may hold in all, in download size caps
/// (`feeds.max_download_mib`; policy choice): four imports at the cap.
pub const MAX_WAITING_IMPORT_CAPS: u64 = 4;

/// Check the binding and waiting capacity using the caller's snapshot. Rows of this feed
/// left behind by a source edit will be removed at publication and consume no capacity here.
fn provider_import_refusal(
    c: &rusqlite::Connection,
    feed: &str,
    source_gen: Option<i64>,
    binding: &super::store::ImportBinding,
    size: u64,
) -> anyhow::Result<Option<SaveError>> {
    if !super::store::source_current(c, feed, source_gen)? || !reads_as(c, feed, binding)? {
        return Ok(Some(SaveError::Conflict {
            current:
                "the feed was deleted, created again or edited while the import was read; import it again"
                    .into(),
        }));
    }
    if super::store::format_edit_waits(c, feed, binding.format, &binding.format_options)? {
        return Ok(Some(SaveError::EditWaits));
    }
    if binding.format == FeedFormat::Suricata
        && crate::config::store::load_feed(c, feed)?
            .is_none_or(|d| !d.is_manual() && d.modes.suricata.mode == Mode::Replace)
    {
        return Ok(Some(SaveError::Conflict {
            current:
                "the feed's modes.suricata changed to replace while the import was read; switch modes.suricata to aggregate to merge originals, or to drop to ignore them"
                    .into(),
        }));
    }
    let waiting: i64 = c.query_row(
        "SELECT count(*) FROM feed_imports WHERE feed_id = ?1 AND source_gen IS ?2",
        rusqlite::params![feed, source_gen],
        |r| r.get(0),
    )?;
    if waiting >= MAX_WAITING_IMPORTS_PER_FEED {
        return Ok(Some(SaveError::Busy(
            "an earlier import into this feed is still waiting for its run",
        )));
    }
    let held: Option<i64> = c.query_row(
        "SELECT CASE WHEN count(*) = count(b.size) THEN coalesce(sum(b.size), 0) END
         FROM feed_imports i LEFT JOIN blobs b ON b.blake3 = i.blob
         WHERE i.feed_id <> ?1 OR i.source_gen IS ?2",
        rusqlite::params![feed, source_gen],
        |r| r.get(0),
    )?;
    let Some(held) = held else {
        return Ok(Some(SaveError::Busy(
            "the size of a waiting import could not be verified",
        )));
    };
    // Read the limit in the same snapshot as the queued bytes. A settings change can
    // commit between the admission check and publication of the compressed file.
    let stored_limit: Option<String> = c
        .query_row(
            "SELECT value_json FROM settings WHERE key = 'feeds.max_download_mib'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let limit_mib = stored_limit
        .and_then(|s| serde_json::from_str::<u32>(&s).ok())
        .unwrap_or_else(|| crate::settings::FeedsSettings::default().max_download_mib);
    let max_bytes = u64::from(limit_mib) * 1024 * 1024 * MAX_WAITING_IMPORT_CAPS;
    if crate::util::nonneg(held).saturating_add(size) > max_bytes {
        return Ok(Some(SaveError::Busy(
            "imports waiting for their runs already hold the disk space they may use",
        )));
    }
    Ok(None)
}

/// A merge into a provider feed (feeds.md §4) waits for the feed, checks its eligibility, then
/// compresses the file outside the database writer. Publication rechecks its binding and waiting
/// imports' bounds (README §2 Bounded: [`MAX_WAITING_IMPORTS_PER_FEED`],
/// [`MAX_WAITING_IMPORT_CAPS`]; else `503`, nothing stored), stores its file as a blob and
/// records it as a pending import (`feed_imports`) — so an accepted import survives a full heavy
/// lane and a restart — and queues its run. Its run deletes the record when stored; deleting the feed deletes it too.
async fn merge_provider(
    state: &SharedState,
    def: &FeedDef,
    source_gen: Option<i64>,
    binding: super::store::ImportBinding,
    made: Made,
    left_out: u64,
    upload: manual::Upload,
) -> Result<Imported, SaveError> {
    let deadline = tokio::time::Instant::now() + IMPORT_WAIT;
    loop {
        if state.feeds.acquire_for_import(&def.id) {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SaveError::Busy(
                "a check or run of the feed is still under way, which can be a slow download; nothing was \
                 imported, so try again later",
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    // Held: freed if anything below fails, or handed to the run.
    let hold = ImportHold {
        state: Some(state.clone()),
        feed: def.id.clone(),
    };
    let data_dir = state.data_dir.clone();
    let feed = def.id.clone();
    let b2 = binding.clone();
    let size = made.file.size();
    let lookup_feed = feed.clone();
    let refused = state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            provider_import_refusal(&tx, &lookup_feed, source_gen, &b2, size)
        })
        .await?;
    if let Some(why) = refused {
        return Err(why);
    }
    let (file, upload) = upload.compress(made.file).await?;
    // From here publication and submission belong to the same task. Once the writer
    // takes a job it will finish even if the HTTP caller disconnects.
    let state = state.clone();
    tokio::spawn(async move {
        let mut hold = hold;
        let adopted_at = state.clock.now_ts();
        let clock = state.clock.clone();
        let import = state
            .db
            .write(move |c| {
                // Drop the staging files before returning their byte reservation.
                let _upload = upload;
                let mut file = file;
                let tx = c.transaction()?;
                if let Some(why) = provider_import_refusal(&tx, &feed, source_gen, &binding, size)? {
                    return Ok::<_, anyhow::Error>(Err(why));
                }
                tx.execute(
                    "DELETE FROM feed_imports WHERE feed_id = ?1 AND source_gen IS NOT ?2",
                    rusqlite::params![feed, source_gen],
                )?;
                let blob = super::check::adopt(
                    &tx,
                    &data_dir,
                    &mut file,
                    crate::blobs::kind::DOWNLOAD,
                    &adopted_at,
                )?;
                let id = super::store::add_import(&tx, &feed, &blob, source_gen, &binding, &clock.now_ts())?;
                tx.commit()?;
                Ok(Ok(id))
            })
            .await??;
        hold.state = None;
        state.feeds.import_accepted(&hold.feed, import);
        state.feeds.submit(
            &state,
            &hold.feed,
            super::ingest::Work::Import { import, source_gen },
        );
        Ok::<_, SaveError>(())
    })
    .await
    .map_err(anyhow::Error::from)??;
    Ok(Imported {
        feed: def.id.clone(),
        created: false,
        version: None,
        saved_at: None,
        changed: true,
        run_queued: true,
        entries: made.entries,
        left_out,
        warnings: Vec::new(),
    })
}

/// True while `feed` reads files as a provider-feed merge was checked against (`b`): the same
/// format and effective `format_options`, and for a MISP warninglist the list type its applied
/// run had then. In the caller's transaction (the merge's acceptance).
pub(super) fn reads_as(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    Ok(reads_format_as(c, feed, b)?
        && (b.format != FeedFormat::MispWarninglist
            || super::store::applied_misp_type(c, feed)? == b.misp_type))
}

/// True while manual feed `feed` still takes an import checked as `b` says (`manual::Needs::Reads`):
/// the same format and effective `format_options`, and, `b.misp_type` being the import's own MISP
/// list type, the feed's applied list type, once known, the same, as at the import's acceptance
/// ([`same_format`]). A feed whose first run gives it its type meanwhile still takes an import
/// of that type, but no longer an untyped one. A merge also holds the import's type against the
/// current file's ([`merge_misp`]), which the write is stored only over (`manual::still_current`).
pub(super) fn reads_alike_for_import(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    if !reads_format_as(c, feed, b)? {
        return Ok(false);
    }
    if b.format != FeedFormat::MispWarninglist {
        return Ok(true);
    }
    Ok(
        match (b.misp_type.as_deref(), super::store::applied_misp_type(c, feed)?) {
            (Some(import), Some(applied)) => import == applied,
            (None, Some(_)) => false,
            (_, None) => true,
        },
    )
}

/// The format and effective `format_options` of `feed`'s stored row read files as `b`'s do.
fn reads_format_as(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    let fmt: Option<(String, String)> = c
        .query_row(
            "SELECT format, format_options_json FROM feeds WHERE id = ?1",
            [feed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(fmt.is_some_and(|(f, o)| {
        match (
            serde_json::from_value::<FeedFormat>(Value::String(f)).ok(),
            serde_json::from_str::<FormatOptions>(&o).ok(),
        ) {
            (Some(f), Some(o)) => FormatOptions::reads_alike(f, &o, b.format, &b.format_options),
            _ => false,
        }
    }))
}

/// Frees a feed an import took busy, unless its run took it over.
struct ImportHold {
    state: Option<SharedState>,
    feed: String,
}

impl Drop for ImportHold {
    fn drop(&mut self) {
        if let Some(s) = self.state.take() {
            s.feeds.release(&s, &self.feed);
        }
    }
}

/// The size of a feed's export and of the file it would make (the UI's warning).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ExportSize {
    pub entries: u64,
    /// Bytes of the JSON export, estimated.
    pub json_bytes: u64,
    /// Bytes of the file an import of it would make, estimated.
    pub file_bytes: u64,
    /// The download size cap the file must fit.
    pub file_cap: u64,
    /// The import body bound the JSON export must fit.
    pub body_cap: u64,
}

pub async fn export_size(state: &SharedState, feed: &str) -> anyhow::Result<ExportSize> {
    let f = feed.to_string();
    let reg = state.entries.registry().clone();
    let (n, raw): (u64, u64) = state
        .db
        .read(move |c| {
            // The accepted version, as an export lists it.
            let (entries_n, entries_raw) = match super::browse::accepted(&reg, c, &f)? {
                Some(v) => super::browse::size(&v).map_err(|e| super::browse::failed(&reg, &v, e))?,
                None => (0, 0),
            };
            let (sig_n, sig_raw): (i64, i64) = c.query_row(
                "SELECT count(*), coalesce(sum(length(raw)), 0) FROM feed_suricata_signatures WHERE feed_id = ?1",
                [&f],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok::<_, anyhow::Error>((
                entries_n.max(u64::try_from(sig_n).unwrap_or(0)),
                entries_raw.max(u64::try_from(sig_raw).unwrap_or(0)),
            ))
        })
        .await?;
    let (max, _) = manual::caps(state);
    Ok(ExportSize {
        entries: n,
        json_bytes: raw + n * 150,
        file_bytes: raw + n + n / 4 * 40,
        file_cap: max,
        body_cap: max.saturating_mul(BODY_FACTOR),
    })
}

/// What the name of an exported file takes of a feed's name, in bytes: file systems allow 255.
const MAX_FILE_STEM: usize = 200;

/// The name of a feed's exported file: the feed's own name as far as a file can have it, or its ID.
fn file_name(name: &str, id: &str, extension: &str) -> String {
    let mut stem = String::new();
    for c in name.chars() {
        let c = match c {
            // Not in a name on Windows, or a part of a path.
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            // These turn the order of the characters around, so that the name reads as another one.
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '_',
            c if c.is_whitespace() => ' ',
            c if c.is_control() => '_',
            c => c,
        };
        if stem.len() + c.len_utf8() > MAX_FILE_STEM {
            break;
        }
        stem.push(c);
    }
    // A leading dot hides the file.
    let stem = stem.trim_matches([' ', '.']);
    format!("{}.{extension}", if stem.is_empty() { id } else { stem })
}

/// The `Content-Disposition` of a download. `filename*` (RFC 6266, RFC 8187) has the whole name, and
/// `filename` an ASCII one for what doesn't read that.
pub fn disposition(filename: &str) -> String {
    const ENCODED: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_');
    let ascii: String = filename
        .chars()
        .map(|c| match c {
            // Some readers would take a `%` for an encoded character.
            '"' | '\\' | '%' => '_',
            ' '..='~' => c,
            _ => '_',
        })
        .collect();
    let whole = percent_encoding::utf8_percent_encode(filename, ENCODED);
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{whole}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misp_import_reads_only_type_evidence_from_the_applied_run() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut db = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = db.transaction().unwrap();
        crate::config::system::ensure(&tx, jiff::Timestamp::now(), dir.path()).unwrap();
        let feed = "manual-block";
        tx.execute(
            "UPDATE feeds SET format = 'misp-warninglist' WHERE id = ?1",
            [feed],
        )
        .unwrap();
        let def = crate::config::store::load_feed(&tx, feed).unwrap().unwrap();
        let binding = super::super::store::ImportBinding {
            format: def.format,
            format_options: def.format_options,
            misp_type: super::super::store::applied_misp_type(&tx, feed).unwrap(),
        };
        assert!(binding.misp_type.is_none());
        assert!(reads_as(&tx, feed, &binding).unwrap());

        let summary = super::super::types::ParseSummary {
            misp_type: Some("string".into()),
            ..Default::default()
        };
        tx.execute(
            "INSERT INTO feed_runs(feed_id, status, parse_json) VALUES (?1, 'accepted', ?2)",
            rusqlite::params![feed, serde_json::to_string(&summary).unwrap()],
        )
        .unwrap();
        assert!(!reads_as(&tx, feed, &binding).unwrap());
        tx.execute(
            "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
            rusqlite::params![feed, r#"{"misp_type":"string","lines":"old-shape"}"#],
        )
        .unwrap();
        assert!(!reads_as(&tx, feed, &binding).unwrap());
        for empty in [None, Some("{}")] {
            tx.execute(
                "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
                rusqlite::params![feed, empty],
            )
            .unwrap();
            assert!(reads_as(&tx, feed, &binding).unwrap());
        }
        tx.execute(
            "UPDATE feed_runs SET version = CAST(x'80' AS TEXT) WHERE feed_id = ?1",
            [feed],
        )
        .unwrap();
        assert!(reads_as(&tx, feed, &binding).unwrap());
        for bad in [
            "invalid",
            "[]",
            "null",
            r#"{"misp_type":17}"#,
            r#"{"misp_type":null,"misp_type":"string"}"#,
        ] {
            tx.execute(
                "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
                rusqlite::params![feed, bad],
            )
            .unwrap();
            assert!(reads_as(&tx, feed, &binding).is_err(), "{bad}");
        }
    }

    /// FP4 (feeds.md §4): a MISP merge joins the lists in order (duplicates collapse) and the
    /// maps (the earlier date wins, a date that parses over one that doesn't), streamed through a
    /// scratch database that is gone afterwards.
    #[test]
    fn misp_merges_stream_through_a_scratch_file_that_goes() {
        let d = tempfile::tempdir().unwrap();
        let cur = d.path().join("cur.json");
        std::fs::write(
            &cur,
            r#"{"type": "string", "list": ["a", "b"], "picket_first_seen": {"a": "2020-01-02", "b": "nope"}}"#,
        )
        .unwrap();
        let imp = d.path().join("imp.json");
        std::fs::write(
            &imp,
            r#"{"type": "string", "list": ["c", "a"], "picket_first_seen": {"a": "2019-05-05", "b": "2021-01-01", "c": "bad"}}"#,
        )
        .unwrap();
        let mut out = stage_sync_in(d.path(), "f", 1 << 20).unwrap();
        merge_misp(Some(&cur), &imp, d.path(), "f", 1 << 20, &mut out).unwrap();
        let f = out.finish().unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
        assert_eq!(v["type"], "string");
        assert_eq!(v["list"], json!(["a", "b", "c"]));
        assert_eq!(
            v["picket_first_seen"],
            json!({"a": "2019-05-05", "b": "2021-01-01", "c": "bad"})
        );
        let left: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("merge-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // Past the cap: refused, and the scratch file goes too.
        let mut out = stage_sync_in(d.path(), "f", 16).unwrap();
        assert!(merge_misp(Some(&cur), &imp, d.path(), "f", 16, &mut out).is_err());
        assert!(
            !std::fs::read_dir(d.path())
                .unwrap()
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .any(|n| n.starts_with("merge-"))
        );
    }

    #[test]
    fn headers_round_trip() {
        let s = ExportSettings {
            id: "f".into(),
            name: "My feed".into(),
            provider: Some("p".into()),
            format: FeedFormat::Plain,
            format_options: FormatOptions {
                domains_as: Some(DomainsAs::Subdomains),
                bare_ips: Some(BareIps::Ignore),
                literal_punycode: Some(true),
                all_as_dns: None,
                important_all_as_dns: None,
                strict_hostnames: true,
            },
            category: Category::Security,
            mixed_format_settings: true,
            ..Default::default()
        };
        let h = header_lines("!", &s, "2026-11-23T04:00:00Z");
        let back = read_header(format!("{h}! picket-first-seen: 2021-01-01\na.example\n").as_bytes())
            .unwrap()
            .unwrap();
        let b = settings_of(&back).unwrap();
        assert_eq!(b.name, "My feed");
        assert_eq!(b.format, FeedFormat::Plain);
        assert_eq!(b.format_options, s.format_options);
        assert_eq!(b.category, Category::Security);
        assert!(b.mixed_format_settings);
        assert!(
            read_header("a.example\n".as_bytes()).unwrap().is_none(),
            "a plain list has no header"
        );
    }

    #[test]
    fn an_export_is_named_after_its_feed() {
        let name = |feed: &str| file_name(feed, "feed-1", "txt");
        for (feed, file) in [
            ("My feed", "My feed.txt"),
            ("a \"b\"/../c\\d", "a _b__.._c_d.txt"),
            ("../.hidden", "_.hidden.txt"),
            (" .profile. ", "profile.txt"),
            ("one\r\nSet-Cookie: x\u{7f}", "one  Set-Cookie_ x_.txt"),
            ("list\u{202e}gpj", "list_gpj.txt"),
            ("Größe 日本", "Größe 日本.txt"),
            ("...", "feed-1.txt"),
            (" ", "feed-1.txt"),
        ] {
            assert_eq!(name(feed), file, "{feed:?}");
        }
        // Cut between characters.
        assert_eq!(name(&"日".repeat(128)), format!("{}.txt", "日".repeat(66)));
    }

    #[test]
    fn a_disposition_is_one_header_value_for_every_file_name() {
        assert_eq!(
            disposition("Größe 100%.json"),
            "attachment; filename=\"Gr__e 100_.json\"; filename*=UTF-8''Gr%C3%B6%C3%9Fe%20100%25.json"
        );
        for file in [
            "a\"; filename=\"b",
            "a\\",
            "a\r\nb: c",
            "a'b;c,d\u{0}",
            "\u{1f600}\u{7f}",
        ] {
            let header = disposition(file);
            assert_eq!(header.matches('"').count(), 2, "{header:?}");
            assert!(header.bytes().all(|b| (b' '..=b'~').contains(&b)), "{header:?}");
            let whole = header.split("filename*=UTF-8''").nth(1).unwrap();
            let read = percent_encoding::percent_decode_str(whole).decode_utf8().unwrap();
            assert_eq!(read, file);
        }
    }

    /// A header line no export writes: the settings after it would be lost without a word.
    #[test]
    fn a_header_line_past_the_line_limit_is_refused() {
        let header = |modes: usize| {
            format!(
                "! picket-feed-export: 1\n! feed: f\n! modes: {{\"x\": \"{}\"}}\n! category: security\n",
                "a".repeat(modes)
            )
        };
        let read = |text: &str| read_header(text.as_bytes());
        assert_eq!(read(&header(1000)).unwrap().unwrap()["category"], "security");
        let e = read(&header(DEFAULT_MAX_LINE_LEN)).unwrap_err();
        assert!(e.contains("longer than 65536 bytes"), "{e}");
        assert!(read(&header(DEFAULT_MAX_LINE_LEN).replace("! modes", "  ! modes")).is_err());
        // The list below the header, and a list that isn't an export, may have such a line.
        let long = "a".repeat(DEFAULT_MAX_LINE_LEN + 1);
        let v = read(&format!(
            "! picket-feed-export: 1\n! feed: f\n! picket-first-seen: none\n{long}\n"
        ))
        .unwrap();
        assert_eq!(v, Some(json!({"id": "f"})));
        assert_eq!(read(&format!("! {long}\n! picket-feed-export: 1\n")), Ok(None));
    }

    /// A line that no feed reads stays as it is, and so do the line ends.
    #[test]
    fn lines_past_the_line_limit_are_copied() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("list.txt");
        let dns = |r: &Rule| r.rule_type == RuleType::Dns;
        let without = |text: &str, max: u64| {
            std::fs::write(&path, text).unwrap();
            let out = stage_sync_in(d.path(), "f", max).unwrap();
            let (file, n) = without_rules(&path, Default::default(), &dns, out, max)?;
            Ok::<_, SaveError>((std::fs::read_to_string(file.path()).unwrap(), n))
        };
        // The longest line a feed reads gives its rule.
        let rule = |len: usize| {
            let option = "$denyallow=";
            let mut line = format!("||a.example^{option}");
            while line.len() + 10 < len {
                line.push_str("b.example|");
            }
            line.push_str(&"c".repeat(len - line.len()));
            line
        };
        let longest = rule(DEFAULT_MAX_LINE_LEN);
        let huge = "0.0.0.0 b.example ".repeat(20_000);
        for (long, end) in [
            (&huge, "\n"),
            (&huge, "\r\n"),
            (&huge, ""),
            (&rule(DEFAULT_MAX_LINE_LEN + 1), "\n"),
        ] {
            let text = format!("||one.example^\n##.ad\r\n{longest}\n{long}{end}");
            let text = if end.is_empty() {
                text
            } else {
                text + "||two.example^\n##.last"
            };
            let last = if end.is_empty() { "" } else { "##.last" };
            let want = format!("##.ad\r\n{long}{end}{last}");
            let removed = if end.is_empty() { 2 } else { 3 };
            assert!(without(&text, want.len() as u64).unwrap() == (want.clone(), removed));
            assert!(
                without(&text, want.len() as u64 - 1).is_err(),
                "past the size limit"
            );
        }
    }

    /// #136: an import's binding against its feed as a transaction reads it. A MISP list type
    /// that differs, or evidence of it that can't be read, refuses the import; a database
    /// error is an error (the transaction rolls back), never a refusal.
    #[test]
    fn a_binding_is_refused_on_other_settings_and_fails_on_a_database_error() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        crate::config::system::ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        let feed = "manual-block";
        let sgen = crate::feeds::store::new_source_gen(&tx, feed).unwrap();
        let options = FormatOptions::default();
        let import = |misp_type: Option<&str>| crate::feeds::store::PendingImport {
            id: 1,
            feed: feed.into(),
            blob: String::new(),
            source_gen: Some(sgen),
            binding: crate::feeds::store::ImportBinding {
                format: FeedFormat::MispWarninglist,
                format_options: options,
                misp_type: misp_type.map(Into::into),
            },
        };
        let check = |tx: &rusqlite::Transaction<'_>, misp_type: Option<&str>, format: FeedFormat| {
            crate::feeds::ingest::import_binding_refusal(
                tx,
                &import(misp_type),
                format,
                &options,
                Mode::Replace,
            )
        };
        let misp = FeedFormat::MispWarninglist;
        let refused = |r: rusqlite::Result<Option<&'static str>>, says: &str| {
            let why = r.unwrap().unwrap_or_else(|| panic!("refused: {says}"));
            assert!(why.contains(says), "{why}");
        };
        assert_eq!(check(&tx, None, misp).unwrap(), None, "no applied run: no type");
        tx.execute(
            r#"INSERT INTO feed_runs(id, feed_id, status, kind, parse_json) VALUES (10, ?1, 'accepted', 'download', '{"misp_type":"string"}')"#,
            [feed],
        )
        .unwrap();
        assert_eq!(check(&tx, Some("string"), misp).unwrap(), None);
        refused(check(&tx, None, misp), "MISP list type changed");
        refused(check(&tx, Some("cidr"), misp), "MISP list type changed");
        refused(check(&tx, Some("string"), FeedFormat::Plain), "format");
        let read_as = |format: FeedFormat| {
            let def = FeedDef {
                format,
                ..FeedDef::default()
            };
            serde_json::to_string(&crate::feeds::types::IngestParams::of(&def)).unwrap()
        };
        for (format, waits) in [(FeedFormat::Plain, true), (misp, false)] {
            tx.execute(
                "UPDATE feed_runs SET params_json = ?1 WHERE id = 10",
                [read_as(format)],
            )
            .unwrap();
            match waits {
                true => refused(check(&tx, Some("string"), misp), "waits"),
                false => assert_eq!(check(&tx, Some("string"), misp).unwrap(), None),
            }
        }
        tx.execute("UPDATE feed_runs SET parse_json = NULL WHERE id = 10", [])
            .unwrap();
        assert_eq!(check(&tx, None, misp).unwrap(), None, "a null summary: no type");
        for unreadable in ["CAST(x'80' AS TEXT)", "'not a summary'"] {
            tx.execute(
                &format!("UPDATE feed_runs SET parse_json = {unreadable} WHERE id = 10"),
                [],
            )
            .unwrap();
            refused(check(&tx, Some("string"), misp), "cannot be read");
        }
        tx.execute_batch("DROP TABLE feed_runs").unwrap();
        let e = check(&tx, Some("string"), misp).unwrap_err();
        assert!(!crate::feeds::ingest::unreadable_value(&e), "{e}");
    }
}
