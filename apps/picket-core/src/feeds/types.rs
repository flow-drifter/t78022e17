//! Types the feed modules share: per-type counts, the parameters an ingest uses, run kinds and
//! statuses, and the parse summary a run keeps (storage.md §3 `feed_runs`).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::model::{
    FeedDef, FeedFormat, FormatOptions, Mode, Modes, PolicyOption, ReachOption, RulePolicy, UpdateGates,
};

/// A count per rule type (`added_json`, `removed_json`, `total_json`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TypeCounts {
    pub dns: u64,
    pub ip: u64,
    pub browser: u64,
}

impl TypeCounts {
    pub fn get(&self, t: picket_rules::RuleType) -> u64 {
        match t {
            picket_rules::RuleType::Dns => self.dns,
            picket_rules::RuleType::Ip => self.ip,
            picket_rules::RuleType::Browser => self.browser,
        }
    }

    pub fn get_mut(&mut self, t: picket_rules::RuleType) -> &mut u64 {
        match t {
            picket_rules::RuleType::Dns => &mut self.dns,
            picket_rules::RuleType::Ip => &mut self.ip,
            picket_rules::RuleType::Browser => &mut self.browser,
        }
    }

    pub fn add(&mut self, t: picket_rules::RuleType, n: u64) {
        let c = self.get_mut(t);
        *c = c.saturating_add(n);
    }

    pub fn total(&self) -> u64 {
        self.dns.saturating_add(self.ip).saturating_add(self.browser)
    }
}

/// What an ingest reads a blob with (feeds.md §3 "Editing a feed": a change to any of these
/// re-ingests the latest applied blob), plus the gates it was judged by.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IngestParams {
    /// The options the format has, with their defaults filled in.
    #[serde(flatten)]
    pub format_options: FormatOptions,
    /// The files come from a provider. A manual feed's hosts rows are read as their author wrote
    /// them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub downloaded: bool,
    /// The stored view can still contain entries from another hostname policy after a
    /// partial merge. Carried by the accepted run until a full listing reconciles it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) mixed_hostname_policies: bool,
    /// The stored view can still contain entries from another format or effective
    /// options after a partial merge. Carried by the accepted run until
    /// a full listing reconciles it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) mixed_format_settings: bool,
    /// Oldest source run eligible for rebuild after a full listing replaced all entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) replay_from: Option<u64>,
    pub format: FeedFormat,
    pub modes: Modes,
    /// With every option filled in.
    pub rule_policy: RulePolicy,
    pub update_gates: UpdateGates,
}

pub fn to_rules_format(format: FeedFormat) -> picket_rules::formats::Format {
    match format {
        FeedFormat::Adblock => picket_rules::formats::Format::Adblock,
        FeedFormat::Hosts => picket_rules::formats::Format::Hosts,
        FeedFormat::Plain => picket_rules::formats::Format::Plain,
        FeedFormat::MispWarninglist => picket_rules::formats::Format::MispWarninglist,
        FeedFormat::Suricata => picket_rules::formats::Format::Suricata,
    }
}

impl IngestParams {
    pub fn of(f: &FeedDef) -> Self {
        Self {
            format_options: f.format_options.effective(f.format),
            downloaded: !f.is_manual(),
            mixed_hostname_policies: false,
            mixed_format_settings: false,
            replay_from: None,
            format: f.format,
            modes: f.modes.clone(),
            rule_policy: f.rule_policy.resolved(f.is_manual()),
            update_gates: f.update_gates.clone(),
        }
    }

    /// True when a blob read with `self` and with `other` gives different entries.
    pub fn reads_differently(&self, other: &IngestParams) -> bool {
        self.format_changed(other) || self.modes != other.modes || self.rule_policy != other.rule_policy
    }

    /// True when `other` reads a file in another format or with other effective format options
    /// (one left out is its default, #195).
    pub fn format_changed(&self, other: &IngestParams) -> bool {
        !FormatOptions::reads_alike(
            self.format,
            &self.format_options,
            other.format,
            &other.format_options,
        )
    }

    /// [`Self::format_changed`] but for `strict_hostnames`, which is tracked separately for
    /// export.
    pub(super) fn format_or_coverage_changed(&self, other: &IngestParams) -> bool {
        let opts = |p: &IngestParams| FormatOptions {
            strict_hostnames: false,
            ..p.format_options
        };
        !FormatOptions::reads_alike(self.format, &opts(self), other.format, &opts(other))
    }

    /// True when the stored view can hold entries read with other format settings.
    pub(super) fn mixed_settings(&self) -> bool {
        self.mixed_hostname_policies || self.mixed_format_settings
    }

    /// The options that may have made entries reach below what a line names: those set, or any
    /// where other settings were in use before an import.
    pub fn reaching(&self) -> BTreeSet<ReachOption> {
        let mut out = self.format_options.reaching(self.format);
        if self.mixed_format_settings {
            out.insert(ReachOption::DomainsAs);
            if self.format == FeedFormat::Adblock {
                out.extend([ReachOption::AllAsDns, ReachOption::ImportantAllAsDns]);
            }
        }
        out
    }

    pub fn mode(&self, t: picket_rules::RuleType) -> Mode {
        match t {
            picket_rules::RuleType::Dns => self.modes.dns.mode,
            picket_rules::RuleType::Ip => self.modes.ip.mode,
            picket_rules::RuleType::Browser => self.modes.browser.mode,
        }
    }

    pub fn expire_after(&self, t: picket_rules::RuleType) -> Option<std::time::Duration> {
        let spec = match t {
            picket_rules::RuleType::Dns => &self.modes.dns,
            picket_rules::RuleType::Ip => &self.modes.ip,
            picket_rules::RuleType::Browser => &self.modes.browser,
        };
        (spec.mode == Mode::Aggregate)
            .then(|| spec.expire_after.map(|d| d.as_duration()))
            .flatten()
    }

    /// Mode for original Suricata signatures (`suricata` feeds only).
    pub fn suricata_mode(&self) -> Mode {
        if self.format == FeedFormat::Suricata {
            self.modes.suricata.mode
        } else {
            Mode::Drop
        }
    }

    /// Aggregate expiry duration for original Suricata signatures (`suricata` feeds only).
    pub fn suricata_expire_after(&self) -> Option<std::time::Duration> {
        (self.format == FeedFormat::Suricata && self.modes.suricata.mode == Mode::Aggregate)
            .then(|| self.modes.suricata.expire_after.map(|d| d.as_duration()))
            .flatten()
    }

    /// The picket-rules form of the feed's `rule_policy`.
    pub fn policy(&self) -> picket_rules::policy::RulePolicy {
        let c = |o: Option<PolicyOption>| match o {
            Some(PolicyOption::Keep) => picket_rules::policy::Choice::Keep,
            _ => picket_rules::policy::Choice::Drop,
        };
        picket_rules::policy::RulePolicy {
            redirects: c(self.rule_policy.redirects),
            client_rules: c(self.rule_policy.client_rules),
            browser_changes: c(self.rule_policy.browser_changes),
        }
    }

    /// How the parser reads the feed's files.
    pub fn read(&self) -> picket_rules::formats::ReadOptions {
        self.format_options.read(self.downloaded)
    }

    pub fn rules_format(&self) -> picket_rules::formats::Format {
        to_rules_format(self.format)
    }
}

/// What made a run (`feed_runs.kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RunKind {
    /// A download from a provider.
    Download,
    /// Content saved in the manual feed editor.
    Save,
    /// The latest applied blob read again after a `format`, `format_options`, `modes` or
    /// `rule_policy` edit.
    Reingest,
    /// The latest applied blob read again because core's parser changed.
    Replay,
    /// The hourly sweep that closed expired `aggregate` entries.
    Expire,
    /// An import merged into a provider feed: never the provider's `last`, never
    /// confirmed, compared with a download or re-ingested, and no change for the model.
    Import,
    /// The repair of a feed whose stored entries were damaged on disk: what could still be
    /// read, with the feed's kept downloads applied again. Its entries are not new: no gate
    /// judges it and nothing is attributed to it.
    Rebuild,
}

impl RunKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Save => "save",
            Self::Reingest => "reingest",
            Self::Replay => "replay",
            Self::Expire => "expire",
            Self::Import => "import",
            Self::Rebuild => "rebuild",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "save" => Self::Save,
            "reingest" => Self::Reingest,
            "replay" => Self::Replay,
            "expire" => Self::Expire,
            "import" => Self::Import,
            "rebuild" => Self::Rebuild,
            _ => Self::Download,
        }
    }
}

/// A run's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Accepted,
    Held,
    Rejected,
    EntriesExpired,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Held => "held",
            Self::Rejected => "rejected",
            Self::EntriesExpired => "entries_expired",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "held" => Self::Held,
            "rejected" => Self::Rejected,
            "entries_expired" => Self::EntriesExpired,
            _ => Self::Accepted,
        }
    }
}

/// What a run's parse found, kept on the run (the UI shows the first parse errors).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ParseSummary {
    /// IANA root snapshot used for public delegation diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_snapshot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suffix_snapshot: Option<String>,
    pub lines: u64,
    pub rule_lines: u64,
    pub errors: u64,
    /// Rules dropped on purpose (parse warnings), by reason.
    pub warnings: BTreeMap<String, u64>,
    /// The first few rules dropped on purpose for each reason: line, reason, text (cut).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warning_samples: Vec<ErrorSample>,
    /// Entries the parser emitted per type, before modes and `rule_policy`.
    pub entries: TypeCounts,
    /// Distinct entries kept after modes, `rule_policy` and duplicates.
    pub kept: u64,
    /// The first parse errors: line, reason, text (cut).
    pub error_samples: Vec<ErrorSample>,
    /// None of its rule lines gives a DNS or IP rule, and it doesn't look like a list for browsers: it
    /// may be in a format Picket doesn't read.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub nothing_for_dns: bool,
    /// The files the list includes (`!#include`), which are not fetched: their rules are missing.
    #[serde(skip_serializing_if = "Includes::is_empty")]
    pub includes: Includes,
    /// The names `format_options.domains_as` applies to.
    #[serde(skip_serializing_if = "BareNames::is_empty")]
    pub bare_names: BareNames,
    /// The lines `format_options.bare_ips` applies to, kept or ignored.
    #[serde(skip_serializing_if = "is_zero")]
    pub bare_ips: u64,
    /// The names of `||name^` rules with `$all`, `$document` or `$popup`, which `format_options.all_as_dns` and
    /// `important_all_as_dns` apply to.
    #[serde(skip_serializing_if = "AllRules::is_empty")]
    pub all_rules: AllRules,
    /// Rules kept that are worth a look, by reason (`BroadBrowser`: a browser rule with no
    /// restriction whose pattern matches most requests; `ClientNeverMatches`, `TagNeverMatches`: a
    /// `$client` value that is no address, range or MAC, a `$ctag` value no profile had; `RangeException`: an
    /// exception of a range of addresses, which exempts none). They are entries like any other.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub notices: BTreeMap<String, u64>,
    /// The first few of those rules for each reason: line, reason, text (cut).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notice_samples: Vec<ErrorSample>,
    /// An `adblock` list's `! Expires:` in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_secs: Option<u64>,
    /// A `misp-warninglist` file's list `type` (another type replaces the feed's
    /// entries; exports and imports carry it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub misp_type: Option<String>,
    /// An import into a provider feed: the entries of types it skipped (not `aggregate`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_skipped: Option<TypeCounts>,
    /// A `rebuild` run: what the damaged files still gave. The other fields are then the parse
    /// of the feed's newest kept download, which the rebuild applied again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuild: Option<RebuildSummary>,
    /// A run that read the feed with another parser version than its entries: what changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplaySummary>,
}

/// The files a list includes (`!#include filters-2020.txt`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Includes {
    /// How many.
    pub files: u64,
    /// The first few files, as written (cut).
    pub names: Vec<String>,
}

impl Includes {
    pub fn is_empty(&self) -> bool {
        self.files == 0
    }
}

/// The bare names of a file: what `format_options.domains_as` decides, whichever it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BareNames {
    /// Names that match their subdomains too with `subdomains`.
    pub names: u64,
    /// Single labels and public suffixes, which match exactly with either setting.
    pub suffixes: u64,
    /// The first few of `names`.
    pub samples: Vec<String>,
    /// The first few of `suffixes`.
    pub suffix_samples: Vec<String>,
}

/// The names of a file's `||name^` rules with `$all`, `$document` or `$popup`, and of exceptions with `$all`: what `format_options.all_as_dns` and
/// `important_all_as_dns` block or exempt in DNS too, with everything below each name and what has it as
/// a CNAME target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AllRules {
    /// Rules without `$important` (`all_as_dns`).
    pub names: u64,
    /// Blocks with it (`important_all_as_dns`): only an exception that is important too undoes one.
    pub important: u64,
    /// Exceptions with it, which either option turns on, once for both.
    #[serde(skip_serializing_if = "is_zero")]
    pub important_exceptions: u64,
    /// The first few of `names`.
    pub samples: Vec<String>,
    /// The first few of `important`.
    pub important_samples: Vec<String>,
    /// The first few of `important_exceptions`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub important_exception_samples: Vec<String>,
}

impl AllRules {
    pub fn is_empty(&self) -> bool {
        self.names == 0 && self.important == 0 && self.important_exceptions == 0
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl BareNames {
    pub fn is_empty(&self) -> bool {
        self.names == 0 && self.suffixes == 0
    }
}

/// What reading a feed with a new parser changes (`ParseSummary::replay`): a few of the DNS and
/// IP rules it adds and removes (the run has the counts), and those that let more through.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ReplaySummary {
    pub added: Vec<RuleChange>,
    pub removed: Vec<RuleChange>,
    /// Changes that let more pass or skip a lookup, given the bundles that hold the feed.
    pub widened: u64,
    pub widened_samples: Vec<RuleChange>,
    /// What `widened` was judged by.
    pub scope: ReplayScope,
}

/// Where the rules of a feed can let something through that Picket would block or check, by the
/// bundles that hold it. A rule type is `dns`, `ip` or `browser`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ReplayScope {
    /// The rule types an allow bundle takes: each rule lets what it matches pass.
    pub allows: Vec<String>,
    /// The rule types an ignore bundle takes: each rule ends the blocks of what it names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignores: Vec<String>,
    /// The rule types a block bundle takes: an exception does.
    pub blocks: Vec<String>,
    /// The rule types a lookup exclusion takes: a name such a rule matches is not looked up. `ip`
    /// counts for the address rules that match names too (`||192.0.2.1^`).
    pub excludes: Vec<String>,
    /// The allow bundles, ignore bundles and lookup exclusions, then the block bundles.
    pub bundles: Vec<String>,
}

/// A rule a new parser adds or removes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleChange {
    /// `dns` or `ip`.
    pub rule_type: String,
    /// The line as written (cut).
    pub line: String,
    /// The name, pattern or address the rule matches (cut).
    pub value: String,
    /// How: `name`, `subdomains`, `name_and_subdomains`, or the rule's kind (`pattern`, `regex`,
    /// `ip_range`, …).
    pub matches: String,
}

/// What a rebuild of a feed's stored entries found and did (`ParseSummary::rebuild`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RebuildSummary {
    /// What was wrong with the stored files.
    pub why: String,
    /// Records the damaged files held, and how many of them could still be read.
    pub records_expected: u64,
    pub records_read: u64,
    /// The feed's entries before the damage, and how many of them were read back.
    pub entries_before: u64,
    pub entries_read: u64,
    /// Kept downloads applied again, the newest among them.
    pub downloads: u64,
    /// Kept downloads left out because they are gone or cannot be read (damaged, or their text
    /// fails its hash check), or because a parser replay follows, which reads the newest.
    pub downloads_skipped: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorSample {
    pub line_no: u64,
    pub reason: String,
    pub text: String,
}

impl ErrorSample {
    fn from_parse(e: &picket_rules::formats::ErrorSample) -> Self {
        Self {
            line_no: e.line_no,
            reason: e.reason.clone(),
            text: crate::util::sanitize_for_message(&e.text, 200),
        }
    }
}

impl ParseSummary {
    pub fn from_stats(s: &picket_rules::formats::ParseStats) -> Self {
        Self {
            lines: s.lines,
            rule_lines: s.rule_lines,
            errors: s.errors,
            warnings: s.warning_reasons.clone(),
            warning_samples: s.warning_samples.iter().map(ErrorSample::from_parse).collect(),
            entries: TypeCounts {
                dns: s.entries.dns,
                ip: s.entries.ip,
                browser: s.entries.browser,
            },
            kept: 0,
            error_samples: s.error_samples.iter().map(ErrorSample::from_parse).collect(),
            nothing_for_dns: s.nothing_for_dns,
            includes: Includes {
                files: s.includes.files,
                names: s
                    .includes
                    .names
                    .iter()
                    .map(|n| crate::util::sanitize_for_message(n, 200))
                    .collect(),
            },
            bare_names: BareNames {
                names: s.bare_names.names,
                suffixes: s.bare_names.suffixes,
                samples: s.bare_names.samples.clone(),
                suffix_samples: s.bare_names.suffix_samples.clone(),
            },
            bare_ips: s.bare_ips,
            all_rules: AllRules {
                names: s.all_rules.names,
                important: s.all_rules.important,
                important_exceptions: s.all_rules.important_exceptions,
                samples: s.all_rules.samples.clone(),
                important_samples: s.all_rules.important_samples.clone(),
                important_exception_samples: s.all_rules.important_exception_samples.clone(),
            },
            root_snapshot: s
                .notices
                .contains_key("UndelegatedTld")
                .then(|| crate::psl::root_version().to_owned()),
            suffix_snapshot: s
                .notices
                .contains_key("UnknownPublicSuffix")
                .then(|| crate::psl::suffix_version().to_owned()),
            notices: s.notices.clone(),
            notice_samples: s.notice_samples.iter().map(ErrorSample::from_parse).collect(),
            expires_secs: s.expires_secs,
            misp_type: None,
            import_skipped: None,
            rebuild: None,
            replay: None,
        }
    }

    /// errors ÷ non-empty, non-comment lines (feeds.md §5).
    pub fn error_ratio(&self) -> f64 {
        if self.rule_lines == 0 {
            if self.errors == 0 { 0.0 } else { 1.0 }
        } else {
            self.errors as f64 / self.rule_lines as f64
        }
    }
}

/// Counts of rules `rule_policy` dropped, per option (`policy_dropped_json`).
pub type PolicyCounts = BTreeMap<String, u64>;

/// The storage name of a picket-rules policy option.
pub fn option_name(o: picket_rules::policy::PolicyOption) -> &'static str {
    match o {
        picket_rules::policy::PolicyOption::Redirects => "redirects",
        picket_rules::policy::PolicyOption::ClientRules => "client_rules",
        picket_rules::policy::PolicyOption::BrowserChanges => "browser_changes",
    }
}
