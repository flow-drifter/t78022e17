//! The schemas of `core.db` and `metrics.db` (storage.md §3, §5): one baseline each, which `init`
//! creates whole, and the version check `run` and the offline commands make before opening them.
//!
//! Each file records its schema version in `PRAGMA user_version`. A file of a supported release's schema is
//! upgraded once, when a new release starts for the first time ([`super::upgrade`]). Everything else reads
//! only the version this binary was built with, and refuses another before core opens the file: exit 78,
//! naming the file, both versions and what to do. An instance backup of a supported release is upgraded as
//! it is restored (`recovery::candidate`).
//! A missing `metrics.db` is created empty: it only holds chart data, which a recovery leaves out
//! too. It is built whole under another name and renamed into place ([`publish_metrics`]), so a
//! start that stops part way never leaves a `metrics.db` without its schema. One that is
//! demonstrably empty ([`classify_metrics`]: what an older start left when it stopped between
//! creating the file and its schema, and nothing else) is replaced the same way rather than
//! refused; one whose WAL or journal may hold committed rows, or any other file that isn't this
//! release's database, is refused and left as it is.
//!
//! **Changing a schema:** edit [`CORE`]'s or [`METRICS`]'s SQL, bump its version, and extend or add the
//! upgrade step from the last released schema ([`super::upgrade`] says how). Tables are `STRICT` (a test
//! checks it), and `tests` lists every table, so a table added or dropped shows in the change.
//!
//! Timestamps are TEXT in RFC 3339 with microseconds and `Z` (`util::ts`), which sorts in time
//! order. `metrics.db` keeps `ts` as INTEGER Unix milliseconds for cheap binning.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;

use super::evidence::{self, HEADER_LEN, SQLITE_HEADER, side_files};
use super::upgrade::{Step, Table};
use super::{DbOptions, open_connection};
use crate::error::ExitError;

/// One database file's schema.
#[derive(Clone, Copy, Debug)]
pub struct Schema {
    /// The file name, for messages.
    pub name: &'static str,
    /// What `PRAGMA user_version` holds in a file of this schema.
    pub version: u32,
    /// Every table and index.
    pub sql: &'static str,
    /// The way here from the schemas of supported releases, oldest first.
    pub steps: &'static [Step],
}

/// `core.db`. Version 8 was the first baseline: versions 1 to 7 were the migration steps of
/// development builds before it, refused like any other version. 9: the IP index is partial
/// (#149), and bundles carry an incarnation (#168). 10: an `install_now` request records the
/// release a downgrade was asked from (#184), an edge's status keeps its interface report
/// (#125), and a named config remembers the id the edge reported it under (#119). 11: the LAN CA
/// keeps one root, with no `retired_at` and no `lanca_served` table (#160), and
/// `lookup_unrecorded` holds the answers no query record holds (#186). 12: feed entries are in
/// segment files, so `feed_entries` and `feed_entry_undo` are gone, and the control rows of the
/// feed stores (`store_seq`, `entry_ids`, `feed_store`, `feed_segments`) and the id range a run
/// reserved (`feed_runs.first_id`, `id_count`) are here (#149). 13: compiled key sets and address
/// runs are in key-set files that `bundle_store` names, and a build's work tables are in a work
/// file of its own, so `bundle_keys`, `bundle_ip_ranges` and every `bundle_build_*` table but
/// `bundle_build_blobs` are gone (#149); and what the redesigned UI needs (docs/decisions/0070):
/// an alert counts the history rows it dropped, the journal is indexed by object, a waiting feed
/// run records how its wait ended, a feed keeps its discovery review, a pair of block and
/// reference bundle keeps how its safety check ended, and an edge's grants of temporary allows
/// are kept until the edge reports them. Version 14 records DNSSEC rows waiting for an edge.
/// 15 and 16: #153's bundle overlay and verdict-set storage (steps 2b and 2c). 17: delivery in
/// separate channels (decision record 0131): an edge's manifests, secrets envelopes and secrets
/// key are kept, a config is stored as served, a secret has a revision, a request can be
/// retired, and `edge_named` no longer keeps `active_as`. Version 18 applies the terminology
/// column renames for feed update gates, safety checks, bundle purpose and lookup timing (#246).
/// Version 19 adds `activation_windows` for core's transition replay check (#153 step 6b).
/// Version 20 adds `feed_provider_state.schedule_dirty` so pending trigger-edit schedule updates
/// survive a restart if persistence fails. Version 21 retains Core-clock async lookup waterfalls.
/// Version 22 stores reusable outbound proxies and provider route selections.
/// Version 23 distinguishes successive SQS triggers with identical settings.
/// Version 24: the transition replay takes every query of a window whatever the query log keeps
/// (decision record 0043), so `activation_windows` drops its coverage flags
/// (`allow_coverage_zero`, `allow_coverage_zero_profiles_json`, `logging_off_profiles_json`),
/// counts the transition-only records kept and not kept, as `activation_query_bounds` does before
/// the window exists, and records the transition-only rows a checked window still has to delete.
/// Version 25 stores a lookup provider's intent (`lookup_providers.intent_json`): its typed
/// columns hold the effective definition, refreshed at each start (#12, decision record 0220).
/// It also stores named trust stores (`trust_stores`), which upstreams, feed providers and lookup
/// providers reference by id (`trust_store_id`) instead of holding PEM text (#11).
/// Version 26: a trust store records whether Mozilla's roots are trusted beside its certificates
/// (`trust_stores.mozilla_roots`, #73), and a DNSSEC row waits for a member of the audit's group
/// rather than an edge (`dnssec_queue.waiting_upstream`, #72).
/// Version 27 stores a feed provider's and a feed's intent (`feed_providers.preset_json` and
/// `intent_json`, `feeds.intent_json`): their typed columns hold the effective definition,
/// refreshed at each start (#70, decision record 0220).
/// Version 28: instance backups and restart-based recovery replace the live config restore
/// (decision record 0240), so `dataset` names the dataset the file holds, and `restore_holds`,
/// `restore_pending` and `restore_applied` are gone.
/// Version 29 stores a profile's and an edge's intent (`profiles.intent_json`,
/// `edges.intent_json`): `body_json` and `settings_json` hold the effective definition, refreshed
/// at each start (#71, decision record 0220).
/// Version 30: a bundle's build row records the incarnation it belongs to and counts its build
/// attempts, a tiering dry run records the incarnation and run it belongs to, and
/// `config_revision` counts saved configuration changes (#148).
/// Version 31: an upstream group records its effective route (`upstream_groups.proxy_id`, #66).
/// Version 32: a lookup provider records its effective routes (`lookup_providers.proxy_id`,
/// `dns_group_id`, #66).
/// Version 33: a bundle has a description (`bundles.description`, #315).
/// Version 34: SQS queues are objects of their own (`sqs_queues`, `sqs_queue_state`) that feed
/// providers subscribe to (#322); a provider keeps its last nudge (`last_nudge_at`,
/// `last_nudge_message`), and `trigger_state_json` is gone.
/// Version 35: `crosscheck_queue` and `crosscheck_seen` are keyed by check too (#273).
/// Version 36: edge releases name the manifest and its three executable blobs.
/// Version 37: the UniFi integration (#729): the controller (`unifi_controller`), its reads
/// (`unifi_reads`), each site's last complete read (`unifi_sites`), bindings of networks, client
/// groups and device tags to profiles (`unifi_bindings`), the assignments issued to edges
/// (`unifi_assignments`, `unifi_edge_state`) and controller writes (`unifi_writes`).
/// Version 38: UniFi event-time topology (#729): timestamped moves (`unifi_topology`, with their
/// addresses in `unifi_topology_ips`), the times they cover (`unifi_topology_spans`) and those
/// they can't (`unifi_topology_gaps`), and each alert's device context at its event time
/// (`alert_device_context`, `alert_device_neighbours`, `alert_device_parents`).
/// Version 39: UniFi evidence is kept per controller generation (#729): issued assignments
/// (`unifi_assignments.generation`), topology rows, spans and gaps, and alert device contexts
/// name the generation they came from, so a new controller reusing site and object ids never
/// joins another's. Each complete read's memberships are kept as history (`unifi_membership`),
/// topology rows and alert contexts keep switch port labels, and the controller keeps the
/// refresh core asks for while an edge reports an assignment conflict
/// (`unifi_controller.refresh_id`).
/// Version 40 retires Network Lists (#729): `networks` is gone, and a profile's
/// `admitted_sources` hold address ranges, addresses and MACs rather than references.
/// Version 41 keeps the device artwork digest with memberships and saved alert evidence.
/// Version 42: UniFi network DNS redirection (#729): what edges report of each
/// network and family (`unifi_network_status`), the designated edge's port-53 NAT results
/// (`unifi_nat_results`) and every NAT rule Picket created (`unifi_nat_rules`).
/// Version 43: a UniFi network policy applies only as an operator confirmed it for the edge's
/// site under the controller generation in force (`unifi_network_approvals`), and each network
/// status row names the policy the edge reported it under (`unifi_network_status.redirect`,
/// `ipv6`, `destination`).
/// Version 44 tracks attempts to enrich alert context.
/// Version 45: a membership row says whether the read listed the MAC
/// (`unifi_membership.listed`), so retention can tell a departure from a device in no group.
/// Version 46 records which listener each NAT verification checked.
/// Version 47 prevents topology row ID reuse and keeps the record's original
/// network separately from the network inferred for an alert.
/// Version 48: each edge has its own single-site UniFi controller (#741):
/// `unifi_controllers` is keyed by edge, `unifi_sites` holds each edge's snapshot, and
/// bindings, network approvals and NAT rules no longer name a site.
/// Version 49: every edge is a UniFi gateway (#769): `clients` and `edges.platform` are gone.
/// Version 50: an alert records that it was resolved by hand (`alerts.resolved_by_hand`), so it
/// can be reopened.
/// Version 51: `$ctag` follows from the profile, so `unifi_bindings.ctag` and
/// `alert_device_context.ctags` are gone.
/// Version 52: groups and tags map by name, so `unifi_bindings` holds networks only;
/// `unifi_deletions` keeps those of deleted profiles.
/// Version 53: `temp_allows` keeps the profile a name's allow is for.
/// Version 54: a network's DNS is redirected while it has a DNS profile, so
/// `unifi_network_approvals.redirect` is gone and `unifi_network_status.redirect` is a flag; a key
/// that can only read is refused, so `unifi_reads.role` is gone; and so is
/// `unifi_nat_results.matched`.
/// Version 55: every edge listens alike, by the `edge_dns` settings, so `listeners` and
/// `listener_edges` are gone.
/// Version 56: an edge's gateway is kept (`unifi_edge_state.gateway_id`).
/// Version 57: profiles carry their own editable DNS label (`profiles.dns_name`), separate from
/// their immutable internal `id`.
/// Version 58: `bundle_psl_hits.icann` records whether each blocked public suffix belongs to the
/// ICANN section (warning) or the PSL private section (info).
/// Version 59: `unifi_network_status` and `unifi_nat_results` are replaced by `unifi_nat_targets`,
/// keeping only each network family's proven redirect target while status and NAT results are read
/// straight from `edge_status` (`heartbeat_json`, `heartbeat_at`, `applied_json`) (#742).
/// Version 60: `secrets.value_enc` format byte `0x01` uses AES-256-GCM-SIV instead of
/// XChaCha20-Poly1305 (#656).
/// Version 61: `browser_lists.input_blake3` tracks the browser-input fingerprint for skipping
/// unchanged full profile browser lists (#934); `bundles.suricata_rules` enables generated
/// Suricata 8.0.7+ dataset rulesets per block or allow bundle, with persistent SID blocks in
/// `suricata_sid_blocks` and published archive metadata in `suricata_lists` (#940).
/// Version 62: `edge_keys` stores both hybrid public keys (`x25519_public`, `mlkem768_public`)
/// for the v2 X25519 + ML-KEM-768 secrets envelope (decision record 0131).
/// Version 63: a bundle a feed trial created records the profile it was made for
/// (`bundles.trial_profile`, #664).
/// Version 64: `edge_grants.link` stores the blocked query's ingress link index (#751).
/// Version 65: `feed_store.last_changed_run` tracks the newest run that changed a feed's entries
/// so no-change runs do not trigger bundle rebuilds (#955).
/// Version 66: `unifi_controllers.multi_site_refused` records multi-site write refusal across
/// pruning and failures (#768); `unifi_reads.seq` orders and prunes reads by arrival sequence
/// (#748); `unifi_edge_state` records the edge's applied lease identity (`applied_observed_at`,
/// `applied_expires_at`, `applied_read_id`) (#748, #809).
/// Version 67: `ui_account` tracks whether the generated initial password is still in use
/// (`initial_password`) and the account's saved UI theme override (`theme`, NULL = follow browser).
/// Version 68: `edge_guard_releases` tracks signed `picket-unifi-guard` binaries bundled for
/// automated AP guard deployment, and `edge_external_health` stores normalized positive
/// external health status and versions reported by edges (#991).
/// Version 69: a feed provider keeps its own secrets (`provider_secrets`) and maintenance tasks
/// (`provider_tasks`) (#1041).
/// Version 70: adds `dnssec_results_qname_qtype_id`, `lookup_blocks.score`, `lookup_flushes`, and
/// `waiting_route` on `lookup_queue` and `crosscheck_queue` (#999, #1000).
/// Version 71: typed `edge_status` columns for Guard health, edge version, DNS endpoints and
/// unverified NAT repair flags (#997), `unifi_nat_rules.target` ownership evidence (#997),
/// `edge_grants.alert_id` (#998), and `temp_allows_edge_ended` index (#998).
/// Version 72: `alerts.resolved_at` timestamps alert resolution for long-term retention (#996);
/// `secrets.display_name` stores an optional human-readable label for local secrets separate
/// from the `${secret:name}` reference key (#996).
/// Version 73: original Suricata signatures (`feed_suricata_signatures`, `feed_runs` signature
/// counts), atomic generated Suricata coverage details and build state (`suricata_coverage`,
/// `suricata_build_state`), active match-kind counts on `feed_store`, provider file format
/// detection/confirmation (`feed_provider_file_formats`, `feed_state.confirmed_format`),
/// long-retention feed daily summaries (`feed_daily_summaries`), global category safety checks
/// (removing `feeds.safety_check_against_json`), and durable trial start timestamps
/// (`profile_trials`) (#1001–#1003).
/// Version 74: `preset_pending` primary key is `(provider_id, preset_id)` so multiple presets
/// can share one feed provider (e.g. Emerging Threats Open blocklist and IDS presets).
/// Version 75: sequence-fenced SQS notification payload persistence for download modules that opt
/// into `DownloadModule::receives_sqs_messages` (`feed_provider_sqs_messages`,
/// `feed_provider_sqs_message_attributes`, and `nudge_seq`, `sqs_overflow_seq`, `sqs_failures`,
/// `sqs_retry_at` on `feed_provider_state`) (#1051).
/// Version 76: `bundle_cancellers` keeps the cancelling rules behind each (bundle, feed) grouped
/// cross-feed cancellation warning (#1345).
/// Version 77: `edge_grants.network` preserves the blocked query's recorded UniFi network id so
/// pending grant rechecks retain network context when inventory lacks the client (#1289).
/// Version 78: `bundles.trial_start_revision` protects edited trial bundles during profile cleanup.
/// Version 79: `edge_grants.ended_at` and `edge_grants.end_action` preserve gateway-reported
/// terminal ends past `temp_allows` retention and ended-row pruning (#1422).
/// Version 80: `edge_grants.refused_by` tells core's policy refusal of a waiting grant from the
/// gateway's own refusal, so a gateway report that it made the allow in flight reconciles only
/// the former (#1433).
/// Version 81: `ui_account.compact_rows` saves the account's Compact rows table density (#1339).
/// Version 82: `temp_allows.subdomains` keeps the scope of a DNS allow as the gateway reported
/// it, so `GET temp-allows` gives it without the grant (#1366).
/// Version 83: `alerts_unsettled` indexes the open alerts and those resolved by hand, which the
/// sweeps settling hand-resolved alerts read on every heartbeat and watcher tick (#1488).
/// Version 84: each bundle has its own pattern budget.
/// Version 86: a probed provider file keeps whether it only has addresses and what each format makes
/// of it (`feed_provider_file_formats`).
///
/// Version 85: a feed run records the parser version that read all the feed's entries and, for a
/// parser replay, the run whose file it read again and when (`feed_runs.parser_version`,
/// `observed_run`, `replayed_at`); a feed counts the entries no replay could check
/// (`feed_state.unreprocessed_*`).
/// Version 87: `bundle_versions.compiler` and `left_out` say how a version read its feeds' rules
/// and how many of them it couldn't apply.
/// Version 89: `bundle_cancellers.scan_cut` tells which rules an incomplete scan didn't check in full.
/// Version 90: a name with conditions is in a segment's section of other rules, not among the plain names.
/// Version 91: `bundle_cancellers.unsupported` tells a block bundle's exceptions that no block can carry
/// from its rules that cancel rules of other feeds.
/// Version 92: a feed's segments store the place of a rewrite whose line moved.
/// Version 93: columns nothing read are gone (`blobs.refcount` with its index, `feed_store.open_entries`,
/// `bundle_versions.browser_list_blake3`, `edge_status.session_addr`).
/// Version 94: `bundle_shards.base_keys`, to tell what a name of a shard takes on an edge.
/// Version 95: hits are numbered in the order core stores them (`bundle_key_hits.stored_seq`,
/// `key_hit_seq`), and a build records the last one it saw (`bundle_builds.hits_read`).
/// Version 96: `bundle_versions.superseded_at`, which decided nothing, is gone.
/// Version 97: `bundle_versions.definition_json` is never null.
/// Version 98: `feed_provider_state.down_since`, the streak the provider's alert waits on.
/// Version 99: why and since when a file's format can't be detected
/// (`feed_provider_file_formats.error`, `failed_since`, `over_limit`).
/// Version 100: `feed_provider_state.failures`, for the backoff of a provider without feeds.
/// Version 101: the generated Suricata archives are gone (`bundles.suricata_rules`,
/// `suricata_sid_blocks`, `suricata_lists`, `suricata_build_state`, `suricata_coverage`).
/// Version 102: `dnssec_admitted` is gone; the analysis admits records with its progress.
/// Version 103: signatures their publisher disabled (`feed_suricata_signatures.disabled`), and the
/// rules files a sensor may have loaded (`suricata_rules_served`) (#2258).
/// Version 104: bundle versions are numbered, and `bundle_version_blobs` has a row for each unbroken
/// stretch of versions that name a blob, not for each blob of each version (#2239).
/// Version 105: `activation_windows.transition_keep_blocks` is gone; every block is a kept record.
/// Version 106: how often updates went ahead of a re-rank that is still due (`bundle_builds.reranks_put_off`).
/// Version 107: a network sensor's token (`edges.sensor_token_blake3`, `sensor_token_at`).
/// Version 108: a dry run keeps the last rank that stays hot (`tier_dry_runs.cutoff_at`, `cutoff_hash`).
/// Version 109: IPv6 DNS is always rejected, so `unifi_network_approvals.ipv6` is gone, and
/// `edge_status` has one flag for unverified NAT repairs (`nat_repair_unverified`).
/// Version 110: feed runs are numbered in the order they were applied (`retro_runs.seq`), and the
/// flag for unverified NAT repairs is kept per redirect (`edge_nat_unverified`).
/// Version 111: the address a controller was last proven at (`unifi_controllers.proven_url`), and its
/// console's gateway (`unifi_sites.gateway_mac`).
/// Version 112: an edge release has Suricata too (`edge_releases.suricata_blob`).
/// Version 113: columns nothing read are gone (`feed_state.learner_json`, `feed_changes.t_lo`, `prefix`,
/// `prefix_bits`, `base_seq` and `seq` of `bundle_shards`, `base_seq` and `seq` of `bundle_ip_shards`,
/// `edge_guard_releases.binary_size`, `lanca_roots.cert_pem` and `zones_json`).
/// Version 114: what a feed's stopped run or accept still owes (`feed_state.run_owed`, `accept_run` and
/// `accept_starts`).
/// Version 115: each bundle's current head is read from the view `bundle_heads`.
/// Version 116: a bundle version and a record waiting for a trial's head name the bundle's incarnation
/// (`bundle_versions.incarnation`, `trial_pending.incarnation`).
/// Version 117: an alert keeps whose share of its kind it takes, and one of them that the share is used up
/// (`alerts.quota_group`, `omitted_since`).
/// Version 118: `unifi_nat_rules_live` indexes the redirect rules that aren't gone.
/// Version 119: what UniFi calls a snapshot's site now, beside the id Picket keeps
/// (`unifi_sites.current_site_id`), and when it last changed (`renamed_at`).
/// Version 120: the plugins (`plugins`), what they said of each provider's configuration
/// (`feed_providers.plugin_identity`, `plugin_answer_json`, and the same in `lookup_providers`), and the state a provider goes on with after
/// an edit of its files (`feed_provider_state.state_after_edit_json`), and how many checks in a row core didn't
/// survive (`cut_offs`). HaGeZi's `github` providers become
/// `gitlab` ones.
/// Version 121: `lookup_queue` has one index by time (`lookup_queue_next` was the beginning of
/// `lookup_queue_order`), and no `waiting_route`: a name that waits for a route isn't written. A plugin can be
/// switched off (`plugins.off`).
/// Version 122: what Picket gives by default is kept apart from the admin's own (`config::picket`): its lists
/// (`feeds.picket`), its entries of bundles (`bundle_feeds.picket`) and what is switched off of them
/// (`picket_off`). A profile's upstream group is set in its intent or inherited.
/// A block bundle may name its ignore bundle (`bundles.ignore_set`, `ignore_bundle`).
/// Also a provider whose checks read its preset's backup (`feed_provider_state.backup_since`, `first_error`,
/// `first_tried_at`).
pub const CORE: Schema = Schema {
    name: "core.db",
    version: 122,
    sql: CORE_SQL,
    steps: &[
        Step {
            version: 120,
            sql: include_str!("upgrades/core-120.sql"),
            tables: &[
                Table {
                    name: "lookup_queue",
                    set: &[],
                    dropped: &["waiting_route"],
                },
                Table {
                    name: "plugins",
                    set: &[("off", "0")],
                    dropped: &[],
                },
            ],
            dropped: &[],
            data: |_| Ok(()),
        },
        Step {
            version: 121,
            sql: include_str!("upgrades/core-121.sql"),
            tables: &[
                Table {
                    name: "feed_provider_state",
                    set: &[
                        ("backup_since", "NULL"),
                        ("first_error", "NULL"),
                        ("first_tried_at", "NULL"),
                    ],
                    dropped: &[],
                },
                Table {
                    name: "bundles",
                    set: &[("ignore_bundle", "NULL")],
                    dropped: &[],
                },
            ],
            dropped: &[],
            data: super::upgrades::core_121::defaults_stay_as_they_are,
        },
    ],
};

/// `metrics.db`. Version 3 is the first baseline (1 and 2 were migration steps before it).
pub const METRICS: Schema = Schema {
    name: "metrics.db",
    version: 3,
    sql: METRICS_SQL,
    steps: &[],
};

/// The schema version a file records.
pub fn user_version(conn: &Connection) -> Result<u32> {
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    u32::try_from(v).map_err(|_| anyhow!("bad user_version {v}"))
}

/// Whether a file holds no schema yet: no table, index or version.
fn is_empty(conn: &Connection) -> Result<bool> {
    let objects: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok(objects == 0 && user_version(conn)? == 0)
}

/// Creates `s` in an empty database (`init`, tests): every table and index, then the version, in
/// one transaction. Refuses a database that already holds a schema.
pub fn create(conn: &mut Connection, s: &Schema) -> Result<()> {
    let tx = conn.transaction()?;
    if !is_empty(&tx)? {
        bail!(
            "{} already holds a schema (version {})",
            s.name,
            user_version(&tx)?
        );
    }
    tx.execute_batch(s.sql)
        .with_context(|| format!("create the {} schema", s.name))?;
    tx.pragma_update(None, "user_version", s.version)?;
    tx.commit()?;
    Ok(())
}

/// [`create`] in the file at `opts.path` (new, or empty).
pub fn create_fresh(opts: &DbOptions, s: &Schema) -> Result<()> {
    let mut conn = open_connection(opts, opts.writer_cache_kib)?;
    create(&mut conn, s)
}

/// Refuses a file whose schema version isn't `s.version` (exit 78). Opens nothing: the version
/// is what the files say was last committed ([`evidence::committed`]: a hot journal's first page,
/// else the WAL's last committed first page, else the header), so refusing a file leaves it, and
/// the WAL, SHM and journal beside it, exactly as they were, and none is created. A file of this
/// version is opened afterwards (`Db::open`), where SQLite's own recovery (a journal rolled back,
/// a WAL read) applies. A missing or empty file with a WAL or journal holding content is refused
/// as ambiguous: SQLite would delete that WAL on opening a file of no pages.
pub fn check(opts: &DbOptions, s: &Schema) -> Result<(), ExitError> {
    check_using(opts, s, &[])
}

/// [`check`], with `extra` workspaces for recovery stand-ins ([`evidence::committed_using`]).
fn check_using(opts: &DbOptions, s: &Schema, extra: &[std::path::PathBuf]) -> Result<(), ExitError> {
    accept(opts, s, committed_version(opts, extra)?)
}

fn accept(opts: &DbOptions, s: &Schema, found: u32) -> Result<(), ExitError> {
    if found == s.version {
        return Ok(());
    }
    let what = if s.earlier(found).is_some() {
        "is from an earlier release. Start this one once, which upgrades it, and stop it again before \
         you repeat the command"
    } else if found > s.version {
        "is from a newer release or another build. Install the release that wrote it"
    } else {
        "is older than this release can upgrade. Install a release in between first"
    };
    Err(ExitError::config(format!(
        "{} has schema version {found}; this picket-core ({}) reads version {}. The file {what}",
        opts.path.display(),
        picket_api::release_version(),
        s.version,
    )))
}

/// Whether the file of a supported release has to be upgraded. Any other version than those is refused as
/// by [`check`].
pub(crate) fn needs_upgrade(opts: &DbOptions, s: &Schema) -> Result<bool, ExitError> {
    let found = committed_version(opts, &[])?;
    if s.earlier(found).is_some() {
        return Ok(true);
    }
    accept(opts, s, found).map(|()| false)
}

/// The version the file's last commit left.
fn committed_version(opts: &DbOptions, extra: &[std::path::PathBuf]) -> Result<u32, ExitError> {
    let path = opts.path.display();
    // An I/O failure is retryable (exit 1); what the files say is a refusal (exit 78).
    match evidence::committed_using(&opts.path, extra)
        .map_err(|e| ExitError::failed(format!("cannot read {path}: {e:#}")))?
    {
        evidence::Committed::Version(v) => Ok(v),
        evidence::Committed::Ambiguous(why) => Err(ExitError::config(format!(
            "{path} {why}; it may hold committed data that opening the file would discard, so \
             core leaves every file as it is. Restore it from a backup, or move it and the \
             files beside it away"
        ))),
        evidence::Committed::NotDatabase(why) => {
            Err(ExitError::config(format!("cannot read {path}: it {why}")))
        }
    }
}

/// Checks `core.db` and `metrics.db` in `data_dir` before core opens them ([`check`]): a missing
/// or other-version `core.db` exits 78, as does an other-version `metrics.db`; a missing or
/// demonstrably empty `metrics.db` is replaced by a new one ([`publish_metrics`]), and one whose
/// files are ambiguous ([`classify_metrics`]) is refused with every file left as it is.
pub fn check_databases(data_dir: &Path) -> Result<(), ExitError> {
    check_core(data_dir)?;
    let metrics = DbOptions::metrics(data_dir);
    // An I/O failure reading, publishing or syncing the file is retryable (exit 1, so a
    // supervisor starts core again); ambiguous files and other versions are refusals (exit 78).
    let cannot = |what: &str, e: anyhow::Error| {
        ExitError::failed(format!("cannot {what} {}: {e:#}", metrics.path.display()))
    };
    match classify_metrics(&metrics.path).map_err(|e| cannot("read", e))? {
        MetricsFile::Replace(why) => {
            tracing::warn!(path = %metrics.path.display(), "metrics.db {why}; creating it empty");
            publish_metrics(&metrics).map_err(|e| cannot("create", e))?;
        }
        MetricsFile::Ambiguous(why) => {
            return Err(ExitError::config(format!(
                "{} {why}; it may hold committed data, so core neither replaces nor opens it. \
                 Move the file and what is beside it away to start with an empty metrics.db",
                metrics.path.display()
            )));
        }
        MetricsFile::Database => {}
    }
    check(&metrics, &METRICS)?;
    barrier(&metrics.path).map_err(|e| cannot("sync", e))
}

/// What the files of `metrics.db` are at start ([`classify_metrics`]).
#[derive(Debug, PartialEq, Eq)]
enum MetricsFile {
    /// Missing, or demonstrably empty (what an older start left when it stopped between
    /// creating the file and its schema): replaced by a new one.
    Replace(&'static str),
    /// A WAL or journal with content beside a missing or empty file: committed rows may be in it.
    /// Refused, nothing opened, checkpointed, renamed or removed.
    Ambiguous(&'static str),
    /// A database, or anything else: its version is checked ([`check`]), which refuses it unless
    /// it is this release's, without writing to it.
    Database,
}

#[cfg(test)]
thread_local! {
    /// How many times [`classify_metrics`] had SQLite inspect a candidate (tests).
    static INSPECTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Classifies the files of `metrics.db` at `path` as one unit, cheapest evidence first, and
/// opens nothing that may be a database in use or hold data:
///
/// 1. A WAL or journal beside it with content is evidence of committed rows. With the main file
///    missing or empty, the files are [`MetricsFile::Ambiguous`]; a lone `-shm` holds none.
/// 2. Missing or empty with no such evidence: [`MetricsFile::Replace`].
/// 3. The header decides the rest without SQLite: no SQLite header, a page size SQLite never
///    writes, a schema version other than 0, a physical length other than exactly one page (an
///    empty-looking first page can hide pages beyond it), or a WAL or journal with content: a
///    [`MetricsFile::Database`]. A current database, with an ordinary WAL or not, ends here.
/// 4. What is left is one page, version 0, nothing beside it: SQLite inspects it as an immutable
///    file (no lock, journal or WAL, nothing written). It is replaced only when it passes
///    `integrity_check` with one page, no free page, no schema object and version 0.
fn classify_metrics(path: &Path) -> Result<MetricsFile> {
    use std::io::Read;
    let mut evidence = false;
    let [wal, _shm, journal] = side_files(path);
    for p in [&wal, &journal] {
        match std::fs::symlink_metadata(p) {
            Ok(m) => evidence |= !m.is_file() || m.len() > 0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
        }
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(if evidence {
                MetricsFile::Ambiguous("is missing but a WAL or journal with content is beside it")
            } else {
                MetricsFile::Replace("is missing")
            });
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.is_file() {
        return Ok(MetricsFile::Database);
    }
    if meta.len() == 0 {
        return Ok(if evidence {
            MetricsFile::Ambiguous("is empty but a WAL or journal with content is beside it")
        } else {
            MetricsFile::Replace("is empty")
        });
    }
    if meta.len() < HEADER_LEN {
        return Ok(MetricsFile::Database);
    }
    let mut head = [0u8; 100];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .with_context(|| format!("read {}", path.display()))?;
    let Some(page_size) = evidence::page_size(u16::from_be_bytes([head[16], head[17]])) else {
        return Ok(MetricsFile::Database);
    };
    let version = evidence::header_version(&head);
    if &head[..16] != SQLITE_HEADER || version != 0 || meta.len() != page_size || evidence {
        return Ok(MetricsFile::Database);
    }
    #[cfg(test)]
    INSPECTED.with(|n| n.set(n.get() + 1));
    let conn = Connection::open_with_flags(
        immutable_uri(path),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("open {}", path.display()))?;
    let inspect = || -> Result<bool> {
        let mut st = conn.prepare("PRAGMA integrity_check")?;
        let report: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        drop(st);
        let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        Ok(report == ["ok"] && pages == 1 && free == 0 && is_empty(&conn)?)
    };
    let empty = inspect();
    conn.close().map_err(|(_, e)| e)?;
    // A file SQLite judges corrupt is left to the version check, which refuses it; any other
    // SQLite failure (an I/O error) is returned, so the start is retried.
    let empty = match empty {
        Ok(empty) => empty,
        Err(e)
            if e.downcast_ref::<rusqlite::Error>()
                .is_some_and(evidence::is_corruption) =>
        {
            false
        }
        Err(e) => return Err(e).with_context(|| format!("inspect {}", path.display())),
    };
    Ok(if empty {
        MetricsFile::Replace("holds no schema")
    } else {
        MetricsFile::Database
    })
}

/// A `file:` URI that opens `path` as immutable: SQLite takes no lock and reads no journal or
/// WAL, and writes nothing. An absolute path gets an empty authority (`file://` then the path),
/// so one that starts with `//` isn't read as naming a host.
fn immutable_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from(if path.is_absolute() { "file://" } else { "file:" });
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            uri.push(char::from(b));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            uri.push('%');
            uri.push(char::from(HEX[usize::from(b >> 4)]));
            uri.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
    uri.push_str("?immutable=1");
    uri
}

/// Removes `path` if it is there.
fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

/// Builds a new `metrics.db` whole under another name in its directory (0600, schema created,
/// WAL checkpointed into it and closed, fsynced), then renames it over `opts.path` and fsyncs
/// the directory. A start that stops before the rename leaves the old file (missing, or holding
/// no schema), so the next start builds it again; the build file it left is removed first. The
/// old file holds nothing ([`classify_metrics`]), so its side files go before the rename: SQLite
/// must not apply an old WAL to the new file.
fn publish_metrics(opts: &DbOptions) -> Result<()> {
    let dir = opts.path.parent().context("metrics.db has no directory")?;
    let mut name = opts
        .path
        .file_name()
        .context("metrics.db has no name")?
        .to_owned();
    name.push(".init");
    let build = DbOptions {
        path: dir.join(name),
        ..opts.clone()
    };
    remove_if_present(&build.path)?;
    for p in side_files(&build.path) {
        remove_if_present(&p)?;
    }
    // Created 0600 first, whatever the umask: SQLite gives its WAL and SHM the file's mode.
    crate::util::write_private_new(&build.path, b"")?;
    {
        let mut conn = open_connection(&build, build.writer_cache_kib)?;
        create(&mut conn, &METRICS)?;
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            bail!("cannot checkpoint {}", build.path.display());
        }
        conn.close().map_err(|(_, e)| e)?;
    }
    // Checkpointed: whatever side file the close left holds nothing.
    for p in side_files(&build.path) {
        remove_if_present(&p)?;
    }
    std::fs::File::open(&build.path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("fsync {}", build.path.display()))?;
    for p in side_files(&opts.path) {
        remove_if_present(&p)?;
    }
    std::fs::rename(&build.path, &opts.path)
        .with_context(|| format!("rename {} to {}", build.path.display(), opts.path.display()))?;
    sync_dir(dir)
}

/// The durability barrier of an accepted `metrics.db`, at every start before the check succeeds:
/// the file and the directory that names it are fsynced. A start whose publication renamed the
/// file in and then failed to sync the directory leaves a file the next start accepts; this
/// makes its entry durable before anything writes to it, and fails the start again (every start
/// until it succeeds) when the sync keeps failing. Two fsyncs, nothing read.
fn barrier(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("fsync {}", path.display()))?;
    let dir = path.parent().context("metrics.db has no directory")?;
    sync_dir(dir)?;
    // A symlinked file: the directory that names the file it links to, too.
    let target = std::fs::canonicalize(path).with_context(|| format!("resolve {}", path.display()))?;
    let target_dir = target.parent().context("metrics.db has no directory")?;
    if std::fs::canonicalize(dir).ok().as_deref() != Some(target_dir) {
        sync_dir(target_dir)?;
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    sync_hook::observe(dir)?;
    crate::util::fsync_dir(dir)
}

/// Records, per thread, the directories [`sync_dir`] fsyncs, and fails the next ones asked to.
#[cfg(test)]
mod sync_hook {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static FAILS: Cell<u32> = const { Cell::new(0) };
    }

    pub(super) fn observe(dir: &Path) -> anyhow::Result<()> {
        if FAILS.with(|f| f.get()) > 0 {
            FAILS.with(|f| f.set(f.get() - 1));
            anyhow::bail!("injected fsync failure for {}", dir.display());
        }
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
        Ok(())
    }

    pub(super) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// The next `n` directory fsyncs on this thread fail.
    pub(super) fn fail_next(n: u32) {
        FAILS.with(|f| f.set(n));
    }
}

/// Which of the two databases have to be upgraded for `core` and `metrics`, today's schemas. Refuses what
/// [`check_databases`] would refuse after it, before anything is copied or changed. A `metrics.db` that is
/// missing or ambiguous is left to that check.
pub(crate) fn to_upgrade(data_dir: &Path, core: &Schema, metrics: &Schema) -> Result<[bool; 2], ExitError> {
    let core_db = core_db(data_dir)?;
    let metrics_db = DbOptions::metrics(data_dir);
    let kind = classify_metrics(&metrics_db.path)
        .map_err(|e| ExitError::failed(format!("cannot read {}: {e:#}", metrics_db.path.display())))?;
    Ok([
        needs_upgrade(&core_db, core)?,
        kind == MetricsFile::Database && needs_upgrade(&metrics_db, metrics)?,
    ])
}

/// Whether the `core.db` in `data_dir` is from a release that upgrades start from. Not one that is missing or
/// damaged, which a restore replaces; a failed read says neither.
pub(crate) fn is_earlier(data_dir: &Path, core: &Schema) -> Result<bool, ExitError> {
    match committed_version(&DbOptions::core(data_dir), &[]) {
        Ok(v) => Ok(core.earlier(v).is_some()),
        Err(e) if e.code == ExitError::config("").code => Ok(false),
        Err(e) => Err(e),
    }
}

/// `core.db` alone, as [`check_databases`] checks it: what an instance backup holds.
pub fn check_core(data_dir: &Path) -> Result<(), ExitError> {
    check_core_using(data_dir, &[])
}

/// [`check_core`], with `extra` workspaces for recovery stand-ins, tried after the data
/// directory's `tmp/` and the system's temporary directory: an offline backup offers the
/// directory it writes to, so a check it can't do there doesn't stop a backup it could take.
pub fn check_core_using(data_dir: &Path, extra: &[std::path::PathBuf]) -> Result<(), ExitError> {
    check_using(&core_db(data_dir)?, &CORE, extra)
}

/// Where `core.db` is, which has to exist.
fn core_db(data_dir: &Path) -> Result<DbOptions, ExitError> {
    let core = DbOptions::core(data_dir);
    if !core
        .path
        .try_exists()
        .map_err(|e| ExitError::failed(format!("cannot check {}: {e}", core.path.display())))?
    {
        return Err(ExitError::config(format!(
            "{} is missing in {}; restore it from a backup (the marker says an instance lives here)",
            core.path.display(),
            data_dir.display()
        )));
    }
    Ok(core)
}

/// `core.db`'s tables and indexes.
const CORE_SQL: &str = concat!(
    r#"
-- Configuration ---------------------------------------------------------------------------
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
) STRICT;

CREATE TABLE ui_account (
    name TEXT PRIMARY KEY,
    password_argon2id TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    initial_password INTEGER NOT NULL DEFAULT 0 CHECK (initial_password IN (0, 1)),
    theme TEXT CHECK (theme IS NULL OR theme IN ('light', 'dark')),
    compact_rows INTEGER NOT NULL DEFAULT 0 CHECK (compact_rows IN (0, 1))
) STRICT;

CREATE TABLE edges (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    key_sha256 TEXT NOT NULL UNIQUE,
    settings_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    intent_json TEXT,
    -- The BLAKE3 of the token the edge's network sensor presents, and when it was made; both null
    -- while the edge takes no names from one.
    sensor_token_blake3 TEXT,
    sensor_token_at TEXT
) STRICT;

-- claimed_name: the CN of the unknown key's certificate (core.md §4: "claimed name").
CREATE TABLE edge_pending (
    key_sha256 TEXT PRIMARY KEY,
    addr TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    claimed_name TEXT
) STRICT;
CREATE INDEX edge_pending_last_seen ON edge_pending(last_seen);

CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    dns_name TEXT NOT NULL UNIQUE,
    system INTEGER NOT NULL DEFAULT 0,
    body_json TEXT NOT NULL,
    intent_json TEXT
) STRICT;

-- Durable trial observation start timestamps per (profile, bundle), independent of
-- `config_changes` retention, so observation start never ages out and pre-trial queries
-- are never matched retroactively.
CREATE TABLE profile_trials (
    profile_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    PRIMARY KEY (profile_id, bundle_id)
) STRICT;

CREATE TABLE upstreams (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    tls_host TEXT,
    path TEXT,
    trust_store_id TEXT,
    operator TEXT,
    block_page_ips_json TEXT,
    preset_json TEXT,
    intent_json TEXT
) STRICT;

CREATE TABLE proxies (
    id TEXT PRIMARY KEY,
    body_json TEXT NOT NULL
) STRICT;

-- SQS queues feed providers subscribe to (#322, feed-scheduling.md §7).
CREATE TABLE sqs_queues (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    queue_url TEXT NOT NULL,
    access_key_id TEXT NOT NULL,
    secret_access_key TEXT NOT NULL,
    proxy_id TEXT
) STRICT;

-- A queue's poll state: gen, a new opaque id at each save of the queue and each change to its
-- proxy's connection, so a poll task started for an older one writes nothing; the last receive,
-- message and error; the message counts; the failing streaks; the newest message ids
-- (`feeds::sqs::RECENT_IDS`), as a JSON array.
CREATE TABLE sqs_queue_state (
    queue_id TEXT PRIMARY KEY,
    gen INTEGER NOT NULL,
    last_receive_at TEXT,
    last_message_at TEXT,
    received INTEGER NOT NULL DEFAULT 0,
    matched INTEGER NOT NULL DEFAULT 0,
    unmatched INTEGER NOT NULL DEFAULT 0,
    unreadable INTEGER NOT NULL DEFAULT 0,
    last_unreadable TEXT,
    last_error TEXT,
    last_error_at TEXT,
    receive_failing_since TEXT,
    delete_failing_since TEXT,
    recent_ids_json TEXT NOT NULL DEFAULT '[]'
) STRICT;

-- Named trust stores (#11, decision record 0220): PEM certificates only, and whether Mozilla's
-- roots are trusted beside them (#73).
CREATE TABLE trust_stores (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pem TEXT NOT NULL,
    mozilla_roots INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE upstream_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL,
    optimistic INTEGER NOT NULL,
    members_json TEXT NOT NULL,
    preset_json TEXT,
    exclude_json TEXT,
    intent_json TEXT,
    owned_json TEXT,
    -- Its effective route (#66): the proxy its members are dialed through, or NULL for direct.
    proxy_id TEXT
) STRICT;

CREATE TABLE forward_zones (
    id TEXT PRIMARY KEY,
    zone TEXT NOT NULL,
    group_id TEXT NOT NULL,
    fallback TEXT NOT NULL
) STRICT;

-- Feed providers (providers.md §2): configured instances of download modules. config_json and
-- trigger_json hold the effective definition; intent_json what the provider sets (#70,
-- config::feed_live), preset_json the feed preset it inherits from. For a provider whose module is
-- a plugin: plugin_answer_json is what the plugin said of config_json (the SDK's
-- ConfigDescription), and plugin_identity the build that said it (plugins.identity).
CREATE TABLE feed_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    system INTEGER NOT NULL DEFAULT 0,
    module TEXT NOT NULL,
    config_json TEXT NOT NULL,
    trigger_json TEXT NOT NULL,
    files_json TEXT NOT NULL DEFAULT '[]',
    proxy_id TEXT,
    trust_store_id TEXT,
    exclude_json TEXT NOT NULL DEFAULT '[]',
    preset_json TEXT,
    intent_json TEXT,
    plugin_identity TEXT,
    plugin_answer_json TEXT
) STRICT;

-- The modules that aren't part of core but programs of their own (modules::plugins).
-- identity: which build of the program this is; description_json: what it says of itself (the
-- SDK's ModuleDescription, or lookup::ModuleDescription). A row stays while a provider names the module: it says that the module
-- is a plugin, whether or not the program is there.
-- The program is the file plugins/<identity>, the BLAKE3 of its content (modules::programs). kind:
-- 'download' or 'lookup'. protocol: the one it was built for. core_release: the release it was uploaded on.
-- removed: somebody removed the program, and providers still name the module. off: somebody switched it off.
CREATE TABLE plugins (
    module TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'download',
    identity TEXT NOT NULL,
    description_json TEXT NOT NULL,
    version TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    core_release TEXT NOT NULL,
    removed INTEGER NOT NULL DEFAULT 0,
    off INTEGER NOT NULL DEFAULT 0
) STRICT;

-- provider_id and file are null for a manual feed (feeds.md §1); a provider's feeds name
-- distinct files.
CREATE TABLE feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    provider_id TEXT,
    file TEXT,
    format TEXT NOT NULL,
    format_options_json TEXT NOT NULL,
    modes_json TEXT NOT NULL,
    rule_policy_json TEXT NOT NULL,
    update_gates_json TEXT NOT NULL,
    -- What the feed sets of its parsing settings and update gates (#70, config::feed_live);
    -- the typed columns hold the effective definition.
    intent_json TEXT,
    -- One of Picket's own lists, which core writes (config::picket).
    picket INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE UNIQUE INDEX feeds_provider_file ON feeds(provider_id, file) WHERE provider_id IS NOT NULL;

CREATE TABLE manual_files (
    feed_id TEXT PRIMARY KEY,
    blob TEXT NOT NULL,
    version TEXT NOT NULL,
    saved_at TEXT NOT NULL
) STRICT;

-- incarnation: drawn when the row is created and kept while it is edited, so a build tells a
-- bundle deleted and created again with its id from the one it read (#168). trial_profile: the
-- profile whose feed trial created the bundle. Keep its initial revision until the trial ends.
-- ignore_set: a block bundle names its ignore bundle itself (ignore_bundle, NULL for none), and doesn't follow
-- Picket's default.
CREATE TABLE bundles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    system INTEGER NOT NULL DEFAULT 0,
    "purpose" TEXT NOT NULL,
    max_shard_keys INTEGER NOT NULL,
    hot_max_mib INTEGER,
    pattern_budget_mib INTEGER NOT NULL DEFAULT 224 CHECK(pattern_budget_mib BETWEEN 1 AND 1024),
    description TEXT NOT NULL DEFAULT '',
    incarnation INTEGER NOT NULL DEFAULT (random()),
    trial_profile TEXT,
    trial_start_revision BLOB,
    ignore_set INTEGER NOT NULL DEFAULT 0,
    ignore_bundle TEXT
) STRICT;

-- position keeps the bundle definition's feed order. picket: the entry is one of Picket's defaults, which a
-- release adds and removes, and not the admin's.
CREATE TABLE bundle_feeds (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_types_json TEXT,
    tier TEXT NOT NULL DEFAULT 'hot',
    position INTEGER NOT NULL DEFAULT 0,
    picket INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_feeds_feed ON bundle_feeds(feed_id);

-- Picket's defaults that are switched off (config::picket): a feed of a system bundle, or a rule of one of
-- Picket's lists, by the id the release gives it. A row stays when a release drops the entry, so that it is
-- still off if a later one brings it back. why: 'admin' switched it off; 'upgrade', the release it came with
-- changed nothing that was there; 'blocked', an own block names what it allows; 'unreadable', an own list
-- couldn't be read, or keeps rules that its file no longer has.
CREATE TABLE picket_off (
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('bundle', 'feed')),
    owner_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    why TEXT NOT NULL CHECK (why IN ('admin', 'upgrade', 'blocked', 'unreadable')),
    PRIMARY KEY (owner_kind, owner_id, entry_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE lookup_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    module TEXT NOT NULL,
    config_json TEXT NOT NULL,
    before_answer_timeout_ms INTEGER NOT NULL,
    after_answer_timeout_ms INTEGER NOT NULL,
    fail_mode TEXT NOT NULL,
    retries INTEGER NOT NULL,
    recheck_json TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    cache_json TEXT NOT NULL,
    limits_json TEXT NOT NULL,
    breaker_json TEXT NOT NULL,
    after_answer_max_attempts INTEGER NOT NULL,
    category TEXT NOT NULL,
    cache_generation TEXT NOT NULL,
    preset_json TEXT,
    last_self_test_json TEXT,
    -- What the provider stores (#12): the settings and module config the admin set, without what
    -- it inherits from the code defaults and its preset. The columns above hold the effective
    -- definition those resolve to (what SQL readers such as verdict retention use), written with
    -- every save and refreshed at each start, so a release's new defaults reach them.
    -- NULL: a row written without one (adopted with every field set here, `config::live`).
    intent_json TEXT,
    -- The trust store its HTTPS requests trust alone (managed, never in the intent; #11).
    trust_store_id TEXT,
    -- Its effective routes (#66): the proxy its HTTP requests tunnel through, and the upstream
    -- group its host names resolve through when direct; NULL for direct and inherited.
    proxy_id TEXT,
    dns_group_id TEXT,
    -- As for feed_providers: what the plugin said of config_json with placeholders for its secrets (the SDK's
    -- lookup::ConfigDescription), and the build that said it. NULL for a built-in module.
    plugin_identity TEXT,
    plugin_answer_json TEXT
) STRICT;

-- value_enc: AES-256-GCM-SIV when secrets.key exists, else the plain value with a marker
-- byte (config::secrets). display_name: optional label shown in the UI while `${secret:name}`
-- references keep using `name`. revision: a new random id each time the value is set, so a party
-- can say which version of a secret it holds without the value (#169); updated_at: when the value
-- was last set.
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    display_name TEXT,
    value_enc BLOB NOT NULL,
    revision TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE config_changes (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    source_ip TEXT,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    diff_json TEXT NOT NULL
) STRICT;
CREATE INDEX config_changes_at ON config_changes(at);
-- The configuration's revision (one row): every saved change of an object moves it on in its own
-- transaction, so a model read with revision r holds every change saved at r or before.
CREATE TABLE config_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
) STRICT;
-- One object's history (A-32: `GET config-changes?entity&entity_id`), newest first.
CREATE INDEX config_changes_entity ON config_changes(entity, entity_id, id);

-- Feeds -------------------------------------------------------------------------------------
CREATE TABLE feed_runs (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    version TEXT,
    updated_at TEXT,
    downloaded_at TEXT,
    confirmed_at TEXT,
    blob TEXT,
    status TEXT NOT NULL,
    added_json TEXT,
    removed_json TEXT,
    total_json TEXT,
    policy_dropped_json TEXT,
    error TEXT,
    -- kind (download, reingest, expire), the ingest parameters a run used (format, format_options,
    -- modes, rule_policy), the parse summary (errors and samples, warnings, `! Expires:`), and the
    -- gate that held or rejected it.
    kind TEXT,
    params_json TEXT,
    parse_json TEXT,
    gate TEXT,
    -- source_run: for a run that applied a held or rejected download (a confirmation or a re-gate),
    -- the id that download had while it waited. The applied run takes a new id, so run ids follow
    -- the order runs changed the feed's entries (replay's `first_run <= r < removed_run`,
    -- storage.md §3), and the waiting row moves to it.
    source_run INTEGER,
    -- The entry ids the run reserved for the entries it added: `first_id` and the `id_count` ids
    -- from it (docs/decisions/0003-feed-storage.md, A feed run). NULL for a run that added none.
    first_id INTEGER,
    id_count INTEGER,
    -- How a held or rejected run was resolved, or how a run moved here from one was applied
    -- (#126): `{how, by, run, gate, at}` (feeds::store::Resolution).
    resolution_json TEXT,
    -- Original Suricata signature counts for this run, kept distinct from extracted DNS/IP totals.
    sig_added INTEGER NOT NULL DEFAULT 0,
    sig_removed INTEGER NOT NULL DEFAULT 0,
    sig_total INTEGER NOT NULL DEFAULT 0,
    -- parser_version: the parser version that read all of the feed's entries as of this run; NULL
    -- when several did (an import, or a listing that leaves entries another version made).
    -- observed_run, replayed_at: for a parser replay, the run that read the file from its source
    -- (NULL when the feed has only imports), and when the replay ran; its other times are the
    -- source run's (docs/decisions/0300-parser-replay.md).
    parser_version INTEGER,
    observed_run INTEGER,
    replayed_at TEXT
) STRICT;
CREATE INDEX feed_runs_feed ON feed_runs(feed_id, id);

-- The control rows of the feed stores (docs/decisions/0003-feed-storage.md, Control store): the
-- entries themselves are in segment files under `feeds/<dir>/`, and these rows say which files
-- make up which feed.
--
-- The next directory or file number, and the next entry id. Never reused: a run that fails
-- after it reserved ids leaves a gap.
CREATE TABLE store_seq (next INTEGER NOT NULL) STRICT;
CREATE TABLE entry_ids (next INTEGER NOT NULL) STRICT;

-- One row per feed store: a live feed's, or a deleted feed's until retention removes it.
-- feed_id: the feed, or its tombstone id (`<id>#<run>`) once it is deleted; origin_id: the id it
-- had while it lived, which bundle versions recorded. floor_run: runs below it cannot be read
-- any more. closed_run: the run that deleted the feed; nothing is live from it on.
-- listed_json: per rule type, the newest full listing while the type was in aggregate mode
-- (docs/decisions/0060-entry-source-and-segment-format.md §4). dropped_min_json: per rule type,
-- the earliest dropped mark among the open entries. damaged: why the store waits for a rebuild.
CREATE TABLE feed_store (
    dir INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL UNIQUE,
    origin_id TEXT NOT NULL,
    first_run INTEGER NOT NULL DEFAULT 0,
    head_run INTEGER NOT NULL DEFAULT 0,
    last_changed_run INTEGER NOT NULL DEFAULT 0,
    floor_run INTEGER NOT NULL DEFAULT 0,
    closed_run INTEGER,
    open_by_type TEXT NOT NULL DEFAULT '{}',
    dns_exact INTEGER NOT NULL DEFAULT 0,
    dns_subdomains INTEGER NOT NULL DEFAULT 0,
    dns_pattern INTEGER NOT NULL DEFAULT 0,
    dns_regex INTEGER NOT NULL DEFAULT 0,
    dns_rewrite INTEGER NOT NULL DEFAULT 0,
    dns_exception INTEGER NOT NULL DEFAULT 0,
    ip_literal INTEGER NOT NULL DEFAULT 0,
    ip_range INTEGER NOT NULL DEFAULT 0,
    browser_network INTEGER NOT NULL DEFAULT 0,
    browser_cosmetic INTEGER NOT NULL DEFAULT 0,
    browser_other INTEGER NOT NULL DEFAULT 0,
    listed_json TEXT NOT NULL DEFAULT '{}',
    dropped_min_json TEXT NOT NULL DEFAULT '{}',
    damaged TEXT
) STRICT;
CREATE INDEX feed_store_origin ON feed_store(origin_id, first_run);

-- One row per segment file of a store, oldest first. kind: base | delta | merged. run: the
-- newest run whose changes the file holds. checked_at: when the whole file last matched its
-- hash (seconds, core's clock): 0 until the scrub first sees the file, which counts it as whole
-- then (it was read back when it was published); after that, each time a scrub read it through.
CREATE TABLE feed_segments (
    dir INTEGER NOT NULL,
    position INTEGER NOT NULL,
    file TEXT NOT NULL,
    kind TEXT NOT NULL,
    run INTEGER NOT NULL,
    records INTEGER NOT NULL,
    open INTEGER NOT NULL,
    closed INTEGER NOT NULL,
    min_id INTEGER NOT NULL,
    max_id INTEGER NOT NULL,
    max_first_run INTEGER NOT NULL,
    max_removed_run INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    blake3 BLOB NOT NULL,
    checked_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (dir, position)
) STRICT, WITHOUT ROWID;

-- The scheduler's durable state per feed.
CREATE TABLE feed_state (
    feed_id TEXT PRIMARY KEY,
    last_json TEXT,
    next_check_at TEXT,
    -- last_check_at: the last check of any outcome (min_interval floor); last_ok_at: the last
    -- successful check (the start of an interval change, feed-scheduling.md §3); failures /
    -- failing_since: the current streak of failed checks (error backoff, feed_source_down);
    -- held_since: when the current hold began (confirm_after, feeds.md §5); expires_s and
    -- last_download_at: a list's `! Expires:` and the last full download (cron floor, feeds.md §5).
    last_check_at TEXT,
    last_ok_at TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    failing_since TEXT,
    held_since TEXT,
    expires_s INTEGER,
    last_download_at TEXT,
    -- source_gen: the feed's source generation, a new id from feed_run_ids (never reused) each time
    -- the feed is created or its provider or provider_config changes. A check or run stores what it
    -- observed only while the generation it started with is current, so a check in flight across an
    -- edit or a deletion never writes the old source's state into the feed (feeds.md §3 "Editing a
    -- feed"; storage.md §4).
    source_gen INTEGER,
    -- next_ask_at: the feed model's ask (feed-scheduling.md §5); epoch_at: when the feed last came
    -- to point at another file (§4); seen_blake3: the content hash of its last download in the
    -- epoch (§3); stale_ref_json: the staleness reference frozen at its last change (§8);
    -- warm_started_at: when the epoch's warm start was read (§6); warm_span_at: the start of the
    -- span that warm start read (its first `bootstrap` check, often before epoch_at), so rebuilds
    -- keep it (§4, §6).
    next_ask_at TEXT,
    epoch_at TEXT,
    seen_blake3 TEXT,
    stale_ref_json TEXT,
    warm_started_at TEXT,
    warm_span_at TEXT,
    -- added_pending: a feed core created for a selected file whose `feed_added` isn't raised yet
    -- (raised and cleared in one transaction, feeds.md §1).
    added_pending INTEGER NOT NULL DEFAULT 0,
    -- The discovery review of a provider feed (A-8, feeds::discovery): when core made it for a
    -- selected file, and the last review (`keep`, `disable`, `add_to_bundle`) and when.
    discovered_at TEXT,
    reviewed_at TEXT,
    review_action TEXT,
    -- Persisted format confirmed for this feed; later downloads incompatible with it are rejected.
    confirmed_format TEXT,
    -- Cached active count and deterministic BLAKE3 digest of original Suricata signatures.
    sig_count INTEGER NOT NULL DEFAULT 0,
    sig_digest TEXT,
    -- What a stop must not lose: run_owed, the successful checks in a row whose run isn't stored
    -- yet (0: none); accept_run, the held run an admin accepted, until that is judged, and
    -- accept_starts, its runs that have started.
    run_owed INTEGER NOT NULL DEFAULT 0,
    accept_run INTEGER,
    accept_starts INTEGER NOT NULL DEFAULT 0,
    -- Open entries that may still be what an earlier parser version made, per rule type, and the
    -- lines of a few of them (a JSON array): neither a replayed file nor their own line accounts
    -- for them.
    unreprocessed_dns INTEGER NOT NULL DEFAULT 0,
    unreprocessed_ip INTEGER NOT NULL DEFAULT 0,
    unreprocessed_browser INTEGER NOT NULL DEFAULT 0,
    unreprocessed_json TEXT
) STRICT;

-- Content-based format detection and persisted operator confirmation per provider file. While the
-- file can't be read (outcome 'error'): error says why, failed_since is when that began, and
-- over_limit is 1 when it was over the download limit since then.
CREATE TABLE feed_provider_file_formats (
    provider_id TEXT NOT NULL,
    file TEXT NOT NULL,
    detected_format TEXT,
    outcome TEXT NOT NULL DEFAULT 'unknown',
    candidates_json TEXT NOT NULL DEFAULT '[]',
    confirmed_format TEXT,
    probed_at TEXT,
    addresses_only INTEGER NOT NULL DEFAULT 0,
    previews_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    failed_since TEXT,
    over_limit INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider_id, file)
) STRICT;

-- Daily feed update summaries retained on the long window (retention.long_term),
-- independent of detailed feed_runs retention.
CREATE TABLE feed_daily_summaries (
    feed_id TEXT NOT NULL,
    day TEXT NOT NULL,
    added INTEGER NOT NULL DEFAULT 0,
    removed INTEGER NOT NULL DEFAULT 0,
    active_total INTEGER NOT NULL DEFAULT 0,
    active_signatures INTEGER NOT NULL DEFAULT 0,
    applied_runs INTEGER NOT NULL DEFAULT 0,
    held_runs INTEGER NOT NULL DEFAULT 0,
    rejected_runs INTEGER NOT NULL DEFAULT 0,
    parse_errors INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (feed_id, day)
) STRICT;
CREATE INDEX feed_daily_summaries_day ON feed_daily_summaries(day);

-- One row per check of a feed provider (feed-scheduling.md §6), with what started it.
CREATE TABLE feed_provider_checks (
    id INTEGER PRIMARY KEY,
    provider_id TEXT NOT NULL,
    t TEXT NOT NULL,
    cause TEXT NOT NULL,
    duration_ms INTEGER,
    ok INTEGER NOT NULL,
    error TEXT
) STRICT;
CREATE INDEX feed_provider_checks_provider ON feed_provider_checks(provider_id, t);
CREATE INDEX feed_provider_checks_t ON feed_provider_checks(t);

CREATE TABLE feed_checks (
    id INTEGER PRIMARY KEY,
    provider_check_id INTEGER,
    feed_id TEXT NOT NULL,
    t TEXT NOT NULL,
    duration_ms INTEGER,
    method TEXT,
    ok INTEGER NOT NULL,
    changed INTEGER,
    bytes INTEGER,
    ref TEXT,
    predicted_rate REAL,
    error TEXT
) STRICT;
CREATE INDEX feed_checks_feed ON feed_checks(feed_id, t);
CREATE INDEX feed_checks_t ON feed_checks(t);

CREATE TABLE feed_changes (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    check_id INTEGER,
    t_change TEXT,
    exact INTEGER,
    t_seen TEXT NOT NULL,
    origin TEXT
) STRICT;
CREATE INDEX feed_changes_feed ON feed_changes(feed_id, t_seen);
CREATE INDEX feed_changes_t ON feed_changes(t_seen);

CREATE TABLE warnings (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    by_bundle_id TEXT,
    by_feed_id TEXT,
    value TEXT NOT NULL,
    feed_id TEXT,
    raw TEXT,
    bundle_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL
) STRICT;
CREATE INDEX warnings_bundle ON warnings(bundle_id, status);
CREATE INDEX warnings_status ON warnings(status, last_seen);

CREATE TABLE policy_drops (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    option TEXT NOT NULL,
    raw TEXT NOT NULL,
    first_run INTEGER NOT NULL,
    last_seen_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    -- resolved_at: when the rule left the feed; resolved rows age out like resolved warnings
    -- (storage.md §4).
    resolved_at TEXT
) STRICT;
CREATE UNIQUE INDEX policy_drops_rule ON policy_drops(feed_id, raw);

-- Bundles -----------------------------------------------------------------------------------
-- A bundle's compiled key set (decision 0003, The key set): its key-set files under
-- bundles/<dir>/ (files_json: per file its name, kind, bytes, records, BLAKE3 and when the scrub
-- last read it; the base first, then the deltas oldest first, then the address runs), the shard
-- directories a key's shard follows from (dirs_json; null for a bundle without edge shards), the
-- counts kept exact beside them (counts_json), and why it is damaged (its next build is full).
CREATE TABLE bundle_store (
    bundle_id TEXT PRIMARY KEY,
    dir INTEGER NOT NULL UNIQUE,
    files_json TEXT NOT NULL DEFAULT '[]',
    dirs_json TEXT,
    counts_json TEXT NOT NULL DEFAULT '{}',
    damaged TEXT
) STRICT;

CREATE TABLE bundle_shards (
    bundle_id TEXT NOT NULL,
    part TEXT NOT NULL,
    shard INTEGER NOT NULL,
    base_blake3 TEXT,
    overlay_bytes INTEGER,
    created_at TEXT,
    -- Per-shard bookkeeping: keys, those in the base, the base's in-memory and on-disk bytes on the edge, its set
    -- checksum, the overlay entries its delta chain holds, and its chain length (compaction,
    -- bundles.md §5; budgets, edge.md §17).
    keys INTEGER NOT NULL DEFAULT 0,
    base_keys INTEGER NOT NULL DEFAULT 0,
    mem_bytes INTEGER NOT NULL DEFAULT 0,
    disk_bytes INTEGER NOT NULL DEFAULT 0,
    overlay_entries INTEGER NOT NULL DEFAULT 0,
    overlay_key_bytes INTEGER NOT NULL DEFAULT 0,
    deltas INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, part, shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_key_hits (
    bundle_id TEXT NOT NULL,
    hash128 BLOB NOT NULL,
    last_hit_at TEXT NOT NULL,
    -- key: the compiled key a hit names, so retention can find hits whose key left the bundle's
    -- key set (storage.md §4: kept while the key is in the bundle).
    key TEXT,
    -- stored_seq: the number its last hit got when core stored it. A hit's time is the query's, which
    -- can be older than a build that didn't see the hit.
    stored_seq INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, hash128)
) STRICT, WITHOUT ROWID;
-- The next hit number, never handed out twice.
CREATE TABLE key_hit_seq (next INTEGER NOT NULL) STRICT;

CREATE TABLE bundle_ip_shards (
    bundle_id TEXT NOT NULL,
    ip_shard TEXT NOT NULL,
    base_blake3 TEXT,
    overlay_bytes INTEGER,
    created_at TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    mem_bytes INTEGER NOT NULL DEFAULT 0,
    overlay_entries INTEGER NOT NULL DEFAULT 0,
    deltas INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, ip_shard)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundle_versions (
    -- number: later versions have higher ones, and none is used twice, also after its version went.
    number INTEGER PRIMARY KEY AUTOINCREMENT,
    bundle_id TEXT NOT NULL,
    -- incarnation: whose version it is (bundles.incarnation). A deleted bundle's versions stay while
    -- edges run them, also once another bundle has the id. One built again with the same content is
    -- the later bundle's.
    incarnation INTEGER NOT NULL,
    head_id TEXT NOT NULL,
    heads_json TEXT NOT NULL,
    feed_runs_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    published_at TEXT NOT NULL,
    stats_json TEXT,
    -- definition_json: the members of the definition a version was built from, in bundle order,
    -- with the rule types and tier taken from each, so replay reads each feed as that version took
    -- it.
    definition_json TEXT NOT NULL,
    -- compiler: the compiler version that read the feeds' rules (compiler::spec). Another may read
    -- the same rows otherwise, so replay takes only versions of its own.
    compiler INTEGER NOT NULL,
    -- left_out: the exceptions and other rules a version couldn't apply (docs/decisions/0310), so it
    -- blocks more or less than its feeds alone would; it can't become a lookup exclusion.
    left_out INTEGER NOT NULL DEFAULT 0,
    -- last_used_at: when retention last saw the version in use (current, pinned, or active or
    -- previous on an edge), at first when it was published.
    last_used_at TEXT,
    UNIQUE (bundle_id, head_id)
) STRICT;
CREATE INDEX bundle_versions_published ON bundle_versions(bundle_id, published_at);
-- Finds a bundle's versions by number, which every index ends with.
CREATE INDEX bundle_versions_bundle ON bundle_versions(bundle_id);

CREATE TABLE blobs (
    blake3 TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- Edges, logs, work -------------------------------------------------------------------------
CREATE TABLE edge_status (
    edge_id TEXT PRIMARY KEY,
    last_seen TEXT,
    versions_json TEXT,
    previous_versions_json TEXT,
    conditions_json TEXT,
    heartbeat_json TEXT,
    heartbeat_at TEXT,
    applied_json TEXT,
    update_result_json TEXT,
    -- hello_json: the last hello's release, architecture, firmware (and when it last changed),
    -- and boot, so a restarted core renders the release offer before the edge's next
    -- session (core.md §5).
    hello_json TEXT,
    -- interfaces_json: the network interfaces the edge last reported (#125), kept apart from
    -- the heartbeat: a heartbeat carries them only when they changed. Shown in the edge's status
    -- only (they name the device's networks).
    interfaces_json TEXT,
    edge_version TEXT,
    guard_state TEXT,
    guard_installed INTEGER,
    guard_mode TEXT,
    guard_version TEXT,
    guard_checked_at TEXT,
    guard_repair_count INTEGER,
    guard_last_repair_at TEXT,
    guard_summary TEXT,
    guard_repaired_issues_json TEXT,
    guard_failures_json TEXT,
    dns_endpoints_json TEXT
) STRICT;

-- The port-53 redirects an edge found missing and hasn't reported verified since, by their intent's
-- key (`picket_api::unifi_nat::nat_key`: one per edge, network and family).
CREATE TABLE edge_nat_unverified (
    edge_id TEXT NOT NULL,
    intent_key TEXT NOT NULL,
    PRIMARY KEY (edge_id, intent_key)
) STRICT, WITHOUT ROWID;

-- Positive external health reports (local gateway guard and managed AP guards) last reported by
-- each edge (#991), stored in typed columns rather than a JSON blob.
CREATE TABLE edge_external_health (
    edge_id TEXT NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    version TEXT,
    summary TEXT,
    checked_at_unix INTEGER NOT NULL,
    max_age_secs INTEGER,
    PRIMARY KEY (edge_id, name)
) STRICT, WITHOUT ROWID;

-- An edge's configs (decision record 0131): config_id is the BLAKE3 of body_json, the exact
-- bytes served as configs/<fp>/<id>.json, which hold no secret value. last_used_at: when an edge
-- last reported the config as active or previous (retention: the query-log window after the
-- last edge stopped using it, storage.md §4).
CREATE TABLE edge_configs (
    config_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
CREATE INDEX edge_configs_edge ON edge_configs(edge_id, published_at);

-- An edge's manifests (configs/<fp>.json, decision record 0131), stored as served: the config and
-- secrets envelope they name, the targets and the requests. pub_seq: publication order (the
-- newest of an edge is what it is served now, also after a restart); served_seq: the order in
-- which core last served it, so a have report's `fetched` ends the pins of objects served before
-- it (storage.md §4 Pins).
CREATE TABLE edge_manifests (
    manifest_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    pub_seq INTEGER NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    served_seq INTEGER
) STRICT;
CREATE INDEX edge_manifests_edge ON edge_manifests(edge_id, pub_seq);

-- An edge's secrets envelopes (decision record 0131), stored as served (ciphertext sealed to the
-- edge's key): a restart serves the same bytes and never rebuilds one from secret values.
-- revisions_json: each secret's revision, readable without the key.
CREATE TABLE edge_envelopes (
    envelope_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    revisions_json TEXT NOT NULL,
    body BLOB NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
CREATE INDEX edge_envelopes_edge ON edge_envelopes(edge_id, created_at);

-- The hybrid secrets key each edge reported over its authenticated session (decision record 0131):
-- the X25519 and ML-KEM-768 public keys core seals that edge's envelopes to.
CREATE TABLE edge_keys (
    edge_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    x25519_public TEXT NOT NULL,
    mlkem768_public TEXT NOT NULL,
    enrolled_at TEXT NOT NULL
) STRICT;

CREATE TABLE edge_boots (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    edge_version TEXT,
    first_seen TEXT NOT NULL,
    superseded_at TEXT,
    PRIMARY KEY (edge_id, boot)
) STRICT, WITHOUT ROWID;

CREATE TABLE edge_events (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    result_id TEXT,
    detail_json TEXT,
    PRIMARY KEY (edge_id, boot, seq)
) STRICT;
CREATE INDEX edge_events_at ON edge_events(at);
CREATE INDEX edge_events_edge_at ON edge_events(edge_id, at);
CREATE UNIQUE INDEX edge_events_result ON edge_events(edge_id, result_id) WHERE result_id IS NOT NULL;

-- Activation transition windows observed from edge boundary events (#153 §4, step 6b).
-- kind: 'attempt', 'resume', 'after_degraded' or 'start_from_disk'.
-- status: 'open', 'pending', 'checked' or 'unavailable'.
-- dirty: 1 while new events or late-arriving records for this window await replay.
-- transition_only_count: records the query log doesn't keep that ingest kept for the replay only
-- (decision record 0043); transition_only_not_kept: those it didn't (past the per-window bound, or
-- in a partition from before log schema 7), reported apart from what was checked: the sums of
-- transition_counts_json, per partition hour the partition's own totals (`transition_only_seen`),
-- so a batch counted again after a failure changes nothing.
-- transition_drop_json: the cursor (`<hour>+t` keys) of the transition-only rows a checked window
-- still has to delete; NULL once deleted (retried after a failure or a restart).
-- transition_dropped: 1 once a checked window set its transition-only rows to go; its scan is
-- never reset after that, since a replay from the start would miss them.
CREATE TABLE activation_windows (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    kind TEXT NOT NULL,
    prev_object_id TEXT,
    target_object_id TEXT,
    leftover_objects_json TEXT NOT NULL DEFAULT '[]',
    leftover_sources_json TEXT NOT NULL DEFAULT '{}',
    start_seq INTEGER NOT NULL,
    end_seq INTEGER,
    started_at TEXT NOT NULL,
    start_seen INTEGER NOT NULL DEFAULT 0,
    closed_at TEXT,
    first_query_at TEXT,
    last_query_at TEXT,
    close_reason TEXT,
    unpublished INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    dirty INTEGER NOT NULL DEFAULT 1,
    cursor_json TEXT NOT NULL DEFAULT '{}',
    scan_hour TEXT,
    leftover_cursor_json TEXT,
    leftover_unavailable INTEGER NOT NULL DEFAULT 0,
    reset_alerts INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    retry_after TEXT,
    checked_count INTEGER NOT NULL DEFAULT 0,
    determined_count INTEGER NOT NULL DEFAULT 0,
    indeterminate_count INTEGER NOT NULL DEFAULT 0,
    false_block_count INTEGER NOT NULL DEFAULT 0,
    false_allow_count INTEGER NOT NULL DEFAULT 0,
    mixed_state INTEGER NOT NULL DEFAULT 0,
    mixed_state_revisions_json TEXT NOT NULL DEFAULT '[]',
    transition_only_count INTEGER NOT NULL DEFAULT 0,
    transition_only_not_kept INTEGER NOT NULL DEFAULT 0,
    transition_counts_json TEXT NOT NULL DEFAULT '{}',
    transition_drop_json TEXT,
    transition_dropped INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT,
    PRIMARY KEY (edge_id, attempt_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX activation_windows_work ON activation_windows(status, dirty);
CREATE INDEX activation_windows_open ON activation_windows(edge_id, boot) WHERE status = 'open';
CREATE INDEX activation_windows_drop ON activation_windows(edge_id) WHERE transition_drop_json IS NOT NULL;

-- Unmatched query timestamp bounds for attempt IDs ingested before their boundary event arrives
-- (or when `activation_started` was dropped); consumed when the window is created and expired
-- alongside query log retention (#153 §4).
CREATE TABLE activation_query_bounds (
    edge_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    first_query_at TEXT NOT NULL,
    last_query_at TEXT NOT NULL,
    transition_only_count INTEGER NOT NULL DEFAULT 0,
    transition_only_not_kept INTEGER NOT NULL DEFAULT 0,
    transition_counts_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (edge_id, attempt_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE edge_releases (
    version TEXT NOT NULL,
    arch TEXT NOT NULL,
    blob TEXT NOT NULL,
    edge_blob TEXT NOT NULL,
    helper_blob TEXT NOT NULL,
    updater_blob TEXT NOT NULL,
    suricata_blob TEXT NOT NULL,
    minisig TEXT NOT NULL,
    added_at TEXT NOT NULL,
    -- unoffered_at: when retention first found no config core may still serve offering the release
    -- (edges::releases; README §2, data in use); NULL while one does. Its rows go 72 h later.
    unoffered_at TEXT,
    PRIMARY KEY (version, arch)
) STRICT, WITHOUT ROWID;

CREATE TABLE edge_guard_releases (
    version TEXT NOT NULL,
    arch TEXT NOT NULL,
    blob TEXT NOT NULL,
    binary_blob TEXT NOT NULL,
    minisig TEXT NOT NULL,
    added_at TEXT NOT NULL,
    unoffered_at TEXT,
    PRIMARY KEY (version, arch)
) STRICT, WITHOUT ROWID;

-- provider is '' for requests that aren't per provider, so the key stays NOT NULL.
CREATE TABLE edge_requests (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL,
    version TEXT,
    blake3 TEXT,
    requested_at TEXT NOT NULL,
    -- downgrade_from: for an install_now request an operator made as a deliberate downgrade, the
    -- newer release the edge ran then; NULL for every other request (#184).
    downgrade_from TEXT,
    -- retired_at, retired_reason: the request stopped applying before the edge applied it (its
    -- lookup provider no longer runs on the edge, its release is no longer offered), so it is
    -- no longer sent and never stays pending (#154).
    retired_at TEXT,
    retired_reason TEXT,
    PRIMARY KEY (edge_id, kind, provider)
) STRICT, WITHOUT ROWID;

CREATE TABLE temp_allows (
    edge_id TEXT NOT NULL,
    allow_id TEXT NOT NULL,
    client TEXT,
    device TEXT,
    kind TEXT,
    target TEXT,
    -- A `dns` allow's scope as the gateway last reported it: 1 for the target and its
    -- subdomains, 0 for the target only; null for an `ip` allow, or a record that didn't say.
    subdomains INTEGER,
    -- The profile whose block a `dns` allow lifts; null for an `ip` allow, which has none.
    profile TEXT,
    created_at TEXT,
    expires_at TEXT,
    ended_at TEXT,
    revoke_requested_at TEXT,
    revoke_acked_at TEXT,
    -- updated_at: the event time of the last allow record applied, so a repeated or late record
    -- never undoes a newer one (delivery is at-least-once, edge.md §11).
    updated_at TEXT,
    PRIMARY KEY (edge_id, allow_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX temp_allows_ended ON temp_allows(ended_at);
CREATE INDEX temp_allows_edge_ended ON temp_allows(edge_id, ended_at, allow_id);

-- Temporary allows core asked an edge to make (UI need A-26, edges::grants): rendered in the
-- edge's `granted_allows` while `requested` and before `expires_at`. `made` once the edge reports
-- it (`applied.grants`, or the allow record under the grant's id), `refused` with the edge's or
-- core's `refusal` code (`refused_by`); a grant core stopped listing is `expired` or `revoked` by the times beside it.
-- `record_id`: the query record whose block it lifts (one live grant per record).
CREATE TABLE edge_grants (
    edge_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    client TEXT NOT NULL,
    link INTEGER,
    device TEXT,
    network TEXT,
    target TEXT NOT NULL,
    subdomains INTEGER NOT NULL,
    block_id TEXT,
    profile TEXT,
    block_time TEXT,
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    state TEXT NOT NULL,
    refusal TEXT,
    -- Who refused it: 'edge' (its `applied.grants` code) or 'core' (a profile or UniFi change
    -- while it waited). A gateway that made a core-refused grant before the refusal reached it
    -- reports the allow, and the grant becomes `made`; a gateway's refusal is final.
    refused_by TEXT CHECK (refused_by IN ('core', 'edge')),
    alert_id INTEGER,
    reported_at TEXT,
    -- When it was revoked: kept on the grant, since the revoke's temp_allows row goes with
    -- temporary-allow retention while the grant may run for days more.
    revoked_at TEXT,
    -- When the edge logged the allow ended and its action (`'expired'` or `'revoked'`): kept on
    -- the grant so temporary-allow retention or ended-row pruning never resurrects an ended grant.
    ended_at TEXT,
    end_action TEXT,
    PRIMARY KEY (edge_id, grant_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX edge_grants_record ON edge_grants(record_id);
CREATE INDEX edge_grants_requested ON edge_grants(requested_at);

-- AUTOINCREMENT: an id is never reused, so nothing kept under a deleted alert's id (evidence, a
-- capture in flight) can ever reach a new alert (core.md §9 "Kept until deleted").
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    details_json TEXT NOT NULL,
    edge_id TEXT,
    feed_provider_id TEXT,
    feed_id TEXT,
    bundle_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL,
    state TEXT NOT NULL,
    -- The device or domain whose share of the kind the alert takes (alerts::MAX_PER_GROUP), if any.
    quota_group TEXT,
    -- On one alert of the group: when core began to leave out new ones of the kind for it.
    omitted_since TEXT,
    -- 1 once a record-raised alert was seen on more than one edge: edge_id stays null (core.md §9).
    several_edges INTEGER NOT NULL DEFAULT 0,
    -- history_dropped: the history rows core removed between the first and the kept newest
    -- (alerts::MAX_HISTORY), so a cut history says so (A-61).
    history_dropped INTEGER NOT NULL DEFAULT 0,
    -- 1 while an alert resolved by hand may be reopened: cleared by a raise, and by core once
    -- the cause is gone.
    resolved_by_hand INTEGER NOT NULL DEFAULT 0,
    -- RFC 3339 instant when the alert moved to `resolved`; NULL while open or reopened.
    -- Long-term retention ages resolved alerts from this instant.
    resolved_at TEXT
) STRICT;
CREATE INDEX alerts_state ON alerts(state, last_seen);
CREATE INDEX alerts_kind ON alerts(kind, last_seen);
CREATE INDEX alerts_quota ON alerts(kind, quota_group, severity, omitted_since) WHERE quota_group IS NOT NULL;
CREATE INDEX alerts_last_seen ON alerts(last_seen);
CREATE INDEX alerts_resolved ON alerts(state, resolved_at);

CREATE TABLE alert_history (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    change TEXT NOT NULL,
    detail_json TEXT
) STRICT;
CREATE INDEX alert_history_alert ON alert_history(alert_id, id);

CREATE TABLE alert_evidence (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    record_json TEXT NOT NULL
) STRICT;
CREATE INDEX alert_evidence_alert ON alert_evidence(alert_id, ts);
-- The evidence view pages an alert's copies by id, newest stored first (core.md §12).
CREATE INDEX alert_evidence_alert_id ON alert_evidence(alert_id, id);
CREATE UNIQUE INDEX alert_evidence_record ON alert_evidence(alert_id, edge_id, boot, seq);

CREATE TABLE alert_evidence_counts (
    alert_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (alert_id, kind, key)
) STRICT, WITHOUT ROWID;

CREATE TABLE wire_examples (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    record_json TEXT NOT NULL,
    wire BLOB,
    decoded_json TEXT,
    at TEXT NOT NULL
) STRICT;
CREATE INDEX wire_examples_alert ON wire_examples(alert_id);

CREATE TABLE alert_evidence_answers (
    alert_id INTEGER NOT NULL,
    answer_id TEXT NOT NULL,
    source TEXT NOT NULL,
    wire BLOB NOT NULL,
    PRIMARY KEY (alert_id, answer_id, source)
) STRICT, WITHOUT ROWID;

CREATE TABLE lookup_queue (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    reason TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    trace_key TEXT, -- assigned only when an admitted query records this work
    -- class orders the queue (core.md §7 Order: 0 retries, 1 async attachments, 2 re-checks);
    -- context_json holds the item's pending lookup, its re-check deadlines and who asked.
    class INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX lookup_queue_trace ON lookup_queue(trace_key) WHERE trace_key IS NOT NULL;

-- Retained Core-clock observations. A shared completion is written once irrespective
-- of the number of queries waiting. A new queue row always gets a fresh work identity.
CREATE TABLE lookup_trace_queries (
    edge TEXT NOT NULL, boot TEXT NOT NULL, seq INTEGER NOT NULL, provider TEXT NOT NULL,
    query_ts TEXT NOT NULL, clock_id TEXT NOT NULL, queued_us INTEGER NOT NULL, work TEXT, generation TEXT NOT NULL,
    version INTEGER NOT NULL, shared INTEGER NOT NULL, immediate TEXT,
    PRIMARY KEY(edge,boot,seq,provider)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_trace_expiry ON lookup_trace_queries(query_ts);
CREATE INDEX lookup_trace_work ON lookup_trace_queries(work,generation,version) WHERE work IS NOT NULL;
CREATE TABLE lookup_trace_results (
    work TEXT NOT NULL, generation TEXT NOT NULL, after_version INTEGER NOT NULL DEFAULT 0, through_version INTEGER NOT NULL,
    clock_id TEXT NOT NULL, start_us INTEGER, end_us INTEGER NOT NULL, settled_us INTEGER NOT NULL,
    attempts INTEGER NOT NULL, outcome TEXT NOT NULL, joined INTEGER NOT NULL,
    recorded_at TEXT NOT NULL, PRIMARY KEY(work,generation,through_version)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_result_expiry ON lookup_trace_results(recorded_at);

CREATE TABLE lookup_verdicts (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    verdict TEXT,
    score REAL,
    reason TEXT,
    detail_json TEXT,
    obtained_at TEXT NOT NULL,
    generation TEXT NOT NULL,
    source TEXT NOT NULL,
    -- changed_seq orders the writes to one provider's verdicts: assigned inside the writer, so in
    -- commit order; the verdict-set publisher sends the rows past its head's published_seq.
    changed_seq INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;

-- id: AUTOINCREMENT, never reused, so a Block check that began before its Block was deleted (a
-- flush) can never mark or alert for another one that took its id.
CREATE TABLE lookup_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    obtained_at TEXT NOT NULL,
    source TEXT NOT NULL,
    score REAL,
    reason TEXT,
    detail_json TEXT,
    -- answers_checked: core has matched the Block against the answers already in the window
    -- (category_answered, core.md §7); 0 until then, so a restart resumes the check.
    answers_checked INTEGER NOT NULL DEFAULT 0,
    -- The cache_generation a Block was obtained under (providers.md §4: entries carry it; only the
    -- provider's current one is ever read).
    generation TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE UNIQUE INDEX lookup_blocks_dedupe ON lookup_blocks(provider_id, name, obtained_at);
CREATE INDEX lookup_blocks_name ON lookup_blocks(name);
CREATE INDEX lookup_blocks_obtained ON lookup_blocks(obtained_at);

-- Explicit cache flush requests (global cache_generation advances and per-edge RAM flushes),
-- tracking requested time separately from confirmation once relevant edges report the generation
-- or applied flush request id.
CREATE TABLE lookup_flushes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('all', 'edge')),
    edge_id TEXT,
    request_id TEXT,
    cache_generation TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    confirmed_at TEXT
) STRICT;
CREATE INDEX lookup_flushes_provider ON lookup_flushes(provider_id, id DESC);

CREATE TABLE verdict_sets (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    published_at TEXT NOT NULL,
    last_used_at TEXT,
    superseded_at TEXT,
    PRIMARY KEY (provider_id, head_id)
) STRICT, WITHOUT ROWID;

-- kind: `answer` (a logged answer) or `fallback` (core's own query); edge_id: the edge whose record
-- admitted it (its share of the queue's cap).
CREATE TABLE dnssec_queue (
    id INTEGER PRIMARY KEY,
    answer_id TEXT,
    received_at TEXT,
    wire BLOB,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    kind TEXT NOT NULL DEFAULT 'answer',
    edge_id TEXT NOT NULL DEFAULT '',
    -- stamped = 0: admitted while the wall clock wasn't synchronised (README §2 Clocks); first_seen
    -- and next_at are set when it is, before anything decides by them (core.md §8).
    waiting_upstream INTEGER NOT NULL DEFAULT 0,
    stamped INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE INDEX dnssec_queue_next ON dnssec_queue(next_at);
CREATE INDEX dnssec_queue_answer ON dnssec_queue(answer_id, received_at);
CREATE INDEX dnssec_queue_name ON dnssec_queue(qname, qtype) WHERE answer_id IS NULL;
CREATE INDEX dnssec_queue_edge ON dnssec_queue(edge_id);

CREATE TABLE dnssec_results (
    id INTEGER PRIMARY KEY,
    answer_id TEXT,
    received_at TEXT,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT
) STRICT;
CREATE INDEX dnssec_results_at ON dnssec_results(at);
CREATE INDEX dnssec_results_answer ON dnssec_results(answer_id, received_at);
CREATE INDEX dnssec_results_name ON dnssec_results(qname, qtype, at) WHERE answer_id IS NULL;
CREATE INDEX dnssec_results_qname_qtype_id ON dnssec_results(qname, qtype, id DESC);

CREATE TABLE crosscheck_queue (
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    "check" TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL,
    context_json TEXT,
    edge_id TEXT NOT NULL DEFAULT '',
    stamped INTEGER NOT NULL DEFAULT 1,
    waiting_route INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (qname, qtype, "check")
) STRICT, WITHOUT ROWID;
CREATE INDEX crosscheck_queue_next ON crosscheck_queue(next_at);

CREATE TABLE crosscheck_seen (
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    "check" TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (qname, qtype, "check")
) STRICT, WITHOUT ROWID;
CREATE INDEX crosscheck_seen_at ON crosscheck_seen(at);

-- Edge convergence, pins and clamped query records (core.md §4, §6; storage.md §4) ------------
-- What core names for each edge (edges::publish): the version of each target, when core first
-- named it there, and the first heartbeat that showed it active (convergence_lag_s, core.md §10).
-- kind is config, bundle, verdict_set or secrets; target is '' for the config and the secrets
-- envelope, else the bundle or provider id. An edge reports a config and an envelope by their
-- own ids (decision record 0131), so what it reports is compared with id alone.
CREATE TABLE edge_named (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    named_at TEXT NOT NULL,
    active_at TEXT,
    PRIMARY KEY (edge_id, kind, target)
) STRICT, WITHOUT ROWID;

-- Pins (storage.md §4): what a manifest core served an edge names (config, bundle heads,
-- verdict-set heads, secrets envelope), kept until a have report whose `fetched` was served at
-- or after served_seq no longer lists it.
CREATE TABLE edge_pins (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    served_seq INTEGER NOT NULL,
    pinned_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, kind, target, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX edge_pins_id ON edge_pins(kind, target, id);

CREATE INDEX edge_boots_edge ON edge_boots(edge_id, first_seen);
CREATE INDEX edge_boots_superseded ON edge_boots(superseded_at);
CREATE INDEX edge_events_kind ON edge_events(edge_id, kind, at);
CREATE INDEX edge_configs_used ON edge_configs(last_used_at);
CREATE INDEX edge_envelopes_used ON edge_envelopes(last_used_at);

-- Query records whose ts was clamped from a later hour (core.md §6): the hour of their first
-- attempt, as disjoint runs of seqs per boot (every q record of the boot with a seq in lo..=hi
-- whose ts is in a later hour goes to hour), so every retry goes to the same partition and
-- (edge, boot, seq) dedupes it. A capped number of runs per edge (README §2, Bounded). Kept as
-- long as that hour's partition (storage.md §4).
CREATE TABLE log_clamped (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    hour TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, lo)
) STRICT, WITHOUT ROWID;
CREATE INDEX log_clamped_hour ON log_clamped(hour);

-- An edge's temporary allows (its share of the table, README §2 Bounded).
CREATE INDEX temp_allows_edge ON temp_allows(edge_id, updated_at);

-- An edge's open condition alerts, and each edge's share of an alert kind (core.md §9; README §2
-- capped shares).
CREATE INDEX alerts_edge_state ON alerts(edge_id, state);
CREATE INDEX alerts_kind_edge ON alerts(kind, edge_id);
-- The alerts a cleared cause settles: open ones and those resolved by hand (`alerts::Alerts`),
-- which the condition sweeps read on every heartbeat. Few rows on a healthy system.
CREATE INDEX alerts_unsettled ON alerts(kind, edge_id) WHERE state = 'open' OR resolved_by_hand = 1;

-- Feed providers, runs and checks (feeds.md, feed-scheduling.md, providers.md §2–§3) ----------
-- One row per feed provider (providers.md §2, feed-scheduling.md): the module's state for the
-- provider and its latest listing; next_check_at and due_cause (trigger, sqs, backstop,
-- check_now, first, edit); nudged_at: the newest SQS nudge not yet served by a check;
-- last_nudge_at and last_nudge_message: the last SQS nudge and the id of the message that made
-- it; k: the aggressiveness; source_gen as for
-- feeds; last_check_at (min_interval), last_ok_at; failing_since: the current streak of checks
-- that failed as a whole or in every file, and failures: how many; down_since: that streak without the checks whose
-- feeds have alerts of their own, their files being over the download limit
-- (feed_provider_down); check_started_at: when the running
-- check began to run its module (feeds::store::ProviderState::cut_off), and cut_offs: how many checks in a row
-- before it core didn't survive; skipped_json: selected files
-- left without a feed past feeds.max_per_provider (feeds.md §1); capacity_skipped_json: how many
-- selected files were left without a feed because the configuration holds as many feeds as it
-- may, and a sample of them (`feeds::select::CapacitySkipped`); list_gen: the selection
-- generation, a new id each time `module`, `config`, `files` or `exclude` changes, so a check
-- that listed for an older selection stores no provider state or listing and adds no feeds.
CREATE TABLE feed_provider_state (
    provider_id TEXT PRIMARY KEY,
    state_json TEXT,
    listing_json TEXT,
    next_check_at TEXT,
    due_cause TEXT,
    nudged_at TEXT,
    k REAL,
    last_nudge_at TEXT,
    last_nudge_message TEXT,
    creation_gen INTEGER,
    proxy_gen INTEGER NOT NULL DEFAULT 0,
    trigger_gen INTEGER NOT NULL DEFAULT 0,
    source_gen INTEGER,
    last_check_at TEXT,
    last_ok_at TEXT,
    failing_since TEXT,
    down_since TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    check_started_at TEXT,
    cut_offs INTEGER NOT NULL DEFAULT 0,
    skipped_json TEXT,
    capacity_skipped_json TEXT,
    list_gen INTEGER,
    -- k_choice_json: the last weekly `k` choice of a `dynamic` provider (feed-scheduling.md §5)
    -- with the planning budget's part in it: the preferred and selected aggressiveness, whether the
    -- budget slowed the provider or no `k` fit it, the replay window, the predicted checks a day
    -- and, after a compromise, each feed's estimated change in its share caught within 2 minutes
    -- (`feeds::schedule::KChoiceRecord`).
    k_choice_json TEXT,
    -- schedule_dirty: 1 while a trigger edit has committed in `feed_providers` but its re-derived
    -- feed asks and `next_check_at` have not yet been persisted (recovered on startup).
    schedule_dirty INTEGER NOT NULL DEFAULT 0,
    -- Sequence-fenced SQS nudge and payload-delivery state (#1051).
    nudge_seq INTEGER NOT NULL DEFAULT 0,
    sqs_overflow_seq INTEGER NOT NULL DEFAULT 0,
    sqs_failures INTEGER NOT NULL DEFAULT 0,
    sqs_retry_at TEXT,
    -- What replaces state_json at an edit of `files` or `exclude`, if anything does
    -- (the SDK's `ProviderCheck::state_after_edit`).
    state_after_edit_json TEXT,
    -- While the checks read the preset's backup (`feeds::source`): since when, why not the first source, and when
    -- that one was asked last.
    backup_since TEXT,
    first_error TEXT,
    first_tried_at TEXT
) STRICT;

-- Pending matched SQS messages persisted atomically before SQS deletion for providers whose
-- module opts into `DownloadModule::receives_sqs_messages()`. Deleted on clean check completion
-- (never exposed in API status, logs, or exports).
"#,
    crate::feeds::sqs::pending_tables_sql!(),
    r#"
-- What a feed provider keeps for itself (picket_provider_sdk::download::store, #1041), written
-- only by its module through core's store (feeds::provider_store), never by the API or a
-- configuration export. provider_secrets: values sealed as `secrets` values are, with the
-- provider id and the name as associated data; version: a new one at each write, which a write
-- may expect (compare-and-swap). provider_tasks: next_at, when the task runs next (its retry
-- once a run has started); every_s, a repeating task's interval; failures, its runs that failed
-- in a row; rev, a new one at each change, so a run's end leaves a task rescheduled meanwhile
-- alone. A provider's tasks go when it is disabled, its source or route changes, or it is
-- deleted; its secrets when it is deleted.
"#,
    crate::feeds::provider_store::tables_sql!(),
    r#"CREATE INDEX feed_runs_blob ON feed_runs(blob);

-- Run ids are never reused, even after a crash (AUTOINCREMENT); a run is open from its setup
-- until its feed_runs row is final. An open run has published nothing: a run that fails, and
-- the next start for one a stop interrupted, only forget its row here (feeds.md §3 step 4).
CREATE TABLE feed_run_ids (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE TABLE feed_runs_open (
    run_id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    started_at TEXT NOT NULL
) STRICT;
CREATE INDEX policy_drops_feed ON policy_drops(feed_id, status);
CREATE INDEX feed_changes_check ON feed_changes(check_id);
CREATE INDEX feed_checks_provider_check ON feed_checks(provider_check_id);

-- Pauses by the provider's pause scope (`DownloadModule::pause_scope`: `github`, or
-- `http:<origin>`): after a `RateLimited` reply no check in that scope starts until `until`
-- (providers.md §2), across restarts.
CREATE TABLE rate_limit_pauses (
    scope TEXT PRIMARY KEY,
    until TEXT NOT NULL
) STRICT;

-- Imports merged into provider feeds that were accepted and aren't stored as a run yet
-- (feeds.md §4): the blob of the file the import made and what it was checked against (the
-- feed's source generation; its format, format_options and MISP list type in params_json), so a
-- restart or a full heavy lane loses none, and a feed created again or edited since never takes
-- it. The import's run deletes its row in its final transaction. Ids are never reused
-- (AUTOINCREMENT), and every cleanup names (id, feed, source generation), so a queued job of a
-- deleted feed can never remove another feed's import. attempts counts the runs started and the
-- heavy lane's refusals together (the bound); refused counts the refusals alone (the reason a
-- dropped import's rejected run gives).
CREATE TABLE feed_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id TEXT NOT NULL,
    blob TEXT NOT NULL,
    source_gen INTEGER,
    params_json TEXT NOT NULL,
    at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    refused INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX feed_imports_feed ON feed_imports(feed_id, id);

-- A deleted feed's data waiting to be retired (storage.md §4): its open entries are closed under
-- run_id (an id from feed_run_ids, newer than every run of the deleted feed) and its runs move to
-- a tombstone feed id, so a feed created again with the same id starts clean while retained
-- bundle versions can still replay the old entries. Written with the feed's deletion.
CREATE TABLE feed_purges (
    feed_id TEXT PRIMARY KEY,
    run_id INTEGER NOT NULL,
    at TEXT NOT NULL
) STRICT;

-- Logs, attribution and the checks that read logged queries (core.md §6, §9; bundles.md §2) ---
-- When each feed run was applied, parser replays and rebuilds aside (retro-match: an entry counts
-- for answers before it). seq numbers the runs in that order, which isn't the order of their ids:
-- a run takes its id when it starts, and another feed's run can overtake it. Retention keeps the
-- newest row, so a seq is never given out twice.
CREATE TABLE retro_runs (
    seq INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE INDEX retro_runs_at ON retro_runs(at);

-- How far core's work on each hourly log partition has come (README §2 Restarts): `hour` is the
-- partition's file stem (YYYY-MM-DDTHH), `kind` names the work and `value` its progress, mostly
-- the highest `events` rowid done (rowids only grow in a partition). The progress commits in the
-- same transaction as the work's effects in this database, so a restart repeats and loses none
-- (build-and-test.md §5). Kinds: `analysis` (every record at or below it has had its analysis
-- effects: alerts, key hits, evidence capture, metrics). Partitions are never migrated
-- (storage.md §5), so this works on every log schema. Rows of a deleted partition go with it.
CREATE TABLE log_progress (
    hour TEXT NOT NULL,
    kind TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (hour, kind)
) STRICT, WITHOUT ROWID;

-- Retro-match's progress on each hourly partition (core.md §6 Retro-match; logs::retro), committed
-- with its alert effects and metrics: `seen` is the highest events rowid whose names and
-- addresses are in the hour's answered_names/answered_ips (and, after the close, matched as a
-- late record); `closed` is set once the hour closed; `run` is the `retro_runs.seq` of the newest
-- feed run fully matched against the hour; `phase` and `cursor` are the progress inside the next
-- run (`names`, `ips`, `records`, with the last name/profile, address/profile or rowid done).
-- retro_values holds the distinct answered values that run's additions hit, found in the first
-- two phases.
CREATE TABLE retro_progress (
    hour TEXT PRIMARY KEY,
    seen INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0,
    run INTEGER NOT NULL DEFAULT 0,
    phase TEXT,
    cursor TEXT
) STRICT, WITHOUT ROWID;
CREATE TABLE retro_values (
    hour TEXT NOT NULL,
    run INTEGER NOT NULL,
    profile TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (hour, run, profile, value)
) STRICT, WITHOUT ROWID;

-- Records waiting for a trial bundle that had no built head when core first checked them
-- (core.md §6 Trial bundles): one row per partition rowid and bundle still to check, until a
-- head exists or the hour leaves the window. Bounded (logs::trial::MAX_PENDING); the `bundle`
-- index finds the rows a new head can take without reading the others.
CREATE TABLE trial_pending (
    hour TEXT NOT NULL,
    rowid_ INTEGER NOT NULL,
    bundle TEXT NOT NULL,
    -- Whose head it waits for (bundles.incarnation): a later bundle with the id checks nothing.
    incarnation INTEGER NOT NULL,
    PRIMARY KEY (hour, rowid_, bundle)
) STRICT, WITHOUT ROWID;
CREATE INDEX trial_pending_bundle ON trial_pending(bundle, hour, rowid_);

-- Metric increments committed with the effects that produced them (log analysis, retro-match), so
-- a restart neither repeats nor loses them; moved to metrics.db in order, which records the last
-- id applied (outbox_applied) in the same transaction as the points. bytes: items_json's size;
-- queued_at: when queued (Unix ms). Bounded by rows, bytes and age (metrics::outbox).
CREATE TABLE metric_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bytes INTEGER NOT NULL DEFAULT 0,
    queued_at INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL
) STRICT;

-- What later log records an open security alert copies as evidence (core.md §9 Evidence):
-- rule_json names the dedup key's subject (domain, device, feed or provider); copies counts
-- the records copied so far (half the first, half the latest are kept). domain, answers and
-- has_ips repeat the rule's lookup keys (the registrable domain; whether names in a record's
-- answer and its addresses match too), so capture finds a record's rules by index inside its own
-- transaction. backfill_json: the copying of the records already analysed when the rule was
-- made, still to do (null once done): `todo` lists [hour, done rowid, last rowid] per partition,
-- advanced in the same transaction as each step's copies (README §2 Restarts).
CREATE TABLE alert_evidence_rules (
    alert_id INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL,
    copies INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    answers INTEGER NOT NULL DEFAULT 0,
    has_ips INTEGER NOT NULL DEFAULT 0,
    backfill_json TEXT
) STRICT;
CREATE INDEX alert_evidence_rules_domain ON alert_evidence_rules(domain);
CREATE INDEX alert_evidence_rules_ips ON alert_evidence_rules(alert_id) WHERE has_ips <> 0;
CREATE INDEX alert_evidence_rules_backfill ON alert_evidence_rules(alert_id) WHERE backfill_json IS NOT NULL;

-- The tiering dry run (bundles.md §2 Tiering): per bundle, the latest replay of the log window
-- against a proposed split, and how many blocks would have come from cold. status: running, done
-- or failed; started_at: when core first saw the proposal (a split waits for its dry run until
-- then plus compiler::tier::DRY_RUN_HOLD); progress_json: a running dry run's position and
-- counts, so a restart resumes it; released_json: the proposal the bundle's builds apply (null:
-- never split, every feed hot).
-- A block bundle's last tiering dry run: `incarnation` is the bundle's (`bundles.incarnation`) the
-- row belongs to, `run_id` the run that writes its progress and report (each new run, and each
-- new proposal, takes the next one), so a run a newer one replaced writes nothing.
CREATE TABLE tier_dry_runs (
    bundle_id TEXT PRIMARY KEY,
    incarnation INTEGER NOT NULL,
    run_id INTEGER NOT NULL DEFAULT 0,
    definition_hash TEXT NOT NULL,
    proposed_json TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    window_from TEXT,
    window_to TEXT,
    blocks INTEGER,
    cold_blocks INTEGER,
    detail_json TEXT,
    error TEXT,
    progress_json TEXT,
    released_json TEXT,
    -- The last `auto` name that stays hot by a sample of the names: when it was last hit or first
    -- seen, and its hash. Null: all stay hot, or none. The first split goes by it.
    cutoff_at TEXT,
    cutoff_hash TEXT
) STRICT;

-- One row per bundle the compiler has built (warn and IDS bundles included, which
-- publish no edge version): the feed runs and definition hash the last build recorded (start
-- re-derivation, bundles.md §2 "At start"), the head it published (null: no edge bundle), its
-- status (ok, failed) and error, the stats the UI shows, and the tiering cutoffs (bundles.md §2
-- Tiering) and pattern digest the next incremental build continues from. `incarnation` is the
-- bundle's (`bundles.incarnation`) the row belongs to: a row of another incarnation counts as no
-- row. `attempt` counts the builds of that incarnation that ended with a version or a failure.
CREATE TABLE bundle_builds (
    bundle_id TEXT PRIMARY KEY,
    incarnation INTEGER NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    feed_runs_json TEXT NOT NULL DEFAULT '{}',
    definition_hash TEXT NOT NULL DEFAULT '',
    head_id TEXT,
    built_at TEXT,
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT,
    failed_at TEXT,
    stats_json TEXT,
    state_json TEXT,
    -- The last hit (bundle_key_hits.stored_seq) the last successful build saw.
    hits_read INTEGER NOT NULL DEFAULT 0,
    -- How many builds went ahead of a re-rank since the last build that ranked. Above 0, one is due.
    reranks_put_off INTEGER NOT NULL DEFAULT 0
) STRICT;

-- The head each bundle publishes, as it is defined now. A deleted bundle's build row can outlive it
-- until it is retired; it isn't that of a bundle created since with the same id, which has no head
-- before its own first build. Read a current head here, not from bundle_builds.
CREATE VIEW bundle_heads AS
SELECT r.bundle_id, r.head_id FROM bundle_builds r
JOIN bundles b ON b.id = r.bundle_id AND b.incarnation = r.incarnation
WHERE r.head_id IS NOT NULL;

-- The blobs each bundle version names (its head, every base and its files, every delta and segment,
-- the side index): a blob is collected once no retained version names it. Versions share most of
-- their blobs, so a row is an unbroken stretch of the bundle's versions, by number: `first` and
-- those after it before `until`, the first that no longer names the blob (null: the newest one
-- does). A blob named again later has another row. Retention deletes a row with the last version
-- in it, so a blob with a row is in use.
CREATE TABLE bundle_version_blobs (
    blake3 TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    first INTEGER NOT NULL,
    until INTEGER,
    PRIMARY KEY (blake3, bundle_id, first)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_version_blobs_open ON bundle_version_blobs(bundle_id) WHERE until IS NULL;

-- The blobs a build in progress wrote or names, but for those of the bundle's published version,
-- which stays while the build runs: each is registered in `blobs` before its file moves into the
-- store, and retention never collects a blob a row here names. Scratch: emptied when the build ends
-- (its commit registers what the version names) and at start, after which retention collects what
-- no version names. The build's other work (its changed keys, ops, staged keys, IP rules and runs,
-- ranks) is in files of its own under staging/ (docs/decisions/0060-entry-source-and-segment-format.md).
CREATE TABLE bundle_build_blobs (
    bundle_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (bundle_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_build_blobs_blob ON bundle_build_blobs(blake3);

-- A warning's identity (bundles.md §3: warn or allow bundle, value, feed; per block bundle, so
-- two block bundles taking one feed with different rule types never clear each other's), looked
-- up for every key a check holds or clears.
CREATE INDEX warnings_entry ON warnings(value, by_bundle_id, feed_id, kind, bundle_id);
CREATE INDEX warnings_by ON warnings(by_bundle_id, status);

-- Warning re-checks still to run (bundles.md §3 "When"; README §2 Restarts): `*` (everything),
-- `by:<warn or allow bundle>`, or `block:<block bundle>` (its open warnings whose feed, pairing
-- or entry went). A row is written before its job is queued and goes when the job finishes with
-- no newer request (`seq`); at start every row runs again.
CREATE TABLE warning_rechecks (
    target TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;

-- The `safety_check_against` / allow-block pairing digest the warnings were last checked against: a start
-- that finds another one re-checks everything (a change made while core was down).
CREATE TABLE warning_pairing (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    digest TEXT NOT NULL
) STRICT;

-- Whether a safety check ran (A-42, compiler::warn): per block bundle and warn or allow bundle,
-- how the newest check of the pair ended. `checked` (a build's check, or a re-check, compared
-- them; `count`: the names the reference bundle held) or `skipped` (the reference bundle was too
-- large to load: `over` is `patterns` or `ip_rules`, `count` how many it had read and `max` the
-- limit). A pair without a row, or with a re-check recorded in `warning_rechecks`, is
-- pending; a row whose pair the configuration no longer makes is ignored.
CREATE TABLE safety_checks (
    bundle_id TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    state TEXT NOT NULL,
    over TEXT,
    count INTEGER NOT NULL,
    max INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (bundle_id, reference_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX safety_checks_reference ON safety_checks(reference_id);

-- Browser lists: each list file core serves, with its metrics, the BLAKE3 of its text (ETag),
-- and the browser-input fingerprint (`input_blake3`) used to skip rewriting unchanged full
-- profile subscriptions when only DNS coverage changes.
CREATE TABLE browser_lists (
    path TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    written_at TEXT NOT NULL,
    version TEXT NOT NULL,
    stats_json TEXT,
    input_blake3 TEXT
) STRICT;

-- Active original Suricata signatures per feed, keyed by `(feed_id, gid, sid)` for Replace,
-- Aggregate (with revision comparison and expiry) and Ignore modes, kept distinct from extracted
-- DNS and IP entries. `disabled`: commented out by the publisher, and served as a comment.
-- Not WITHOUT ROWID: there most rows, about 1 KB each, would take an overflow page of their own.
CREATE TABLE feed_suricata_signatures (
    feed_id TEXT NOT NULL,
    gid INTEGER NOT NULL,
    sid INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    raw TEXT NOT NULL,
    disabled INTEGER NOT NULL,
    action TEXT NOT NULL,
    msg TEXT,
    first_run INTEGER NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    dropped_at TEXT,
    PRIMARY KEY (feed_id, gid, sid)
) STRICT;
CREATE INDEX feed_suricata_signatures_dropped ON feed_suricata_signatures(feed_id, dropped_at)
    WHERE dropped_at IS NOT NULL;

-- The rules files (`/lists/<bundle>.rules` by bundle id, `suricata/all`) served with signatures at
-- least once. When such a file has none left it is served empty, so that a sensor drops the rules it
-- loaded; `suricata-update` keeps them when the answer is an error.
CREATE TABLE suricata_rules_served (
    name TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;

-- Async lookups (core.md §7) ------------------------------------------------------------------
CREATE INDEX lookup_verdicts_changed ON lookup_verdicts(provider_id, changed_seq);
CREATE INDEX lookup_verdicts_obtained ON lookup_verdicts(provider_id, obtained_at);
CREATE INDEX lookup_blocks_unchecked ON lookup_blocks(id) WHERE answers_checked = 0;
-- The queue's only index by time: also the search for the next due row begins with next_at. Each lookup
-- writes every index of its row two or three times, so another one costs as much log as the row itself.
CREATE INDEX lookup_queue_order ON lookup_queue(next_at, class);

-- Re-check calls per provider and UTC day, so `recheck.max_per_day` holds across restarts: each
-- call's share is reserved before it is made and given back when the call doesn't count (none
-- made, rejected, or its result discarded).
CREATE TABLE lookup_recheck_days (
    provider_id TEXT NOT NULL,
    day TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (provider_id, day)
) STRICT, WITHOUT ROWID;

-- Each provider's last lookup_verdicts.changed_seq: it only increases (retention deleting the
-- rows with the newest numbers never lets a later write reuse a number a verdict set published).
CREATE TABLE lookup_verdict_seq (
    provider_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;

-- The q records whose lookup effects (re-check deadlines, answers checked against Blocks) core
-- applied, per edge and boot as seq ranges ([[first, last], …] JSON), written in the same
-- transaction as the effects, so an edge's resend after a failure applies them exactly once
-- (README §2 Restarts). Kept for the log retention window.
CREATE TABLE lookup_ingested (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_ingested_updated ON lookup_ingested(updated_at);

-- The answers (edge, boot, seq) a provider's category_answered alert has counted for a name
-- (core.md §7, §9 Dedupe), so an answer counts once: a later Block row's scan, or the answer's
-- own ingest after a scan found it, adds it no more. The newest few hundred per (provider, name)
-- by ts, kept for the log retention window (lookups::answered).
CREATE TABLE lookup_answers_counted (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (provider_id, name, edge_id, boot, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_answers_counted_ts ON lookup_answers_counted(ts);

-- Real answers no query record holds (check records, decision record 0042) in profiles alerting
-- on some provider's Blocks: per (name, profile, edge), how many arrived and when, so a Block of
-- the name stored later raises category_answered for them (lookups::answered). counted_json holds,
-- per provider, how many of the row's answers its alert has counted. Kept for the log retention
-- window (by last_seen), at most lookups::answered::MAX_UNRECORDED_ROWS rows.
CREATE TABLE lookup_unrecorded (
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL,
    counted_json TEXT NOT NULL,
    PRIMARY KEY (name, profile, edge_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_unrecorded_last_seen ON lookup_unrecorded(last_seen);

-- Verdict sets (core.md §7, bundles.md §4–§5): what each provider's current head holds. checksum
-- is the set checksum after the chain (hex), deltas_json the head's delta list, published_seq
-- the newest lookup_verdicts.changed_seq the head includes; overlay_entries and overlay_bytes
-- what its chain costs an edge's overlay budget (edge.md §17).
CREATE TABLE verdict_set_state (
    provider_id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    head_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    base_bytes INTEGER NOT NULL,
    index_id TEXT NOT NULL,
    index_bytes INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    deltas_json TEXT NOT NULL,
    published_seq INTEGER NOT NULL,
    base_records INTEGER NOT NULL,
    overlay_entries INTEGER NOT NULL,
    overlay_bytes INTEGER NOT NULL,
    base_at TEXT NOT NULL,
    published_at TEXT NOT NULL
) STRICT;

-- The current head's delta chain by name: each name's record value as the edge's overlay
-- holds it, or null for a delete. Emptied when the base is rebuilt.
CREATE TABLE verdict_set_overlay (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value BLOB,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;

-- The blobs each verdict-set version names (head, base, deltas): a blob is collected once no
-- retained version names it (storage.md §4). last_used_at / superseded_at as for bundle
-- versions.
CREATE TABLE verdict_set_blobs (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (provider_id, head_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE INDEX verdict_set_blobs_blob ON verdict_set_blobs(blake3);

-- The dataset this file holds (decision record 0240): one row, made at the first start and
-- replaced by each instance recovery, so a UI tab that read another dataset can tell (GET
-- identity) and its changes are refused (409 dataset_replaced).
CREATE TABLE dataset (
    id TEXT NOT NULL,
    since TEXT NOT NULL,
    source TEXT NOT NULL
) STRICT;

CREATE INDEX dnssec_queue_unstamped ON dnssec_queue(id) WHERE stamped = 0;
CREATE INDEX crosscheck_queue_unstamped ON crosscheck_queue(qname, qtype, "check") WHERE stamped = 0;

-- The LAN CA's root (core.md §11, security.md §2; lanca::rotation): one row, the current root
-- (its key and certificate are lanca/ca.{key,crt}). A rotation replaces the row and keeps no
-- previous root (decision record 0041). The new row is the rotation's commit point: at start,
-- the root staged in lanca/next-<hex>/ (the hex of its fingerprint) is put in place when this row
-- names it; every other staged root is discarded.
CREATE TABLE lanca_roots (
    fingerprint TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
) STRICT;

-- bundle_cold_share (core.md §9 Thresholds): per bundle with a cold part, since when its 24 h
-- cold share has been past 1 % (above_since), or back at or below it while its alert is open
-- (below_since), so the kind's threshold holds across restarts (README §2 Restarts). A row
-- goes when neither holds, or with its bundle's cold part.
CREATE TABLE cold_share_state (
    bundle_id TEXT PRIMARY KEY,
    above_since TEXT,
    below_since TEXT
) STRICT, WITHOUT ROWID;

-- bundle_psl_hits (compiler::guard, #49): the rules of each (bundle, feed) that block a public
-- suffix below the top level, the durable affected set behind that pair's grouped
-- `bundle_guardrail` alerts (ICANN as Warning under `public_suffix`, private-section entries as
-- Info under `public_suffix_private`). A row goes when its rule leaves the bundle (or the feed,
-- or the bundle, goes) or a `$badfilter` cancels it. alerted: the alert has shown this rule's
-- suffix; a suffix no row of which is alerted is newly affected and reopens a resolved alert.
CREATE TABLE bundle_psl_hits (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_hash TEXT NOT NULL,
    suffix TEXT NOT NULL,
    icann INTEGER NOT NULL DEFAULT 1,
    identity_json TEXT NOT NULL,
    alerted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id, rule_hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_psl_hits_suffix ON bundle_psl_hits(bundle_id, feed_id, icann, suffix);

-- bundle_cancellers (compiler::guard, #1345): the exception and `$badfilter` rules of each
-- (bundle, feed) the cross-feed scan found cancelling rules of other feeds of the bundle, or
-- couldn't check, behind that pair's grouped `cross_feed_cancellation` warning. cancelled: the
-- rules found cancelled, all of them when exhaustive, else at least these (0 when not proven: it
-- may cancel some); sample_json: the first of them as `raw (feed)` strings, at most 5. A scan of
-- the whole bundle that checked everything replaces the bundle's rows; another adds and updates
-- them. A row goes when its rule leaves the bundle (or the feed, or the bundle, goes). alerted:
-- the warning has shown this rule; a row not alerted reopens a warning resolved by hand.
-- unsupported: the row is instead an exception of a block bundle that leaves blocks of its own feed in
-- place, cancelled and sample_json being those blocks, behind the pair's `unsupported_exception`
-- warning; a block bundle's other rows are its `@@…$dnsrewrite` rules. own_name:
-- the two rules meet at a name one of them names, not only at names both patterns reach. scan_cut: the scan stopped before it met every rule this one may
-- cancel, so the bundle's warning on an incomplete scan stands.
CREATE TABLE bundle_cancellers (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_hash TEXT NOT NULL,
    identity_json TEXT NOT NULL,
    cancelled INTEGER NOT NULL,
    proven INTEGER NOT NULL,
    exhaustive INTEGER NOT NULL,
    sample_json TEXT NOT NULL,
    own_name INTEGER NOT NULL,
    scan_cut INTEGER NOT NULL DEFAULT 0,
    unsupported INTEGER NOT NULL,
    alerted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id, rule_hash)
) STRICT, WITHOUT ROWID;
CREATE INDEX bundle_cancellers_cancelled
    ON bundle_cancellers(bundle_id, feed_id, own_name DESC, cancelled DESC, rule_hash);

-- preset_pending (feeds::presets, #76): a preset install whose feeds a listing adds later (for
-- example a GitHub or Emerging Threats provider whose files exist only once it has listed them).
-- One row per (provider_id, preset_id), so multiple presets sharing one provider track their own
-- target bundle and files independently. source: the provider's source key at install; files_json:
-- the preset's files with no feed yet, each attached to bundle_id when its feed appears; state:
-- 'waiting', or why it stopped ('source_changed', 'bundle_missing', 'refused', with detail) until
-- the preset is installed again or the provider deleted. The row goes once every file has its feed.
CREATE TABLE preset_pending (
    provider_id TEXT NOT NULL,
    preset_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    source TEXT NOT NULL,
    files_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    detail TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (provider_id, preset_id)
) STRICT;

-- UniFi (#729, #741) ----------------------------------------------------------------------
-- Each edge's own controller, which it alone reads and writes: a single-site UniFi
-- controller such as the gateway's own Network application. The API key is the secret
-- api_key_secret names: never stored here. generation: random, new whenever the console, key or
-- trust changes (compared for equality only); the edge's snapshot and reads go with the old
-- one, and bindings and writes of another generation don't apply.
CREATE TABLE unifi_controllers (
    edge_id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    url TEXT NOT NULL,
    api_key_secret TEXT NOT NULL,
    trust_store_id TEXT,
    pin_sha256 TEXT,
    refresh_s INTEGER NOT NULL,
    max_age_s INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    -- The refresh core asks the edge for while it reports an assignment conflict (at most one new
    -- id per unifi::CONFLICT_REFRESH_S), and when it was set.
    refresh_id TEXT,
    refresh_at TEXT,
    -- Set when a read of this generation reports more than one site; cleared only by an accepted
    -- complete read of a supported single-site controller (or when the controller changes).
    multi_site_refused INTEGER NOT NULL DEFAULT 0,
    -- The address the console was last proven at. While url is another one, no read has shown yet that
    -- the same console answers there: the edge may write nothing.
    proven_url TEXT NOT NULL
) STRICT;

-- The controller reads the edges sent: each edge's newest by arrival sequence (`seq`), and each a
-- snapshot rests on, are kept. observed_at is the edge's time, at most a minute later than received_at.
CREATE TABLE unifi_reads (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    read_id TEXT NOT NULL UNIQUE,
    edge_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    complete INTEGER NOT NULL,
    version TEXT,
    cap_groups INTEGER NOT NULL,
    cap_tags INTEGER NOT NULL,
    cap_adoption INTEGER NOT NULL,
    cap_port_history INTEGER NOT NULL,
    cap_nat INTEGER NOT NULL,
    clock_synced INTEGER NOT NULL DEFAULT 1,
    error_code TEXT,
    error_detail TEXT
) STRICT;
CREATE INDEX unifi_reads_received ON unifi_reads(received_at);
CREATE INDEX unifi_reads_edge_seq ON unifi_reads(edge_id, seq);
CREATE INDEX unifi_reads_edge ON unifi_reads(edge_id, complete, seq);

-- Each edge's last complete read of its controller's site: the snapshot its
-- assignment is built from. body_json is the site's lists as read (`unifi::SiteInventory`).
CREATE TABLE unifi_sites (
    edge_id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL,
    name TEXT NOT NULL,
    descr TEXT NOT NULL,
    read_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    -- The controller's max_age_s when the read was stored: a later, longer one never revives it.
    max_age_s INTEGER NOT NULL,
    body_json TEXT NOT NULL,
    -- The MAC of the console's gateway, by the last read that showed exactly one connected: it tells the
    -- same console at a new address, or once UniFi calls the site by another id.
    gateway_mac TEXT,
    -- What UniFi called the site then: site_id is the id Picket keeps.
    current_site_id TEXT NOT NULL,
    -- When a read last showed another current_site_id (its observed_at).
    renamed_at TEXT
) STRICT;

-- A network of an edge's controller mapped to a profile, by its controller id (a rename keeps it).
-- name_at_bind: its name when bound. A network has one profile (additional = 0) and any number of
-- additional ones. generation: the controller's when the binding was made or last confirmed; under
-- another controller it doesn't apply until an operator confirms it again.
CREATE TABLE unifi_bindings (
    id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    additional INTEGER NOT NULL DEFAULT 0,
    name_at_bind TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX unifi_bindings_object ON unifi_bindings(edge_id, object_id, profile_id);
CREATE UNIQUE INDEX unifi_bindings_primary ON unifi_bindings(edge_id, object_id) WHERE additional = 0;
CREATE INDEX unifi_bindings_profile ON unifi_bindings(profile_id);

-- The client groups and device tags of deleted profiles that a controller may still hold, by their
-- controller ids: deleted there, then dropped here once a read that started after `at` lacks them.
CREATE TABLE unifi_deletions (
    edge_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    kind TEXT NOT NULL,
    object_id TEXT NOT NULL,
    name TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (edge_id, kind, object_id)
) STRICT, WITHOUT ROWID;

-- The assignments core issued (`assignments/<fp>/<id>.json`), as served: assignment_id is the
-- BLAKE3 of body_json. Kept while an edge may still fetch or report one (query-log retention
-- after last use), for replay. generation: the controller's it was built under (the body names
-- it too, so ids never repeat across controllers); a record joins topology only of that one.
CREATE TABLE unifi_assignments (
    edge_id TEXT NOT NULL,
    assignment_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    body_json TEXT NOT NULL,
    PRIMARY KEY (edge_id, assignment_id)
) STRICT, WITHOUT ROWID;

-- Per edge: the assignment issued now with the read its lease rests on, and the one
-- the edge last reported applying (`have.assignment`). gateway_id: the controller's id of the
-- gateway the edge runs on, by the last complete read that listed one. The edge's page has it as
-- its address, so it outlives the snapshot, which goes when the controller's settings change.
CREATE TABLE unifi_edge_state (
    edge_id TEXT PRIMARY KEY,
    assignment_id TEXT,
    read_id TEXT,
    observed_at TEXT,
    issued_at TEXT,
    applied_id TEXT,
    applied_observed_at INTEGER,
    applied_expires_at INTEGER,
    applied_read_id TEXT,
    applied_at TEXT,
    gateway_id TEXT
) STRICT;

-- Per edge, network and family, the redirect listener (`ip:port`) the edge last proved answering
-- under the controller generation in force (#742). Kept separately from `edge_status.heartbeat_json`
-- because a proven target outlives a report without one (so an edge's outage keeps the redirect
-- and queries fail closed); core uses it only under the generation in force.
CREATE TABLE unifi_nat_targets (
    edge_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    family TEXT NOT NULL,
    generation TEXT NOT NULL,
    target TEXT NOT NULL,
    target_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, network_id, family)
) STRICT, WITHOUT ROWID;

-- Per edge and network, the policy an operator confirmed through
-- `PUT unifi/network-policies` (#729), under the edge's controller generation it was confirmed
-- for. The policy in the edge's settings applies only while it equals this one and the edge's
-- controller generation in force is this one; otherwise it is suspended (the edge gets the default
-- one, and core removes none of the network's NAT rules) until it is confirmed again.
-- Only that request writes it: no other save of the edge confirms anything.
CREATE TABLE unifi_network_approvals (
    edge_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    destination TEXT NOT NULL,
    add_entries INTEGER NOT NULL DEFAULT 1,
    granularity TEXT NOT NULL DEFAULT 'per_device',
    on_full TEXT NOT NULL DEFAULT 'reply_anyway',
    confirm_before_answer INTEGER NOT NULL DEFAULT 0,
    approved_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, network_id)
) STRICT, WITHOUT ROWID;

-- Every port-53 NAT rule Picket created (#729), until its edge reads it back as gone (`state`
-- removed) or a person dismisses one it can't prove gone. marker: a random key for the record,
-- not on the controller; there rule_id, the description prefix, network_id and family prove it.
-- Listed to the edge whose controller it is on, so a lost `state.json` orphans none.
-- owner_edge, network_id, family: the intent it was made for (intent_key). generation: the
-- controller generation that last proved it Picket's. reported_by: the edge that last reported
-- it.
CREATE TABLE unifi_nat_rules (
    marker TEXT PRIMARY KEY,
    intent_key TEXT NOT NULL,
    owner_edge TEXT NOT NULL,
    network_id TEXT NOT NULL,
    family TEXT NOT NULL,
    generation TEXT NOT NULL,
    rule_id TEXT,
    target TEXT,
    state TEXT NOT NULL,
    error_code TEXT,
    error_detail TEXT,
    reported_by TEXT NOT NULL,
    first_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
-- Every render reads the rules that aren't gone; those that are stay as tombstones.
CREATE INDEX unifi_nat_rules_live ON unifi_nat_rules(marker, owner_edge) WHERE state NOT IN ('removed', 'dismissed');

-- Controller writes requested from the UI or by core (its groups and tags), listed in the edge's manifest while
-- `requested` and younger than the write lifetime; then `accepted`, `verified` or `failed` as
-- the edge reports, and `verified` once a complete read shows it. op_json: the `unifi::WriteOp`.
CREATE TABLE unifi_writes (
    write_id TEXT PRIMARY KEY,
    -- The controller generation it was asked under: listed and verified only under that one.
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    op_kind TEXT NOT NULL,
    target TEXT NOT NULL,
    op_json TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    state TEXT NOT NULL,
    error_code TEXT,
    error_detail TEXT,
    created_object TEXT,
    reported_at TEXT,
    -- When the edge made it, by the edge's clock (the clock its reads are dated by), Unix seconds.
    written_at INTEGER,
    -- The complete read that first showed the write's effect, started after it was made.
    verified_read_id TEXT,
    verified_observed_at TEXT
) STRICT;
CREATE INDEX unifi_writes_requested ON unifi_writes(requested_at);

-- Where each client and UniFi device of a site was attached, and from when (#729): one row per
-- change, from each edge's snapshots and the controller's history. at: at_ms as a
-- timestamp, for retention, which keeps each MAC's last row and last snapshot before the
-- query-log window (its state at the window's start) while it is still in use there.
-- event_key: the edge's key, unique per site. generation: the controller's the batch was read
-- under; every join and retention pass stays within one.
-- id: never reused, so addresses retention has yet to remove with their row never join a new one.
CREATE TABLE unifi_topology (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    event_key TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    at TEXT NOT NULL,
    mac TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    device INTEGER NOT NULL,
    name TEXT,
    network_id TEXT,
    wired INTEGER,
    switch_mac TEXT,
    port INTEGER,
    ap_mac TEXT,
    essid TEXT,
    clock_ahead INTEGER NOT NULL,
    received_at TEXT NOT NULL,
    -- The switch port's label the read gave (snapshots only).
    port_name TEXT
) STRICT;
CREATE UNIQUE INDEX unifi_topology_key ON unifi_topology(generation, site_id, event_key);
CREATE INDEX unifi_topology_mac ON unifi_topology(generation, site_id, mac, at_ms);
CREATE INDEX unifi_topology_port ON unifi_topology(generation, site_id, switch_mac, port, at_ms) WHERE switch_mac IS NOT NULL;
CREATE INDEX unifi_topology_at ON unifi_topology(at);

-- The addresses a snapshot row saw the MAC use (deleted with their row).
CREATE TABLE unifi_topology_ips (
    topology_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    PRIMARY KEY (topology_id, ip)
) STRICT, WITHOUT ROWID;
CREATE INDEX unifi_topology_ips_ip ON unifi_topology_ips(ip);

-- Each client's client groups and each UniFi device's tags as a site's complete reads listed
-- them (#729), one row per change by MAC and generation, kept apart from the topology. objects:
-- the ids, sorted, space-separated; empty when in none or no longer listed. listed: 0 when the
-- read no longer listed the MAC. at: at_ms as a timestamp, for retention, which keeps each
-- MAC's last row before the query-log window while it is still listed or changes in it.
CREATE TABLE unifi_membership (
    id INTEGER PRIMARY KEY,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    at TEXT NOT NULL,
    read_id TEXT NOT NULL,
    objects TEXT NOT NULL,
    icon TEXT,
    name TEXT,
    listed INTEGER NOT NULL
) STRICT;
CREATE INDEX unifi_membership_mac ON unifi_membership(generation, site_id, mac, at_ms);
CREATE INDEX unifi_membership_at ON unifi_membership(at);

-- Times a site's topology is complete for: the controller history read in full, and snapshots
-- at most unifi::SNAPSHOT_GAP_MS apart. to_at: to_ms as a timestamp, for retention.
CREATE TABLE unifi_topology_spans (
    id INTEGER PRIMARY KEY,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    to_at TEXT NOT NULL
) STRICT;
CREATE INDEX unifi_topology_spans_site ON unifi_topology_spans(generation, site_id, kind, to_ms);

-- Times an edge reported it couldn't read (truncated, unsupported, backfill_bound).
CREATE TABLE unifi_topology_gaps (
    id INTEGER PRIMARY KEY,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    to_at TEXT NOT NULL,
    reason TEXT NOT NULL
) STRICT;
CREATE INDEX unifi_topology_gaps_site ON unifi_topology_gaps(generation, site_id, to_ms);

-- The device context of the record that raised an alert, worked out at the record's time and
-- kept with the alert, so it outlives the topology history. identity: how the MAC is known
-- (observed on ingress, inferred from an address, unknown); location: observed, stale or
-- unknown; flags: space-separated (gap, address_reused, clock_ambiguous, disconnected,
-- neighbours_truncated). enrich_until: while the location is unknown or stale, a later topology
-- batch may still fill it from evidence at or before at_ms.
CREATE TABLE alert_device_context (
    alert_id INTEGER PRIMARY KEY,
    edge_id TEXT NOT NULL,
    -- The controller generation of the assignment the record names; null with site_id.
    generation TEXT,
    site_id TEXT,
    at TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    record_id TEXT NOT NULL,
    source_addr TEXT NOT NULL,
    mac TEXT,
    device_key TEXT,
    -- The network shown: the record's, else the located row's.
    network_id TEXT,
    -- The record's own network, which a later re-check of an inferred identity filters by.
    record_network_id TEXT,
    assignment_id TEXT,
    profile_id TEXT,
    selected TEXT,
    refusal TEXT,
    identity TEXT NOT NULL,
    location TEXT NOT NULL,
    name TEXT,
    device INTEGER,
    wired INTEGER,
    switch_mac TEXT,
    port INTEGER,
    port_name TEXT,
    ap_mac TEXT,
    essid TEXT,
    located_at_ms INTEGER,
    gap_reason TEXT,
    flags TEXT NOT NULL,
    enrich_until_ms INTEGER,
    enrich_attempts INTEGER NOT NULL DEFAULT 0,
    resolved_at TEXT NOT NULL,
    -- The device's client groups (or tags) at the time, space-separated, and the read's time.
    membership TEXT NOT NULL DEFAULT '',
    membership_at_ms INTEGER,
    icon TEXT
) STRICT;
CREATE INDEX alert_device_context_enrich ON alert_device_context(generation, site_id, enrich_attempts, at_ms) WHERE enrich_until_ms IS NOT NULL;

-- The devices that shared the alert device's port at its time, at most unifi::MAX_NEIGHBOURS.
CREATE TABLE alert_device_neighbours (
    alert_id INTEGER NOT NULL,
    mac TEXT NOT NULL,
    name TEXT,
    device INTEGER NOT NULL,
    PRIMARY KEY (alert_id, mac)
) STRICT, WITHOUT ROWID;

-- The controller-reported uplinks above it at its time, nearest first (depth 1), at most
-- unifi::MAX_PARENTS.
CREATE TABLE alert_device_parents (
    alert_id INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    mac TEXT NOT NULL,
    name TEXT,
    port INTEGER,
    port_name TEXT,
    PRIMARY KEY (alert_id, depth)
) STRICT, WITHOUT ROWID;
"#
);

/// `metrics.db`'s tables and indexes.
const METRICS_SQL: &str = r#"
CREATE TABLE series (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    UNIQUE (name, labels_json)
) STRICT;

-- ts: Unix milliseconds.
CREATE TABLE points (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    value REAL NOT NULL
) STRICT;
CREATE INDEX points_series_ts ON points(series_id, ts);
CREATE INDEX points_ts ON points(ts);

-- buckets: the JSON bucket array of one histogram sample (api.md §3).
CREATE TABLE histograms (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    buckets TEXT NOT NULL,
    sum REAL NOT NULL,
    count INTEGER NOT NULL
) STRICT;
CREATE INDEX histograms_series_ts ON histograms(series_id, ts);
CREATE INDEX histograms_ts ON histograms(ts);

CREATE TABLE samples (
    edge_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    boot TEXT NOT NULL,
    up_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX samples_edge_ts ON samples(edge_id, ts);
CREATE INDEX samples_ts ON samples(ts);

CREATE INDEX samples_edge_boot ON samples(edge_id, boot, ts);

-- The last core.db metric_outbox id applied to points (source `core`), written in the same
-- transaction as those points, so a restart between the two databases' commits counts each
-- outbox row once.
CREATE TABLE outbox_applied (
    source TEXT PRIMARY KEY,
    last_id INTEGER NOT NULL
) STRICT;
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every table of `core.db`, sorted.
    const CORE_TABLES: &[&str] = &[
        "activation_query_bounds",
        "activation_windows",
        "alert_device_context",
        "alert_device_neighbours",
        "alert_device_parents",
        "alert_evidence",
        "alert_evidence_answers",
        "alert_evidence_counts",
        "alert_evidence_rules",
        "alert_history",
        "alerts",
        "blobs",
        "browser_lists",
        "bundle_build_blobs",
        "bundle_builds",
        "bundle_cancellers",
        "bundle_feeds",
        "bundle_ip_shards",
        "bundle_key_hits",
        "bundle_psl_hits",
        "bundle_shards",
        "bundle_store",
        "bundle_version_blobs",
        "bundle_versions",
        "bundles",
        "cold_share_state",
        "config_changes",
        "config_revision",
        "crosscheck_queue",
        "crosscheck_seen",
        "dataset",
        "dnssec_queue",
        "dnssec_results",
        "edge_boots",
        "edge_configs",
        "edge_envelopes",
        "edge_events",
        "edge_external_health",
        "edge_grants",
        "edge_guard_releases",
        "edge_keys",
        "edge_manifests",
        "edge_named",
        "edge_nat_unverified",
        "edge_pending",
        "edge_pins",
        "edge_releases",
        "edge_requests",
        "edge_status",
        "edges",
        "entry_ids",
        "feed_changes",
        "feed_checks",
        "feed_daily_summaries",
        "feed_imports",
        "feed_provider_checks",
        "feed_provider_file_formats",
        "feed_provider_sqs_message_attributes",
        "feed_provider_sqs_messages",
        "feed_provider_state",
        "feed_providers",
        "feed_purges",
        "feed_run_ids",
        "feed_runs",
        "feed_runs_open",
        "feed_segments",
        "feed_state",
        "feed_store",
        "feed_suricata_signatures",
        "feeds",
        "forward_zones",
        "key_hit_seq",
        "lanca_roots",
        "log_clamped",
        "log_progress",
        "lookup_answers_counted",
        "lookup_blocks",
        "lookup_flushes",
        "lookup_ingested",
        "lookup_providers",
        "lookup_queue",
        "lookup_recheck_days",
        "lookup_trace_queries",
        "lookup_trace_results",
        "lookup_unrecorded",
        "lookup_verdict_seq",
        "lookup_verdicts",
        "manual_files",
        "metric_outbox",
        "picket_off",
        "plugins",
        "policy_drops",
        "preset_pending",
        "profile_trials",
        "profiles",
        "provider_secrets",
        "provider_tasks",
        "proxies",
        "rate_limit_pauses",
        "retro_progress",
        "retro_runs",
        "retro_values",
        "safety_checks",
        "secrets",
        "settings",
        "sqs_queue_state",
        "sqs_queues",
        "store_seq",
        "suricata_rules_served",
        "temp_allows",
        "tier_dry_runs",
        "trial_pending",
        "trust_stores",
        "ui_account",
        "unifi_assignments",
        "unifi_bindings",
        "unifi_controllers",
        "unifi_deletions",
        "unifi_edge_state",
        "unifi_membership",
        "unifi_nat_rules",
        "unifi_nat_targets",
        "unifi_network_approvals",
        "unifi_reads",
        "unifi_sites",
        "unifi_topology",
        "unifi_topology_gaps",
        "unifi_topology_ips",
        "unifi_topology_spans",
        "unifi_writes",
        "upstream_groups",
        "upstreams",
        "verdict_set_blobs",
        "verdict_set_overlay",
        "verdict_set_state",
        "verdict_sets",
        "warning_pairing",
        "warning_rechecks",
        "warnings",
        "wire_examples",
    ];

    /// Every table of `metrics.db`, sorted.
    const METRICS_TABLES: &[&str] = &["histograms", "outbox_applied", "points", "samples", "series"];

    fn fresh(dir: &Path) -> (DbOptions, DbOptions) {
        let (core, metrics) = (DbOptions::core(dir), DbOptions::metrics(dir));
        create_fresh(&core, &CORE).unwrap();
        create_fresh(&metrics, &METRICS).unwrap();
        (core, metrics)
    }

    /// `(name, strict)` of every table, sorted by name.
    fn tables(c: &Connection) -> Vec<(String, bool)> {
        let mut st = c
            .prepare(
                "SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND type = 'table' \
                 AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The baselines create exactly the listed tables, every one STRICT, with the version and
    /// `auto_vacuum = INCREMENTAL` (core.md §3) in place.
    #[test]
    fn the_baselines_create_every_table() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        for (opts, s, want) in [(&core, &CORE, CORE_TABLES), (&metrics, &METRICS, METRICS_TABLES)] {
            let c = Connection::open(&opts.path).unwrap();
            let got = tables(&c);
            let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, want, "{}", s.name);
            for (n, strict) in &got {
                assert!(strict, "{}: {n} isn't STRICT", s.name);
            }
            assert_eq!(user_version(&c).unwrap(), s.version, "{}", s.name);
            let av: i64 = c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
            assert_eq!(av, 2, "{}", s.name);
            let page: u32 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
            assert_eq!(page, opts.page_bytes, "{}", s.name);
        }
        check_databases(d.path()).unwrap();
    }

    /// A bundle row written without a pattern budget gets the one a new bundle gets.
    #[test]
    fn the_pattern_budget_defaults_agree() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let sql: String = Connection::open(&core.path)
            .unwrap()
            .query_row(
                "SELECT dflt_value FROM pragma_table_info('bundles') WHERE name = 'pattern_budget_mib'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let def = crate::config::model::BundleDef::default();
        assert_eq!(sql, def.pattern_budget_mib.to_string());
    }

    /// `create` refuses a database that holds a schema already, and changes nothing.
    #[test]
    fn create_refuses_a_database_with_a_schema() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let e = create_fresh(&core, &CORE).unwrap_err();
        assert!(format!("{e:#}").contains("already holds a schema"), "{e:#}");
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE t(x INTEGER)").unwrap();
        assert!(create(&mut c, &METRICS).is_err());
        assert!(c.prepare("SELECT * FROM series").is_err(), "nothing was created");
    }

    /// A file of a version no upgrade starts from, older or newer, is refused (exit 78, naming the
    /// file and both versions) and left as it is.
    #[test]
    fn another_version_is_refused_and_left_alone() {
        for v in [0, CORE.version - 1, CORE.version + 1] {
            let d = tempfile::tempdir().unwrap();
            let (core, _) = fresh(d.path());
            Connection::open(&core.path)
                .unwrap()
                .pragma_update(None, "user_version", v)
                .unwrap();
            let e = check_databases(d.path()).unwrap_err();
            assert_eq!(e.code, 78);
            assert!(e.message.contains("core.db"), "{}", e.message);
            assert!(
                e.message.contains(&format!("schema version {v};")),
                "{}",
                e.message
            );
            assert!(
                e.message.contains(&format!("reads version {}.", CORE.version)),
                "{}",
                e.message
            );
            assert_eq!(user_version(&Connection::open(&core.path).unwrap()).unwrap(), v);
        }
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        Connection::open(&metrics.path)
            .unwrap()
            .pragma_update(None, "user_version", METRICS.version + 1)
            .unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("metrics.db"), "{}", e.message);
    }

    /// A missing `core.db` is refused (the marker says an instance lives here); a missing
    /// `metrics.db` is created empty at its version.
    #[test]
    fn a_missing_core_db_is_refused_and_a_missing_metrics_db_created() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        std::fs::remove_file(&metrics.path).unwrap();
        check_databases(d.path()).unwrap();
        let c = Connection::open(&metrics.path).unwrap();
        assert_eq!(user_version(&c).unwrap(), METRICS.version);
        assert_eq!(tables(&c).len(), METRICS_TABLES.len());
        std::fs::remove_file(&core.path).unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("missing"), "{}", e.message);
        assert!(!core.path.exists(), "the check never creates core.db");
    }

    /// The files a fully initialized `metrics.db` has: its version, every table,
    /// `auto_vacuum = INCREMENTAL`, mode 0600, and no build file left beside it.
    fn assert_published(dir: &Path, metrics: &DbOptions) {
        use std::os::unix::fs::PermissionsExt;
        let c = Connection::open(&metrics.path).unwrap();
        assert_eq!(user_version(&c).unwrap(), METRICS.version);
        assert_eq!(tables(&c).len(), METRICS_TABLES.len());
        let av: i64 = c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
        assert_eq!(av, 2);
        let page: u32 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        assert_eq!(page, metrics.page_bytes);
        let mode = std::fs::metadata(&metrics.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let left: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("metrics.db.init"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Item 10 of #140: a start that stopped while it created `metrics.db` (an empty file, or
    /// one SQLite set up with no schema yet, or a build file never renamed) is resumed; a file
    /// with any schema object, or one that isn't a database, is refused and left as it is.
    #[test]
    fn an_interrupted_metrics_db_creation_is_resumed() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());

        // The file created, the schema never.
        std::fs::remove_file(&metrics.path).unwrap();
        crate::util::write_private_new(&metrics.path, b"").unwrap();
        check_databases(d.path()).unwrap();
        assert_published(d.path(), &metrics);

        // The file set up by SQLite (WAL, auto_vacuum), the schema never.
        std::fs::remove_file(&metrics.path).unwrap();
        crate::util::write_private_new(&metrics.path, b"").unwrap();
        drop(open_connection(&metrics, 1024).unwrap());
        assert!(std::fs::metadata(&metrics.path).unwrap().len() > 0);
        check_databases(d.path()).unwrap();
        assert_published(d.path(), &metrics);

        // A build stopped before its rename: its files go, the old file stays until replaced.
        std::fs::remove_file(&metrics.path).unwrap();
        let build = d.path().join("metrics.db.init");
        std::fs::write(&build, b"half a database").unwrap();
        std::fs::write(d.path().join("metrics.db.init-wal"), b"stale").unwrap();
        check_databases(d.path()).unwrap();
        assert_published(d.path(), &metrics);

        // Any schema object at version 0: not empty, refused and left alone.
        std::fs::remove_file(&metrics.path).unwrap();
        crate::util::write_private_new(&metrics.path, b"").unwrap();
        Connection::open(&metrics.path)
            .unwrap()
            .execute_batch("CREATE TABLE kept(x INTEGER)")
            .unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        let c = Connection::open(&metrics.path).unwrap();
        assert!(c.prepare("SELECT x FROM kept").is_ok());
        drop(c);

        // Garbage SQLite might read as an empty database (one byte, or shorter than a page), and
        // a page of garbage: refused, every byte kept.
        for garbage in [&b"x"[..], &[0u8; 100][..], &[7u8; 4096][..]] {
            std::fs::remove_file(&metrics.path).unwrap();
            std::fs::write(&metrics.path, garbage).unwrap();
            assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
            assert_eq!(std::fs::read(&metrics.path).unwrap(), garbage);
        }

        // A damaged database whose catalog reads empty (version 0, its schema page's cells
        // gone, a data page left): refused, every byte kept.
        std::fs::remove_file(&metrics.path).unwrap();
        {
            let c = Connection::open(&metrics.path).unwrap();
            c.execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")
                .unwrap();
        }
        let mut bytes = std::fs::read(&metrics.path).unwrap();
        bytes[103] = 0;
        bytes[104] = 0;
        std::fs::write(&metrics.path, &bytes).unwrap();
        {
            let c = Connection::open(&metrics.path).unwrap();
            assert!(is_empty(&c).unwrap(), "the fixture's catalog reads empty");
        }
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(std::fs::read(&metrics.path).unwrap(), bytes);

        // Journaling: the main file was set up with no schema, the schema is committed in the
        // WAL beside it. SQLite reads the WAL, so the file is not empty and is kept.
        std::fs::remove_file(&metrics.path).unwrap();
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("m.db");
        crate::util::write_private_new(&src, b"").unwrap();
        let mut writer = open_connection(
            &DbOptions {
                path: src.clone(),
                ..metrics.clone()
            },
            1024,
        )
        .unwrap();
        writer.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
        create(&mut writer, &METRICS).unwrap();
        writer
            .execute_batch("CREATE TABLE kept(x INTEGER) STRICT;")
            .unwrap();
        // Copied while the writer is open: its commits are in the WAL only.
        std::fs::copy(&src, &metrics.path).unwrap();
        let mut wal = src.as_os_str().to_owned();
        wal.push("-wal");
        std::fs::copy(&wal, side_files(&metrics.path)[0].clone()).unwrap();
        drop(writer);
        check_databases(d.path()).unwrap();
        let c = Connection::open(&metrics.path).unwrap();
        assert!(
            c.prepare("SELECT x FROM kept").is_ok(),
            "the WAL's schema was kept"
        );
        drop(c);

        // Not a database: refused, left alone.
        std::fs::remove_file(&metrics.path).unwrap();
        std::fs::write(&metrics.path, b"not a database, just some bytes in a file....").unwrap();
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert_eq!(
            std::fs::read(&metrics.path).unwrap(),
            b"not a database, just some bytes in a file...."
        );
    }

    /// A `metrics.db` written through a WAL that is copied, main file and WAL, while its writer
    /// is open: what is committed is in the WAL only. `sql` runs after the file is set up (WAL,
    /// one page); returns the main file's and the WAL's bytes.
    fn wal_fixture(metrics: &DbOptions, sql: &str) -> (Vec<u8>, Vec<u8>) {
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("m.db");
        crate::util::write_private_new(&src, b"").unwrap();
        let writer = open_connection(
            &DbOptions {
                path: src.clone(),
                ..metrics.clone()
            },
            1024,
        )
        .unwrap();
        writer.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
        writer.execute_batch(sql).unwrap();
        let main = std::fs::read(&src).unwrap();
        let wal = std::fs::read(&side_files(&src)[0]).unwrap();
        assert!(!wal.is_empty());
        drop(writer);
        (main, wal)
    }

    /// Replaces every file of `metrics.db` with `main` (none when `None`) and `wal`.
    fn lay(metrics: &DbOptions, main: Option<&[u8]>, wal: &[u8]) {
        for p in std::iter::once(metrics.path.clone()).chain(side_files(&metrics.path)) {
            remove_if_present(&p).unwrap();
        }
        if let Some(main) = main {
            std::fs::write(&metrics.path, main).unwrap();
        }
        std::fs::write(&side_files(&metrics.path)[0], wal).unwrap();
    }

    fn inspected() -> u32 {
        INSPECTED.with(|n| n.replace(0))
    }

    /// The files beside `metrics.db` and their bytes, sorted, for "left as it was".
    fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().starts_with("metrics.db"))
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// #140 review: a WAL with committed rows beside a missing or empty `metrics.db` is refused,
    /// and nothing of it is opened, checkpointed, renamed or removed; nor is a one-page file
    /// whose WAL holds rows but no version. A current database with an ordinary WAL passes
    /// without SQLite inspecting it as a candidate.
    #[test]
    fn metrics_files_with_wal_evidence_are_kept_or_refused_untouched() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        inspected();

        let (main, wal) = wal_fixture(&metrics, "CREATE TABLE t(x); INSERT INTO t VALUES (1);");
        for main in [None, Some(&b""[..])] {
            lay(&metrics, main, &wal);
            let before = snapshot(d.path());
            assert_eq!(
                classify_metrics(&metrics.path).unwrap(),
                MetricsFile::Ambiguous(if main.is_none() {
                    "is missing but a WAL or journal with content is beside it"
                } else {
                    "is empty but a WAL or journal with content is beside it"
                })
            );
            let e = check_databases(d.path()).unwrap_err();
            assert_eq!(e.code, 78);
            assert!(e.message.contains("may hold committed data"), "{}", e.message);
            assert_eq!(snapshot(d.path()), before, "left as it was");
        }

        // One page of version 0 with rows committed in its WAL: a database, refused by its
        // version through a read-only connection, nothing checkpointed or removed.
        lay(&metrics, Some(&main), &wal);
        let before = snapshot(d.path());
        assert_eq!(classify_metrics(&metrics.path).unwrap(), MetricsFile::Database);
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(
            snapshot(d.path()),
            before,
            "no checkpoint, no WAL removed, no SHM created"
        );
        assert_eq!(inspected(), 0);

        // This release's database (its schema checkpointed into the main file) with an
        // ordinary WAL holding rows: checked by its version, never inspected as a candidate.
        let (main, wal) = wal_fixture(
            &metrics,
            &format!(
                "{METRICS_SQL}; PRAGMA user_version = {}; PRAGMA wal_checkpoint(TRUNCATE); \
                 CREATE TABLE rows(x); INSERT INTO rows VALUES (1), (2);",
                METRICS.version
            ),
        );
        lay(&metrics, Some(&main), &wal);
        check_databases(d.path()).unwrap();
        assert_eq!(inspected(), 0);
        let c = Connection::open(&metrics.path).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM rows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    /// #140 review: a first page that reads as an empty database can hide pages beyond it (its
    /// header names one page, the file holds more). The physical length decides before SQLite
    /// is asked: refused, every byte kept.
    #[test]
    fn an_empty_looking_first_page_with_retained_pages_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        std::fs::remove_file(&metrics.path).unwrap();
        {
            let c = Connection::open(&metrics.path).unwrap();
            c.execute_batch(
                "CREATE TABLE t(x); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n \
                 WHERE i < 500) INSERT INTO t SELECT randomblob(100) FROM n;",
            )
            .unwrap();
        }
        let mut bytes = std::fs::read(&metrics.path).unwrap();
        assert!(bytes.len() > 4 * 4096);
        // Page 1's catalog emptied, and the header's page count says one page.
        bytes[103] = 0;
        bytes[104] = 0;
        bytes[28..32].copy_from_slice(&1u32.to_be_bytes());
        std::fs::write(&metrics.path, &bytes).unwrap();
        {
            let c = Connection::open_with_flags(&metrics.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
            let pages: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
            assert_eq!(pages, 1, "SQLite sees one page");
            assert!(is_empty(&c).unwrap(), "and an empty catalog");
        }
        inspected();
        assert_eq!(classify_metrics(&metrics.path).unwrap(), MetricsFile::Database);
        assert_eq!(inspected(), 0, "excluded by its length, not inspected");
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(std::fs::read(&metrics.path).unwrap(), bytes);
    }

    /// The immutable URI names the path whatever bytes it holds.
    #[test]
    fn the_immutable_uri_escapes_the_path() {
        assert_eq!(
            immutable_uri(Path::new("/a b/m?#%.db")),
            "file:///a%20b/m%3F%23%25.db?immutable=1"
        );
        assert_eq!(
            immutable_uri(Path::new("//var/lib/m.db")),
            "file:////var/lib/m.db?immutable=1"
        );
        assert_eq!(immutable_uri(Path::new("m.db")), "file:m.db?immutable=1");
        // It opens the file: a path that starts with `//` names the same file as with `/`.
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let doubled = format!("/{}", metrics.path.display());
        let c = Connection::open_with_flags(
            immutable_uri(Path::new(&doubled)),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        assert_eq!(user_version(&c).unwrap(), METRICS.version);
    }

    /// Every file named `<name>*` in `dir` with its bytes, sorted.
    fn files_of(dir: &Path, name: &str) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().starts_with(name))
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// A rollback-journal `metrics.db` of this release's schema at `version` with 9,000
    /// committed points, copied (main file and journal) while a transaction that first sets the
    /// version to `in_flight` and then rewrites every point spills its pages into the main file:
    /// a genuine hot journal, its records the original pages, the first page among them. SQLite
    /// doesn't spill the first page; a crash during the commit's write-back leaves it written,
    /// so the copy's header gets the in-flight version as that write-back puts it there.
    /// Returns the main file, the journal and the sum of the committed values.
    fn hot_journal_fixture(version: u32, in_flight: u32) -> (Vec<u8>, Vec<u8>, f64) {
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("m.db");
        let c = Connection::open(&src).unwrap();
        let mode: String = c
            .query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        c.execute_batch(METRICS_SQL).unwrap();
        c.execute_batch(&format!(
            "PRAGMA user_version = {version}; \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9000) \
             INSERT INTO points(series_id, ts, value) SELECT i % 7, i, i * 0.5 FROM n;"
        ))
        .unwrap();
        let sum: f64 = c
            .query_row("SELECT sum(value) FROM points", [], |r| r.get(0))
            .unwrap();
        c.execute_batch(&format!(
            "PRAGMA cache_size = 8; BEGIN; PRAGMA user_version = {in_flight}; \
             UPDATE points SET value = value + 1;"
        ))
        .unwrap();
        let mut main = std::fs::read(&src).unwrap();
        assert_eq!(
            evidence::header_version(&main),
            version,
            "the first page isn't spilled"
        );
        assert!(main.len() > 100 * 4096, "the spill wrote the main file");
        main[60..64].copy_from_slice(&in_flight.to_be_bytes());
        let journal = std::fs::read(&side_files(&src)[2]).unwrap();
        drop(c);
        (main, journal, sum)
    }

    /// #140 review: a hot rollback journal over a supported `metrics.db` (its committed version
    /// read from the journal's first page, though the main file's header says another) is
    /// accepted without the check touching a file, and SQLite's recovery on opening it restores
    /// the 9,000 committed points. One whose committed version is foreign is refused, every file
    /// kept as it was.
    #[test]
    fn a_hot_journal_is_recovered_when_supported_and_kept_when_foreign() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let journal_path = side_files(&metrics.path)[2].clone();
        let lay_journal = |main: &[u8], journal: &[u8]| {
            for p in std::iter::once(metrics.path.clone()).chain(side_files(&metrics.path)) {
                remove_if_present(&p).unwrap();
            }
            std::fs::write(&metrics.path, main).unwrap();
            std::fs::write(&journal_path, journal).unwrap();
        };

        let (main, journal, sum) = hot_journal_fixture(METRICS.version, 7);
        lay_journal(&main, &journal);
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(
            evidence::committed(&metrics.path).unwrap(),
            evidence::Committed::Version(METRICS.version)
        );
        inspected();
        check_databases(d.path()).unwrap();
        assert_eq!(inspected(), 0);
        assert_eq!(
            files_of(d.path(), "metrics.db"),
            before,
            "the check touched nothing"
        );
        let c = open_connection(&metrics, 1024).unwrap();
        assert_eq!(user_version(&c).unwrap(), METRICS.version);
        let (n, got): (i64, f64) = c
            .query_row("SELECT count(*), sum(value) FROM points", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((n, got), (9000, sum), "rolled back to the committed points");
        drop(c);

        let (main, journal, _) = hot_journal_fixture(99, METRICS.version);
        lay_journal(&main, &journal);
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(
            evidence::committed(&metrics.path).unwrap(),
            evidence::Committed::Version(99)
        );
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("schema version 99;"), "{}", e.message);
        assert_eq!(
            files_of(d.path(), "metrics.db"),
            before,
            "main, journal: as they were"
        );
    }

    /// #140 review: refusing an ordinary database of another version (WAL mode, nothing beside
    /// it) creates no WAL or SHM; with a SHM, an empty WAL and a journal that isn't hot beside
    /// it, every one of them is kept, content and existence. A zero-byte `core.db` with a
    /// committed WAL is refused as ambiguous and its WAL kept: SQLite would delete it.
    #[test]
    fn refusals_keep_every_file_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        {
            let c = open_connection(&metrics, 1024).unwrap();
            c.pragma_update(None, "user_version", 99).unwrap();
        }
        assert!(!side_files(&metrics.path)[0].try_exists().unwrap());
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(files_of(d.path(), "metrics.db"), before, "no WAL, no SHM created");

        let [wal, shm, journal] = side_files(&metrics.path);
        std::fs::write(&shm, vec![7u8; 32 * 1024]).unwrap();
        std::fs::write(&wal, b"").unwrap();
        std::fs::write(&journal, vec![0u8; 4096]).unwrap();
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(before.len(), 4);
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(files_of(d.path(), "metrics.db"), before, "SHM, WAL, journal kept");

        // A zero-byte core.db with a committed WAL beside it.
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("c.db");
        crate::util::write_private_new(&src, b"").unwrap();
        let mut writer = open_connection(
            &DbOptions {
                path: src.clone(),
                ..core.clone()
            },
            1024,
        )
        .unwrap();
        writer.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
        create(&mut writer, &CORE).unwrap();
        let committed_wal = std::fs::read(&side_files(&src)[0]).unwrap();
        assert!(committed_wal.len() > 4096);
        drop(writer);
        std::fs::write(&core.path, b"").unwrap();
        std::fs::write(&side_files(&core.path)[0], &committed_wal).unwrap();
        let before = files_of(d.path(), "core.db");
        assert_eq!(
            evidence::committed(&core.path).unwrap(),
            evidence::Committed::Ambiguous("is empty but a WAL or journal with content is beside it")
        );
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("may hold committed data"), "{}", e.message);
        assert_eq!(files_of(d.path(), "core.db"), before, "the committed WAL is kept");
    }

    /// The clean path: this release's `core.db` and `metrics.db` are accepted without a file
    /// created or changed, the metrics file never inspected as a candidate, and the barrier syncs
    /// the data directory.
    #[test]
    fn a_clean_start_opens_nothing_and_syncs_the_metrics_entry() {
        let d = tempfile::tempdir().unwrap();
        fresh(d.path());
        let before = files_of(d.path(), "");
        inspected();
        sync_hook::take();
        check_databases(d.path()).unwrap();
        assert_eq!(files_of(d.path(), ""), before);
        assert_eq!(inspected(), 0);
        assert_eq!(sync_hook::take(), vec![d.path().to_path_buf()]);
    }

    /// #140 review: a start that published `metrics.db` and then failed to sync the directory
    /// fails; the next starts retry the barrier before succeeding, failing again while it fails,
    /// and never inspect the published file as a candidate.
    #[test]
    fn a_failed_sync_after_publishing_is_retried_by_the_next_starts() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        std::fs::remove_file(&metrics.path).unwrap();
        inspected();
        sync_hook::take();
        sync_hook::fail_next(1);
        let e = check_databases(d.path()).unwrap_err();
        assert!(e.message.contains("injected fsync failure"), "{}", e.message);
        assert_eq!(e.code, 1, "retryable: a supervisor starts core again");
        assert!(
            metrics.path.try_exists().unwrap(),
            "renamed in before the sync failed"
        );
        for _ in 0..2 {
            sync_hook::fail_next(1);
            let e = check_databases(d.path()).unwrap_err();
            assert!(e.message.contains("cannot sync"), "{}", e.message);
            assert_eq!(e.code, 1, "retryable");
        }
        check_databases(d.path()).unwrap();
        assert_eq!(sync_hook::take(), vec![d.path().to_path_buf()]);
        assert_eq!(inspected(), 0, "a published file is never a candidate");
        assert_published(d.path(), &metrics);
    }

    /// What bundled SQLite reads as committed for the database at `db`: its files copied whole
    /// into a private directory and opened read-write there, where SQLite recovers them.
    /// Returns the version and the number of schema objects.
    fn sqlite_truth(db: &Path) -> (u32, i64) {
        let t = tempfile::tempdir().unwrap();
        let copy = t.path().join("t.db");
        std::fs::copy(db, &copy).unwrap();
        for (from, to) in side_files(db).iter().zip(side_files(&copy)) {
            if from.try_exists().unwrap() {
                std::fs::copy(from, to).unwrap();
            }
        }
        let c = Connection::open(&copy).unwrap();
        let v = user_version(&c).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        (v, n)
    }

    /// `evidence::committed` agrees with bundled SQLite's recovery of `db`, and leaves every
    /// file of it as it was. Returns the version.
    fn agrees_with_sqlite(db: &Path) -> u32 {
        let dir = db.parent().unwrap();
        let name = db.file_name().unwrap().to_string_lossy().into_owned();
        let before = files_of(dir, &name);
        let (truth, _) = sqlite_truth(db);
        assert_eq!(
            evidence::committed(db).unwrap(),
            evidence::Committed::Version(truth),
            "{}",
            db.display()
        );
        assert_eq!(files_of(dir, &name), before, "{} left as it was", db.display());
        truth
    }

    /// Writes `main` and the side files given as this data directory's `metrics.db`.
    fn lay_files(metrics: &DbOptions, main: &[u8], wal: Option<&[u8]>, journal: Option<&[u8]>) {
        for p in std::iter::once(metrics.path.clone()).chain(side_files(&metrics.path)) {
            remove_if_present(&p).unwrap();
        }
        std::fs::write(&metrics.path, main).unwrap();
        let [w, _, j] = side_files(&metrics.path);
        if let Some(wal) = wal {
            std::fs::write(w, wal).unwrap();
        }
        if let Some(journal) = journal {
            std::fs::write(j, journal).unwrap();
        }
    }

    /// Coordinator review: a lone header of this release's version, without its first page, is
    /// not a database; refused, left as it was.
    #[test]
    fn a_lone_current_version_header_is_refused_without_changing_it() {
        let dir = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(dir.path());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&metrics.path)
            .unwrap()
            .set_len(evidence::HEADER_LEN)
            .unwrap();
        let before = files_of(dir.path(), "metrics.db");
        assert_eq!(check_databases(dir.path()).unwrap_err().code, 78);
        assert_eq!(files_of(dir.path(), "metrics.db"), before);
    }

    /// #140 review: a hot journal of a transaction that began on a database of no pages (a first
    /// creation, spilled): SQLite rolls it back to an empty database, version 0, whatever the
    /// spilled main file holds. Refused, left as it was.
    #[test]
    fn a_hot_journal_from_an_empty_database_rolls_back_to_nothing() {
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("m.db");
        let c = Connection::open(&src).unwrap();
        c.execute_batch(&format!(
            "PRAGMA cache_size = 8; BEGIN; {METRICS_SQL}; PRAGMA user_version = {}; \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9000) \
             INSERT INTO points(series_id, ts, value) SELECT i % 7, i, i * 0.5 FROM n;",
            METRICS.version
        ))
        .unwrap();
        let main = std::fs::read(&src).unwrap();
        let journal = std::fs::read(&side_files(&src)[2]).unwrap();
        drop(c);
        assert!(main.len() > 4096 && !journal.is_empty());

        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        lay_files(&metrics, &main, None, Some(&journal));
        assert_eq!(
            sqlite_truth(&metrics.path),
            (0, 0),
            "SQLite rolls back to nothing"
        );
        assert_eq!(agrees_with_sqlite(&metrics.path), 0);
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert_eq!(files_of(d.path(), "metrics.db"), before);
    }

    /// #140 review: a multi-database transaction that committed (its super-journal removed) but
    /// whose journal for this file could not be deleted: SQLite reads the committed file
    /// (version 99), not the stale rollback image in the journal. Refused, left as it was.
    /// Root, which bypasses directory permissions, skips it.
    #[test]
    fn a_journal_whose_super_journal_is_gone_is_not_rolled_back() {
        use std::os::unix::fs::PermissionsExt;
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let attached = b.path().join("m.db");
        let c = Connection::open(a.path().join("main.db")).unwrap();
        c.execute("ATTACH ?1 AS b", [attached.to_str().unwrap()]).unwrap();
        c.execute_batch(&format!(
            "CREATE TABLE main.t(x); CREATE TABLE b.t(x); PRAGMA b.user_version = {};",
            METRICS.version
        ))
        .unwrap();
        c.execute_batch(
            "BEGIN; INSERT INTO main.t VALUES (1); INSERT INTO b.t VALUES (1); \
             PRAGMA b.user_version = 99;",
        )
        .unwrap();
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root bypasses directory permissions");
            return;
        }
        std::fs::set_permissions(b.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(
            std::fs::write(b.path().join("probe"), b"").is_err(),
            "not root: read-only"
        );
        // The commit point is the super-journal's removal; the journal in b/ can't be deleted.
        c.execute_batch("COMMIT").unwrap();
        std::fs::set_permissions(b.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let main = std::fs::read(&attached).unwrap();
        let journal = std::fs::read(&side_files(&attached)[2]).unwrap();
        drop(c);
        assert!(!journal.is_empty(), "a cold journal is left");
        assert_eq!(evidence::header_version(&main), 99);

        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        lay_files(&metrics, &main, None, Some(&journal));
        assert_eq!(
            sqlite_truth(&metrics.path).0,
            99,
            "the committed file, not the journal's image"
        );
        assert_eq!(agrees_with_sqlite(&metrics.path), 99);
        let before = files_of(d.path(), "metrics.db");
        let e = check_databases(d.path()).unwrap_err();
        assert!(e.message.contains("schema version 99;"), "{}", e.message);
        assert_eq!(files_of(d.path(), "metrics.db"), before);
    }

    /// #140 review: a hot journal over a supported database whose main header is torn (a crash
    /// in the commit's write-back of the first page): SQLite restores the first page from the
    /// journal and the whole database. Accepted without the check touching a file; core's
    /// open then recovers all 9,000 points.
    #[test]
    fn a_torn_header_with_a_hot_journal_is_recovered() {
        let (mut main, journal, sum) = hot_journal_fixture(METRICS.version, 7);
        main[..100].fill(0xa5);
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        lay_files(&metrics, &main, None, Some(&journal));
        assert_eq!(agrees_with_sqlite(&metrics.path), METRICS.version);
        let before = files_of(d.path(), "metrics.db");
        check_databases(d.path()).unwrap();
        assert_eq!(
            files_of(d.path(), "metrics.db"),
            before,
            "the check touched nothing"
        );
        let c = open_connection(&metrics, 1024).unwrap();
        let got: (i64, f64) = c
            .query_row("SELECT count(*), sum(value) FROM points", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(got, (9000, sum));
    }

    /// #140 review: a hot journal in several segments (synced as the transaction spilled), the
    /// first page journaled in a later one, whose header leaves the sizes to the first: SQLite
    /// rolls the first page back from it. Accepted, left as it was.
    #[test]
    fn a_first_page_in_a_later_journal_segment_is_rolled_back() {
        let other = tempfile::tempdir().unwrap();
        let src = other.path().join("m.db");
        let c = Connection::open(&src).unwrap();
        c.execute_batch(&format!(
            "{METRICS_SQL}; PRAGMA user_version = {}; \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) \
             INSERT INTO points(series_id, ts, value) SELECT i % 7, i, i * 0.5 FROM n;",
            METRICS.version
        ))
        .unwrap();
        c.execute_batch(
            "PRAGMA cache_size = 8; BEGIN; UPDATE points SET value = value + 1 WHERE rowid <= 10000; \
             PRAGMA user_version = 7; UPDATE points SET value = value + 1 WHERE rowid > 10000;",
        )
        .unwrap();
        let mut main = std::fs::read(&src).unwrap();
        let journal = std::fs::read(&side_files(&src)[2]).unwrap();
        drop(c);
        let magic = [0xd9u8, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
        let segments = (0..journal.len())
            .step_by(512)
            .filter(|&o| journal[o..].starts_with(&magic))
            .count();
        assert!(segments >= 2, "{segments} journal segment(s)");
        main[60..64].copy_from_slice(&7u32.to_be_bytes());

        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        lay_files(&metrics, &main, None, Some(&journal));
        assert_eq!(agrees_with_sqlite(&metrics.path), METRICS.version);
        check_databases(d.path()).unwrap();
    }

    /// #140 review: a main file of one page size beside a WAL of another (written after the
    /// database was rebuilt at 64 KiB pages): the check reads what SQLite reads.
    #[test]
    fn a_wal_of_another_page_size_reads_as_sqlite_reads_it() {
        let other = tempfile::tempdir().unwrap();
        let small = other.path().join("small.db");
        {
            let c = Connection::open(&small).unwrap();
            let _: String = c
                .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
                .unwrap();
            c.execute_batch(&format!(
                "CREATE TABLE t(x); PRAGMA user_version = {};",
                METRICS.version
            ))
            .unwrap();
        }
        let big = other.path().join("big.db");
        let w = Connection::open(&big).unwrap();
        w.execute_batch("PRAGMA page_size = 65536;").unwrap();
        let _: String = w
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
        w.execute_batch("PRAGMA wal_autocheckpoint = 0; CREATE TABLE t(x); PRAGMA user_version = 99;")
            .unwrap();
        let wal = std::fs::read(&side_files(&big)[0]).unwrap();
        drop(w);
        let main = std::fs::read(&small).unwrap();
        assert_eq!(u16::from_be_bytes([main[16], main[17]]), 4096);

        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        lay_files(&metrics, &main, Some(&wal), None);
        let truth = agrees_with_sqlite(&metrics.path);
        let before = files_of(d.path(), "metrics.db");
        assert_eq!(
            check_databases(d.path()).is_ok(),
            truth == METRICS.version,
            "{truth}"
        );
        if truth != METRICS.version {
            assert_eq!(files_of(d.path(), "metrics.db"), before);
        }
    }

    /// The other fixtures agree with SQLite too: hot journals over supported and foreign files,
    /// WALs with and without a version, a current file with an ordinary WAL.
    #[test]
    fn every_recovery_fixture_agrees_with_sqlite() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        for (version, in_flight) in [(METRICS.version, 7), (99, METRICS.version)] {
            let (main, journal, _) = hot_journal_fixture(version, in_flight);
            lay_files(&metrics, &main, None, Some(&journal));
            assert_eq!(agrees_with_sqlite(&metrics.path), version);
        }
        for sql in [
            "CREATE TABLE t(x); INSERT INTO t VALUES (1);".to_string(),
            format!("{METRICS_SQL}; PRAGMA user_version = {};", METRICS.version),
            format!(
                "{METRICS_SQL}; PRAGMA user_version = {}; PRAGMA wal_checkpoint(TRUNCATE); \
                 CREATE TABLE rows(x); INSERT INTO rows VALUES (1);",
                METRICS.version
            ),
        ] {
            let (main, wal) = wal_fixture(&metrics, &sql);
            lay_files(&metrics, &main, Some(&wal), None);
            agrees_with_sqlite(&metrics.path);
        }
    }

    /// Reads `rchar` and `wchar` of this process (`/proc/self/io`).
    fn process_io() -> (u64, u64) {
        let s = std::fs::read_to_string("/proc/self/io").unwrap();
        let field = |k: &str| -> u64 {
            s.lines()
                .find_map(|l| l.strip_prefix(k))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        (field("rchar:"), field("wchar:"))
    }

    /// Measures the check's I/O and latency (run alone: `--ignored --nocapture`): the clean
    /// path, a fully checkpointed WAL kept at about 58 MB, and a hot journal.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn measure_the_check() {
        let measure = |what: &str, db: &Path, runs: u32| {
            // A refusal is not a measured check.
            assert_eq!(
                evidence::committed(db).unwrap(),
                evidence::Committed::Version(METRICS.version),
                "{what}"
            );
            let (r0, w0) = process_io();
            let t0 = std::time::Instant::now();
            for _ in 0..runs {
                evidence::committed(db).unwrap();
            }
            let el = t0.elapsed() / runs;
            let (r1, w1) = process_io();
            eprintln!(
                "{what}: {el:?} per check, {} bytes read, {} bytes written per check",
                (r1 - r0) / u64::from(runs),
                (w1 - w0) / u64::from(runs)
            );
        };
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("tmp")).unwrap();
        let (_, metrics) = fresh(d.path());
        measure("clean, no WAL", &metrics.path, 1000);

        let src = d.path().join("tmp").join("src.db");
        crate::util::write_private_new(&src, b"").unwrap();
        let w = open_connection(
            &DbOptions {
                path: src.clone(),
                ..metrics.clone()
            },
            1024,
        )
        .unwrap();
        w.execute_batch(&format!(
            "PRAGMA journal_size_limit = -1; PRAGMA wal_autocheckpoint = 0; {METRICS_SQL}; \
             PRAGMA user_version = {}; CREATE TABLE fill(b BLOB);",
            METRICS.version
        ))
        .unwrap();
        for _ in 0..14 {
            w.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) \
                 INSERT INTO fill SELECT randomblob(4000) FROM n;",
            )
            .unwrap();
        }
        let (busy, log, done): (i64, i64, i64) = w
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((busy, log), (0, done), "fully checkpointed");
        std::fs::copy(&src, &metrics.path).unwrap();
        std::fs::copy(&side_files(&src)[0], &side_files(&metrics.path)[0]).unwrap();
        drop(w);
        let wal_len = std::fs::metadata(&side_files(&metrics.path)[0]).unwrap().len();
        eprintln!("checkpointed WAL kept: {wal_len} bytes");
        measure("checkpointed WAL kept", &metrics.path, 5);

        let (main, journal, _) = hot_journal_fixture(METRICS.version, 7);
        lay_files(&metrics, &main, None, Some(&journal));
        eprintln!("hot journal: {} bytes, main {} bytes", journal.len(), main.len());
        measure("hot journal", &metrics.path, 5);
    }

    /// CodeRabbit review: a FIFO where the WAL or journal goes is refused before anything opens
    /// it (a read would block startup while it holds the data directory lock), and kept.
    #[test]
    fn a_fifo_beside_a_database_is_refused_without_blocking() {
        use std::os::unix::fs::FileTypeExt;
        for side in [0, 2] {
            let d = tempfile::tempdir().unwrap();
            let (core, _) = fresh(d.path());
            let fifo = side_files(&core.path)[side].clone();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            let e = check_databases(d.path()).unwrap_err();
            assert_eq!(e.code, 78);
            assert!(e.message.contains("not a regular file"), "{}", e.message);
            assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        }
    }

    /// CodeRabbit review: a symlinked database is checked with the WAL and journal SQLite uses,
    /// those beside the file it links to; a WAL beside the link isn't SQLite's.
    #[test]
    fn a_symlinked_database_is_checked_where_sqlite_finds_its_wal() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("metrics.db");
        std::fs::rename(&metrics.path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &metrics.path).unwrap();
        // Ambiguous evidence beside the link only: not SQLite's, the target is read.
        std::fs::write(&side_files(&metrics.path)[0], b"not the writer's WAL").unwrap();
        assert_eq!(
            evidence::committed(&metrics.path).unwrap(),
            evidence::Committed::Version(METRICS.version)
        );
        check_databases(d.path()).unwrap();
        // A WAL beside the target is: the version its committed frames say.
        let (main, wal) = wal_fixture(&metrics, "CREATE TABLE t(x); PRAGMA user_version = 99;");
        std::fs::write(&target, main).unwrap();
        std::fs::write(&side_files(&target)[0], wal).unwrap();
        assert_eq!(
            evidence::committed(&metrics.path).unwrap(),
            evidence::Committed::Version(99)
        );
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        // As SQLite reads it through the link.
        let c = Connection::open(&metrics.path).unwrap();
        assert_eq!(user_version(&c).unwrap(), 99);
        drop((c, core));
    }

    /// CodeRabbit review: header fields SQLite refuses to read with are refused without opening
    /// the file: a read version past 2, payload fractions other than 64, 32, 32. A write version
    /// past 2 (read-only to this SQLite) is not.
    #[test]
    fn header_fields_sqlite_refuses_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let good = std::fs::read(&core.path).unwrap();
        for (at, value, refused) in [
            (19, 3u8, true),
            (21, 63, true),
            (22, 31, true),
            (23, 33, true),
            (18, 3, false),
        ] {
            let mut bytes = good.clone();
            bytes[at] = value;
            std::fs::write(&core.path, &bytes).unwrap();
            let got = evidence::committed(&core.path).unwrap();
            assert_eq!(
                matches!(got, evidence::Committed::NotDatabase(_)),
                refused,
                "byte {at} = {value}: {got:?}"
            );
            assert_eq!(std::fs::read(&core.path).unwrap(), bytes);
        }
    }

    /// CodeRabbit review: a database whose valid header declares more pages than the file holds
    /// (truncated) is refused, as SQLite refuses it, before startup publishes `metrics.db`; left
    /// as it was.
    #[test]
    fn a_truncated_database_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let bytes = std::fs::read(&core.path).unwrap();
        let page = u64::from(u16::from_be_bytes([bytes[16], bytes[17]]));
        let len = bytes.len() as u64;
        assert!(len >= 3 * page);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&core.path)
            .unwrap()
            .set_len(len - page)
            .unwrap();
        let before = files_of(d.path(), "");
        let e = check_databases(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains("truncated"), "{}", e.message);
        assert_eq!(files_of(d.path(), ""), before);
    }

    /// CodeRabbit review: only SQLite's verdicts on the files (corrupt, not a database) are
    /// refusals; an I/O failure, a full disk or a file it can't open is retried.
    #[test]
    fn only_sqlite_corruption_is_a_refusal() {
        use rusqlite::ffi;
        let err = |code| rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        assert!(evidence::is_corruption(&err(ffi::SQLITE_CORRUPT)));
        assert!(evidence::is_corruption(&err(ffi::SQLITE_NOTADB)));
        for code in [
            ffi::SQLITE_IOERR,
            ffi::SQLITE_FULL,
            ffi::SQLITE_CANTOPEN,
            ffi::SQLITE_NOMEM,
        ] {
            assert!(!evidence::is_corruption(&err(code)), "{code}");
        }
    }

    /// CodeRabbit review: the barrier of a symlinked `metrics.db` also syncs the directory that
    /// names the file it links to.
    #[test]
    fn the_barrier_syncs_a_symlinked_files_directory() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("metrics.db");
        std::fs::rename(&metrics.path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &metrics.path).unwrap();
        sync_hook::take();
        check_databases(d.path()).unwrap();
        assert_eq!(
            sync_hook::take(),
            vec![
                d.path().to_path_buf(),
                std::fs::canonicalize(elsewhere.path()).unwrap()
            ]
        );
    }

    /// CodeRabbit review: an unusable `tmp/` beside the database (one that can't take a new
    /// directory) doesn't stop the check of a recoverable database: the stand-ins go to the
    /// system's temporary directory. Root, which bypasses directory permissions, skips it.
    #[test]
    fn an_unusable_tmp_falls_back_to_the_systems() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let (main, wal) = wal_fixture(
            &metrics,
            &format!("{METRICS_SQL}; PRAGMA user_version = {};", METRICS.version),
        );
        lay_files(&metrics, &main, Some(&wal), None);
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root bypasses directory permissions");
            return;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(
            std::fs::create_dir(tmp.join("probe")).is_err(),
            "not root: read-only"
        );
        let got = evidence::committed(&metrics.path);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(got.unwrap(), evidence::Committed::Version(METRICS.version));
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    }

    /// CodeRabbit review: a workspace where the directory is made but the stand-ins can't all be
    /// (a full disk, a quota) is removed, and the system's temporary directory is used.
    #[test]
    fn a_workspace_that_fails_part_way_falls_back_to_the_systems() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let (main, wal) = wal_fixture(
            &metrics,
            &format!("{METRICS_SQL}; PRAGMA user_version = {};", METRICS.version),
        );
        lay_files(&metrics, &main, Some(&wal), None);
        evidence::fail_hook::fail_in(Some(tmp.clone()));
        let got = evidence::committed(&metrics.path);
        evidence::fail_hook::fail_in(None);
        assert_eq!(got.unwrap(), evidence::Committed::Version(METRICS.version));
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "the failed workspace is removed"
        );
    }

    /// CodeRabbit review: a page whose reserved space leaves fewer than 480 usable bytes is
    /// refused by the header gate, before a missing `metrics.db` is created.
    #[test]
    fn a_reserved_space_sqlite_refuses_is_refused_before_publication() {
        let d = tempfile::tempdir().unwrap();
        let (core, metrics) = fresh(d.path());
        let mut bytes = std::fs::read(&core.path).unwrap();
        bytes[16..18].copy_from_slice(&512u16.to_be_bytes());
        bytes[20] = 255;
        std::fs::write(&core.path, &bytes).unwrap();
        std::fs::remove_file(&metrics.path).unwrap();
        let got = evidence::committed(&core.path).unwrap();
        assert!(
            matches!(&got, evidence::Committed::NotDatabase(why) if why.contains("reserved space")),
            "{got:?}"
        );
        assert_eq!(check_databases(d.path()).unwrap_err().code, 78);
        assert!(!metrics.path.try_exists().unwrap(), "no metrics.db created");
        // 480 usable bytes is enough.
        bytes[20] = 32;
        std::fs::write(&core.path, &bytes).unwrap();
        assert!(!matches!(
            evidence::committed(&core.path).unwrap(),
            evidence::Committed::NotDatabase(why) if why.contains("reserved space")
        ));
    }

    /// CodeRabbit review: a workspace where the stand-ins are made but SQLite can't recover them
    /// (a quota reached by the WAL index, a page rolled back) is removed, and the system's
    /// temporary directory is used.
    #[test]
    fn a_workspace_whose_recovery_fails_falls_back_to_the_systems() {
        let d = tempfile::tempdir().unwrap();
        let (_, metrics) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let (main, wal) = wal_fixture(
            &metrics,
            &format!("{METRICS_SQL}; PRAGMA user_version = {};", METRICS.version),
        );
        lay_files(&metrics, &main, Some(&wal), None);
        evidence::fail_hook::fail_recovery_in(vec![tmp.clone()]);
        let got = evidence::committed(&metrics.path);
        evidence::fail_hook::fail_recovery_in(vec![]);
        assert_eq!(got.unwrap(), evidence::Committed::Version(METRICS.version));
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "the failed workspace is removed"
        );
    }

    /// CodeRabbit review: a data directory long enough that SQLite opens its databases but not
    /// stand-ins in its `tmp/` (SQLite refuses a path whose length plus 8 is over 512 bytes):
    /// the check recovers in the system's temporary directory instead of failing every start.
    #[test]
    fn a_data_directory_too_long_for_stand_ins_beside_it_falls_back() {
        use std::os::unix::ffi::OsStrExt;
        let root = tempfile::tempdir().unwrap();
        let mut dir = root.path().to_path_buf();
        // A data directory of 480 bytes: `metrics.db` beside it fits, a stand-in in its `tmp/`
        // (34 bytes longer) doesn't.
        let target = 480;
        while dir.as_os_str().as_bytes().len() + 101 < target {
            dir.push("d".repeat(100));
        }
        let rest = target - dir.as_os_str().as_bytes().len() - 1;
        dir.push("e".repeat(rest));
        assert_eq!(dir.as_os_str().as_bytes().len(), target);
        std::fs::create_dir_all(&dir).unwrap();
        let (_, metrics) = fresh(&dir);
        std::fs::create_dir(dir.join("tmp")).unwrap();
        let (main, wal) = wal_fixture(
            &metrics,
            &format!("{METRICS_SQL}; PRAGMA user_version = {};", METRICS.version),
        );
        lay_files(&metrics, &main, Some(&wal), None);
        let stand_in_len = dir.join("tmp").join(".db-check-0123456789abcdef").join("db");
        assert!(
            stand_in_len.as_os_str().as_bytes().len() + 8 > 512,
            "the fixture is long enough"
        );
        assert_eq!(
            evidence::committed(&metrics.path).unwrap(),
            evidence::Committed::Version(METRICS.version)
        );
        assert_eq!(std::fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        check_databases(&dir).unwrap();
    }

    /// CodeRabbit review: an offline backup's check of a `core.db` with a committed WAL works in
    /// the directory the backup writes to when neither usual workspace can recover it; the plain
    /// check, which has no such directory, reports the failure as retryable.
    #[test]
    fn an_offline_backup_checks_in_its_own_directory_when_others_fail() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let (main, wal) = wal_fixture(
            &core,
            &format!("{CORE_SQL}; PRAGMA user_version = {};", CORE.version),
        );
        std::fs::write(&core.path, main).unwrap();
        std::fs::write(&side_files(&core.path)[0], wal).unwrap();
        let out = tempfile::tempdir().unwrap();
        evidence::fail_hook::fail_recovery_in(vec![tmp.clone(), std::env::temp_dir()]);
        let plain = check_core(d.path());
        let using = check_core_using(d.path(), &[out.path().to_path_buf()]);
        evidence::fail_hook::fail_recovery_in(vec![]);
        assert_eq!(plain.unwrap_err().code, 1, "retryable");
        using.unwrap();
        assert_eq!(
            std::fs::read_dir(out.path()).unwrap().count(),
            0,
            "its stand-ins are removed"
        );
    }

    /// CodeRabbit review: the private directories an interrupted check left (its process killed
    /// before `Drop`) are removed by the next check of the same database, in every workspace,
    /// the system's temporary directory and a backup's output directory included; another
    /// database's are left alone.
    #[test]
    fn an_interrupted_checks_private_directories_are_removed_by_the_next() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let out = tempfile::tempdir().unwrap();
        let prefix = evidence::scratch_prefix(&evidence::lock_key(&core.path));
        let mut left = Vec::new();
        for base in [tmp.clone(), std::env::temp_dir(), out.path().to_path_buf()] {
            let stale = base.join(format!("{prefix}0123456789abcdef"));
            std::fs::create_dir(&stale).unwrap();
            std::fs::write(stale.join("db"), b"private pages").unwrap();
            left.push(stale);
        }
        let other = out.path().join(format!(
            "{}0123456789abcdef",
            evidence::scratch_prefix(Path::new("/elsewhere/core.db"))
        ));
        std::fs::create_dir(&other).unwrap();
        evidence::committed_using(&core.path, &[out.path().to_path_buf()]).unwrap();
        for stale in &left {
            assert!(!stale.try_exists().unwrap(), "{} removed", stale.display());
        }
        assert!(other.try_exists().unwrap(), "another database's is left alone");
    }

    /// CodeRabbit review: two separately locked data directories whose `core.db` link to one
    /// file don't share scratch names. A check under one directory's lock leaves the other's
    /// private directory (possibly in use by that directory's check) alone, and still removes
    /// what an interrupted check under its own lock left; the other's check removes its own.
    #[test]
    fn linked_databases_in_separately_locked_directories_keep_their_scratch() {
        let target_dir = tempfile::tempdir().unwrap();
        let (core, _) = fresh(target_dir.path());
        let (main, wal) = wal_fixture(
            &core,
            &format!("{CORE_SQL}; PRAGMA user_version = {};", CORE.version),
        );
        std::fs::write(&core.path, main).unwrap();
        std::fs::write(&side_files(&core.path)[0], wal).unwrap();
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a_db, b_db) = (a.path().join("core.db"), b.path().join("core.db"));
        for link in [&a_db, &b_db] {
            std::os::unix::fs::symlink(&core.path, link).unwrap();
        }
        let shared = tempfile::tempdir().unwrap();
        let (a_prefix, b_prefix) = (
            evidence::scratch_prefix(&evidence::lock_key(&a_db)),
            evidence::scratch_prefix(&evidence::lock_key(&b_db)),
        );
        assert_ne!(a_prefix, b_prefix, "separate locks, separate names");
        let a_live = shared.path().join(format!("{a_prefix}0123456789abcdef"));
        let b_left = shared.path().join(format!("{b_prefix}0123456789abcdef"));
        for dir in [&a_live, &b_left] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("db"), b"private pages").unwrap();
        }
        // B's check, which recovers the shared WAL in a stand-in, under B's lock only.
        assert_eq!(
            evidence::committed_using(&b_db, &[shared.path().to_path_buf()]).unwrap(),
            evidence::Committed::Version(CORE.version)
        );
        assert!(
            a_live.join("db").try_exists().unwrap(),
            "A's workspace is left alone"
        );
        assert!(
            !b_left.try_exists().unwrap(),
            "B's abandoned workspace is removed"
        );
        // A's next check removes A's own, once A's lock is its own again.
        evidence::committed_using(&a_db, &[shared.path().to_path_buf()]).unwrap();
        assert!(!a_live.try_exists().unwrap());
    }

    /// CodeRabbit review: the offline commands that write `core.db` (`passwd`, `edges add`)
    /// check it with the data directory as their last workspace, so a check neither usual
    /// workspace can serve doesn't block them; nothing is left in the data directory.
    #[test]
    fn offline_writers_check_in_the_data_directory_when_others_fail() {
        let d = tempfile::tempdir().unwrap();
        let (core, _) = fresh(d.path());
        let tmp = d.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let (main, wal) = wal_fixture(
            &core,
            &format!("{CORE_SQL}; PRAGMA user_version = {};", CORE.version),
        );
        std::fs::write(&core.path, main).unwrap();
        std::fs::write(&side_files(&core.path)[0], wal).unwrap();
        let before = files_of(d.path(), "core.db");
        evidence::fail_hook::fail_recovery_in(vec![tmp.clone(), std::env::temp_dir()]);
        let got = check_core_using(d.path(), &[d.path().to_path_buf()]);
        evidence::fail_hook::fail_recovery_in(vec![]);
        got.unwrap();
        assert_eq!(files_of(d.path(), "core.db"), before, "the originals untouched");
        let left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".db-check-"))
            .collect();
        assert!(left.is_empty(), "nothing left in the data directory: {left:?}");
    }
}
