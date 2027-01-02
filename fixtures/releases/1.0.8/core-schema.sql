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
CREATE TABLE alert_device_neighbours (
    alert_id INTEGER NOT NULL,
    mac TEXT NOT NULL,
    name TEXT,
    device INTEGER NOT NULL,
    PRIMARY KEY (alert_id, mac)
) STRICT, WITHOUT ROWID;
CREATE TABLE alert_device_parents (
    alert_id INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    mac TEXT NOT NULL,
    name TEXT,
    port INTEGER,
    port_name TEXT,
    PRIMARY KEY (alert_id, depth)
) STRICT, WITHOUT ROWID;
CREATE TABLE alert_evidence (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    record_json TEXT NOT NULL
) STRICT;
CREATE TABLE alert_evidence_answers (
    alert_id INTEGER NOT NULL,
    answer_id TEXT NOT NULL,
    source TEXT NOT NULL,
    wire BLOB NOT NULL,
    PRIMARY KEY (alert_id, answer_id, source)
) STRICT, WITHOUT ROWID;
CREATE TABLE alert_evidence_counts (
    alert_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (alert_id, kind, key)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE alert_history (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    change TEXT NOT NULL,
    detail_json TEXT
) STRICT;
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
CREATE TABLE blobs (
    blake3 TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
) STRICT, WITHOUT ROWID;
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
CREATE TABLE bundle_build_blobs (
    bundle_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (bundle_id, blake3)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE bundle_feeds (
    bundle_id TEXT NOT NULL,
    feed_id TEXT NOT NULL,
    rule_types_json TEXT,
    tier TEXT NOT NULL DEFAULT 'hot',
    position INTEGER NOT NULL DEFAULT 0,
    picket INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bundle_id, feed_id)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE bundle_store (
    bundle_id TEXT PRIMARY KEY,
    dir INTEGER NOT NULL UNIQUE,
    files_json TEXT NOT NULL DEFAULT '[]',
    dirs_json TEXT,
    counts_json TEXT NOT NULL DEFAULT '{}',
    damaged TEXT
) STRICT;
CREATE TABLE bundle_version_blobs (
    blake3 TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    first INTEGER NOT NULL,
    until INTEGER,
    PRIMARY KEY (blake3, bundle_id, first)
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
CREATE TABLE cold_share_state (
    bundle_id TEXT PRIMARY KEY,
    above_since TEXT,
    below_since TEXT
) STRICT, WITHOUT ROWID;
CREATE TABLE config_changes (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    source_ip TEXT,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    diff_json TEXT NOT NULL
) STRICT;
CREATE TABLE config_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
) STRICT;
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
CREATE TABLE crosscheck_seen (
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    "check" TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (qname, qtype, "check")
) STRICT, WITHOUT ROWID;
CREATE TABLE dataset (
    id TEXT NOT NULL,
    since TEXT NOT NULL,
    source TEXT NOT NULL
) STRICT;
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
CREATE TABLE edge_boots (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    edge_version TEXT,
    first_seen TEXT NOT NULL,
    superseded_at TEXT,
    PRIMARY KEY (edge_id, boot)
) STRICT, WITHOUT ROWID;
CREATE TABLE edge_configs (
    config_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
CREATE TABLE edge_envelopes (
    envelope_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    revisions_json TEXT NOT NULL,
    body BLOB NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
) STRICT;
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
CREATE TABLE edge_keys (
    edge_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    x25519_public TEXT NOT NULL,
    mlkem768_public TEXT NOT NULL,
    enrolled_at TEXT NOT NULL
) STRICT;
CREATE TABLE edge_manifests (
    manifest_id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL,
    pub_seq INTEGER NOT NULL,
    published_at TEXT NOT NULL,
    body_json TEXT NOT NULL,
    served_seq INTEGER
) STRICT;
CREATE TABLE edge_named (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    named_at TEXT NOT NULL,
    active_at TEXT,
    PRIMARY KEY (edge_id, kind, target)
) STRICT, WITHOUT ROWID;
CREATE TABLE edge_nat_unverified (
    edge_id TEXT NOT NULL,
    intent_key TEXT NOT NULL,
    PRIMARY KEY (edge_id, intent_key)
) STRICT, WITHOUT ROWID;
CREATE TABLE edge_pending (
    key_sha256 TEXT PRIMARY KEY,
    addr TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    claimed_name TEXT
) STRICT;
CREATE TABLE edge_pins (
    edge_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    id TEXT NOT NULL,
    served_seq INTEGER NOT NULL,
    pinned_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, kind, target, id)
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
CREATE TABLE entry_ids (next INTEGER NOT NULL) STRICT;
CREATE TABLE feed_changes (
    id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    check_id INTEGER,
    t_change TEXT,
    exact INTEGER,
    t_seen TEXT NOT NULL,
    origin TEXT
) STRICT;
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
CREATE TABLE feed_provider_checks (
    id INTEGER PRIMARY KEY,
    provider_id TEXT NOT NULL,
    t TEXT NOT NULL,
    cause TEXT NOT NULL,
    duration_ms INTEGER,
    ok INTEGER NOT NULL,
    error TEXT
) STRICT;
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
CREATE TABLE feed_provider_sqs_message_attributes (
    provider_id TEXT NOT NULL,
    message_seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    data_type TEXT NOT NULL,
    string_value TEXT,
    binary_value BLOB,
    PRIMARY KEY (provider_id, message_seq, name)
) STRICT;
CREATE TABLE feed_provider_sqs_messages (
    provider_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    queue_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    body TEXT NOT NULL,
    sent_at TEXT,
    message_group_id TEXT,
    received_at TEXT NOT NULL,
    byte_len INTEGER NOT NULL,
    PRIMARY KEY (provider_id, seq),
    UNIQUE (provider_id, queue_id, message_id)
) STRICT;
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
CREATE TABLE feed_purges (
    feed_id TEXT PRIMARY KEY,
    run_id INTEGER NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE TABLE feed_run_ids (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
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
CREATE TABLE feed_runs_open (
    run_id INTEGER PRIMARY KEY,
    feed_id TEXT NOT NULL,
    started_at TEXT NOT NULL
) STRICT;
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
CREATE TABLE forward_zones (
    id TEXT PRIMARY KEY,
    zone TEXT NOT NULL,
    group_id TEXT NOT NULL,
    fallback TEXT NOT NULL
) STRICT;
CREATE TABLE key_hit_seq (next INTEGER NOT NULL) STRICT;
CREATE TABLE lanca_roots (
    fingerprint TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
) STRICT;
CREATE TABLE log_clamped (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    lo INTEGER NOT NULL,
    hi INTEGER NOT NULL,
    hour TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, lo)
) STRICT, WITHOUT ROWID;
CREATE TABLE log_progress (
    hour TEXT NOT NULL,
    kind TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (hour, kind)
) STRICT, WITHOUT ROWID;
CREATE TABLE lookup_answers_counted (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (provider_id, name, edge_id, boot, seq)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE lookup_ingested (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot)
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
CREATE TABLE lookup_recheck_days (
    provider_id TEXT NOT NULL,
    day TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (provider_id, day)
) STRICT, WITHOUT ROWID;
CREATE TABLE lookup_trace_queries (
    edge TEXT NOT NULL, boot TEXT NOT NULL, seq INTEGER NOT NULL, provider TEXT NOT NULL,
    query_ts TEXT NOT NULL, clock_id TEXT NOT NULL, queued_us INTEGER NOT NULL, work TEXT, generation TEXT NOT NULL,
    version INTEGER NOT NULL, shared INTEGER NOT NULL, immediate TEXT,
    PRIMARY KEY(edge,boot,seq,provider)
) STRICT, WITHOUT ROWID;
CREATE TABLE lookup_trace_results (
    work TEXT NOT NULL, generation TEXT NOT NULL, after_version INTEGER NOT NULL DEFAULT 0, through_version INTEGER NOT NULL,
    clock_id TEXT NOT NULL, start_us INTEGER, end_us INTEGER NOT NULL, settled_us INTEGER NOT NULL,
    attempts INTEGER NOT NULL, outcome TEXT NOT NULL, joined INTEGER NOT NULL,
    recorded_at TEXT NOT NULL, PRIMARY KEY(work,generation,through_version)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE lookup_verdict_seq (
    provider_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;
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
CREATE TABLE manual_files (
    feed_id TEXT PRIMARY KEY,
    blob TEXT NOT NULL,
    version TEXT NOT NULL,
    saved_at TEXT NOT NULL
) STRICT;
CREATE TABLE metric_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bytes INTEGER NOT NULL DEFAULT 0,
    queued_at INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL
) STRICT;
CREATE TABLE picket_off (
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('bundle', 'feed')),
    owner_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    why TEXT NOT NULL CHECK (why IN ('admin', 'upgrade', 'blocked', 'unreadable')),
    PRIMARY KEY (owner_kind, owner_id, entry_id)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE profile_trials (
    profile_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    PRIMARY KEY (profile_id, bundle_id)
) STRICT;
CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    dns_name TEXT NOT NULL UNIQUE,
    system INTEGER NOT NULL DEFAULT 0,
    body_json TEXT NOT NULL,
    intent_json TEXT
) STRICT;
CREATE TABLE provider_secrets (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value_enc BLOB NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (provider_id, name)
) STRICT;
CREATE TABLE provider_tasks (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    next_at TEXT NOT NULL,
    every_s INTEGER,
    failures INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    PRIMARY KEY (provider_id, name)
) STRICT;
CREATE TABLE proxies (
    id TEXT PRIMARY KEY,
    body_json TEXT NOT NULL
) STRICT;
CREATE TABLE rate_limit_pauses (
    scope TEXT PRIMARY KEY,
    until TEXT NOT NULL
) STRICT;
CREATE TABLE retro_progress (
    hour TEXT PRIMARY KEY,
    seen INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0,
    run INTEGER NOT NULL DEFAULT 0,
    phase TEXT,
    cursor TEXT
) STRICT, WITHOUT ROWID;
CREATE TABLE retro_runs (
    seq INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL,
    feed_id TEXT NOT NULL,
    at TEXT NOT NULL
) STRICT;
CREATE TABLE retro_values (
    hour TEXT NOT NULL,
    run INTEGER NOT NULL,
    profile TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (hour, run, profile, value)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    display_name TEXT,
    value_enc BLOB NOT NULL,
    revision TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
) STRICT;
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
CREATE TABLE sqs_queues (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    queue_url TEXT NOT NULL,
    access_key_id TEXT NOT NULL,
    secret_access_key TEXT NOT NULL,
    proxy_id TEXT
) STRICT;
CREATE TABLE store_seq (next INTEGER NOT NULL) STRICT;
CREATE TABLE suricata_rules_served (
    name TEXT PRIMARY KEY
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
CREATE TABLE trial_pending (
    hour TEXT NOT NULL,
    rowid_ INTEGER NOT NULL,
    bundle TEXT NOT NULL,
    -- Whose head it waits for (bundles.incarnation): a later bundle with the id checks nothing.
    incarnation INTEGER NOT NULL,
    PRIMARY KEY (hour, rowid_, bundle)
) STRICT, WITHOUT ROWID;
CREATE TABLE trust_stores (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pem TEXT NOT NULL,
    mozilla_roots INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE TABLE ui_account (
    name TEXT PRIMARY KEY,
    password_argon2id TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    initial_password INTEGER NOT NULL DEFAULT 0 CHECK (initial_password IN (0, 1)),
    theme TEXT CHECK (theme IS NULL OR theme IN ('light', 'dark')),
    compact_rows INTEGER NOT NULL DEFAULT 0 CHECK (compact_rows IN (0, 1))
) STRICT;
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
CREATE TABLE unifi_deletions (
    edge_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    kind TEXT NOT NULL,
    object_id TEXT NOT NULL,
    name TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (edge_id, kind, object_id)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE unifi_nat_targets (
    edge_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    family TEXT NOT NULL,
    generation TEXT NOT NULL,
    target TEXT NOT NULL,
    target_at TEXT NOT NULL,
    PRIMARY KEY (edge_id, network_id, family)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE unifi_topology_gaps (
    id INTEGER PRIMARY KEY,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    to_at TEXT NOT NULL,
    reason TEXT NOT NULL
) STRICT;
CREATE TABLE unifi_topology_ips (
    topology_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    PRIMARY KEY (topology_id, ip)
) STRICT, WITHOUT ROWID;
CREATE TABLE unifi_topology_spans (
    id INTEGER PRIMARY KEY,
    generation TEXT NOT NULL,
    site_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    to_at TEXT NOT NULL
) STRICT;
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
CREATE TABLE verdict_set_blobs (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    PRIMARY KEY (provider_id, head_id, blake3)
) STRICT, WITHOUT ROWID;
CREATE TABLE verdict_set_overlay (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value BLOB,
    PRIMARY KEY (provider_id, name)
) STRICT, WITHOUT ROWID;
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
CREATE TABLE verdict_sets (
    provider_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    published_at TEXT NOT NULL,
    last_used_at TEXT,
    superseded_at TEXT,
    PRIMARY KEY (provider_id, head_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE warning_pairing (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    digest TEXT NOT NULL
) STRICT;
CREATE TABLE warning_rechecks (
    target TEXT PRIMARY KEY,
    seq INTEGER NOT NULL
) STRICT;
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
CREATE INDEX activation_windows_drop ON activation_windows(edge_id) WHERE transition_drop_json IS NOT NULL;
CREATE INDEX activation_windows_open ON activation_windows(edge_id, boot) WHERE status = 'open';
CREATE INDEX activation_windows_work ON activation_windows(status, dirty);
CREATE INDEX alert_device_context_enrich ON alert_device_context(generation, site_id, enrich_attempts, at_ms) WHERE enrich_until_ms IS NOT NULL;
CREATE INDEX alert_evidence_alert ON alert_evidence(alert_id, ts);
CREATE INDEX alert_evidence_alert_id ON alert_evidence(alert_id, id);
CREATE UNIQUE INDEX alert_evidence_record ON alert_evidence(alert_id, edge_id, boot, seq);
CREATE INDEX alert_evidence_rules_backfill ON alert_evidence_rules(alert_id) WHERE backfill_json IS NOT NULL;
CREATE INDEX alert_evidence_rules_domain ON alert_evidence_rules(domain);
CREATE INDEX alert_evidence_rules_ips ON alert_evidence_rules(alert_id) WHERE has_ips <> 0;
CREATE INDEX alert_history_alert ON alert_history(alert_id, id);
CREATE INDEX alerts_edge_state ON alerts(edge_id, state);
CREATE INDEX alerts_kind ON alerts(kind, last_seen);
CREATE INDEX alerts_kind_edge ON alerts(kind, edge_id);
CREATE INDEX alerts_last_seen ON alerts(last_seen);
CREATE INDEX alerts_quota ON alerts(kind, quota_group, severity, omitted_since) WHERE quota_group IS NOT NULL;
CREATE INDEX alerts_resolved ON alerts(state, resolved_at);
CREATE INDEX alerts_state ON alerts(state, last_seen);
CREATE INDEX alerts_unsettled ON alerts(kind, edge_id) WHERE state = 'open' OR resolved_by_hand = 1;
CREATE INDEX bundle_build_blobs_blob ON bundle_build_blobs(blake3);
CREATE INDEX bundle_cancellers_cancelled
    ON bundle_cancellers(bundle_id, feed_id, own_name DESC, cancelled DESC, rule_hash);
CREATE INDEX bundle_feeds_feed ON bundle_feeds(feed_id);
CREATE INDEX bundle_psl_hits_suffix ON bundle_psl_hits(bundle_id, feed_id, icann, suffix);
CREATE INDEX bundle_version_blobs_open ON bundle_version_blobs(bundle_id) WHERE until IS NULL;
CREATE INDEX bundle_versions_bundle ON bundle_versions(bundle_id);
CREATE INDEX bundle_versions_published ON bundle_versions(bundle_id, published_at);
CREATE INDEX config_changes_at ON config_changes(at);
CREATE INDEX config_changes_entity ON config_changes(entity, entity_id, id);
CREATE INDEX crosscheck_queue_next ON crosscheck_queue(next_at);
CREATE INDEX crosscheck_queue_unstamped ON crosscheck_queue(qname, qtype, "check") WHERE stamped = 0;
CREATE INDEX crosscheck_seen_at ON crosscheck_seen(at);
CREATE INDEX dnssec_queue_answer ON dnssec_queue(answer_id, received_at);
CREATE INDEX dnssec_queue_edge ON dnssec_queue(edge_id);
CREATE INDEX dnssec_queue_name ON dnssec_queue(qname, qtype) WHERE answer_id IS NULL;
CREATE INDEX dnssec_queue_next ON dnssec_queue(next_at);
CREATE INDEX dnssec_queue_unstamped ON dnssec_queue(id) WHERE stamped = 0;
CREATE INDEX dnssec_results_answer ON dnssec_results(answer_id, received_at);
CREATE INDEX dnssec_results_at ON dnssec_results(at);
CREATE INDEX dnssec_results_name ON dnssec_results(qname, qtype, at) WHERE answer_id IS NULL;
CREATE INDEX dnssec_results_qname_qtype_id ON dnssec_results(qname, qtype, id DESC);
CREATE INDEX edge_boots_edge ON edge_boots(edge_id, first_seen);
CREATE INDEX edge_boots_superseded ON edge_boots(superseded_at);
CREATE INDEX edge_configs_edge ON edge_configs(edge_id, published_at);
CREATE INDEX edge_configs_used ON edge_configs(last_used_at);
CREATE INDEX edge_envelopes_edge ON edge_envelopes(edge_id, created_at);
CREATE INDEX edge_envelopes_used ON edge_envelopes(last_used_at);
CREATE INDEX edge_events_at ON edge_events(at);
CREATE INDEX edge_events_edge_at ON edge_events(edge_id, at);
CREATE INDEX edge_events_kind ON edge_events(edge_id, kind, at);
CREATE UNIQUE INDEX edge_events_result ON edge_events(edge_id, result_id) WHERE result_id IS NOT NULL;
CREATE INDEX edge_grants_record ON edge_grants(record_id);
CREATE INDEX edge_grants_requested ON edge_grants(requested_at);
CREATE INDEX edge_manifests_edge ON edge_manifests(edge_id, pub_seq);
CREATE INDEX edge_pending_last_seen ON edge_pending(last_seen);
CREATE INDEX edge_pins_id ON edge_pins(kind, target, id);
CREATE INDEX feed_changes_check ON feed_changes(check_id);
CREATE INDEX feed_changes_feed ON feed_changes(feed_id, t_seen);
CREATE INDEX feed_changes_t ON feed_changes(t_seen);
CREATE INDEX feed_checks_feed ON feed_checks(feed_id, t);
CREATE INDEX feed_checks_provider_check ON feed_checks(provider_check_id);
CREATE INDEX feed_checks_t ON feed_checks(t);
CREATE INDEX feed_daily_summaries_day ON feed_daily_summaries(day);
CREATE INDEX feed_imports_feed ON feed_imports(feed_id, id);
CREATE INDEX feed_provider_checks_provider ON feed_provider_checks(provider_id, t);
CREATE INDEX feed_provider_checks_t ON feed_provider_checks(t);
CREATE INDEX feed_provider_sqs_messages_queue
    ON feed_provider_sqs_messages(queue_id);
CREATE INDEX feed_runs_blob ON feed_runs(blob);
CREATE INDEX feed_runs_feed ON feed_runs(feed_id, id);
CREATE INDEX feed_store_origin ON feed_store(origin_id, first_run);
CREATE INDEX feed_suricata_signatures_dropped ON feed_suricata_signatures(feed_id, dropped_at)
    WHERE dropped_at IS NOT NULL;
CREATE UNIQUE INDEX feeds_provider_file ON feeds(provider_id, file) WHERE provider_id IS NOT NULL;
CREATE INDEX log_clamped_hour ON log_clamped(hour);
CREATE INDEX lookup_answers_counted_ts ON lookup_answers_counted(ts);
CREATE UNIQUE INDEX lookup_blocks_dedupe ON lookup_blocks(provider_id, name, obtained_at);
CREATE INDEX lookup_blocks_name ON lookup_blocks(name);
CREATE INDEX lookup_blocks_obtained ON lookup_blocks(obtained_at);
CREATE INDEX lookup_blocks_unchecked ON lookup_blocks(id) WHERE answers_checked = 0;
CREATE INDEX lookup_flushes_provider ON lookup_flushes(provider_id, id DESC);
CREATE INDEX lookup_ingested_updated ON lookup_ingested(updated_at);
CREATE INDEX lookup_queue_order ON lookup_queue(next_at, class);
CREATE UNIQUE INDEX lookup_queue_trace ON lookup_queue(trace_key) WHERE trace_key IS NOT NULL;
CREATE INDEX lookup_result_expiry ON lookup_trace_results(recorded_at);
CREATE INDEX lookup_trace_expiry ON lookup_trace_queries(query_ts);
CREATE INDEX lookup_trace_work ON lookup_trace_queries(work,generation,version) WHERE work IS NOT NULL;
CREATE INDEX lookup_unrecorded_last_seen ON lookup_unrecorded(last_seen);
CREATE INDEX lookup_verdicts_changed ON lookup_verdicts(provider_id, changed_seq);
CREATE INDEX lookup_verdicts_obtained ON lookup_verdicts(provider_id, obtained_at);
CREATE INDEX policy_drops_feed ON policy_drops(feed_id, status);
CREATE UNIQUE INDEX policy_drops_rule ON policy_drops(feed_id, raw);
CREATE INDEX provider_tasks_next ON provider_tasks(next_at);
CREATE INDEX retro_runs_at ON retro_runs(at);
CREATE INDEX safety_checks_reference ON safety_checks(reference_id);
CREATE INDEX temp_allows_edge ON temp_allows(edge_id, updated_at);
CREATE INDEX temp_allows_edge_ended ON temp_allows(edge_id, ended_at, allow_id);
CREATE INDEX temp_allows_ended ON temp_allows(ended_at);
CREATE INDEX trial_pending_bundle ON trial_pending(bundle, hour, rowid_);
CREATE UNIQUE INDEX unifi_bindings_object ON unifi_bindings(edge_id, object_id, profile_id);
CREATE UNIQUE INDEX unifi_bindings_primary ON unifi_bindings(edge_id, object_id) WHERE additional = 0;
CREATE INDEX unifi_bindings_profile ON unifi_bindings(profile_id);
CREATE INDEX unifi_membership_at ON unifi_membership(at);
CREATE INDEX unifi_membership_mac ON unifi_membership(generation, site_id, mac, at_ms);
CREATE INDEX unifi_nat_rules_live ON unifi_nat_rules(marker, owner_edge) WHERE state NOT IN ('removed', 'dismissed');
CREATE INDEX unifi_reads_edge ON unifi_reads(edge_id, complete, seq);
CREATE INDEX unifi_reads_edge_seq ON unifi_reads(edge_id, seq);
CREATE INDEX unifi_reads_received ON unifi_reads(received_at);
CREATE INDEX unifi_topology_at ON unifi_topology(at);
CREATE INDEX unifi_topology_gaps_site ON unifi_topology_gaps(generation, site_id, to_ms);
CREATE INDEX unifi_topology_ips_ip ON unifi_topology_ips(ip);
CREATE UNIQUE INDEX unifi_topology_key ON unifi_topology(generation, site_id, event_key);
CREATE INDEX unifi_topology_mac ON unifi_topology(generation, site_id, mac, at_ms);
CREATE INDEX unifi_topology_port ON unifi_topology(generation, site_id, switch_mac, port, at_ms) WHERE switch_mac IS NOT NULL;
CREATE INDEX unifi_topology_spans_site ON unifi_topology_spans(generation, site_id, kind, to_ms);
CREATE INDEX unifi_writes_requested ON unifi_writes(requested_at);
CREATE INDEX verdict_set_blobs_blob ON verdict_set_blobs(blake3);
CREATE INDEX warnings_bundle ON warnings(bundle_id, status);
CREATE INDEX warnings_by ON warnings(by_bundle_id, status);
CREATE INDEX warnings_entry ON warnings(value, by_bundle_id, feed_id, kind, bundle_id);
CREATE INDEX warnings_status ON warnings(status, last_seen);
CREATE INDEX wire_examples_alert ON wire_examples(alert_id);
CREATE VIEW bundle_heads AS
SELECT r.bundle_id, r.head_id FROM bundle_builds r
JOIN bundles b ON b.id = r.bundle_id AND b.incarnation = r.incarnation
WHERE r.head_id IS NOT NULL;
