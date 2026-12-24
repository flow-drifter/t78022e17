// The UI's vocabulary (docs/decisions/0002-product-terminology.md): one label and one sentence
// for every enum value and status the UI shows, and whether the thing can change a DNS reply.
// Pages never write their own enum labels or show a raw identifier; `terms.test.ts` fails when
// core's API document gains a value without an entry here. When core exports presentation
// metadata (API-NEEDS A-12) this becomes the fallback.

/** Whether something can change what a device gets (enforcing) or only reports (observing). */
export type Mode = "enforcing" | "observing";

export interface Term {
  label: string;
  /** One sentence in user wording: what it is, where it applies or what follows from choosing it. */
  help?: string;
  /** What else follows from choosing it, where a sentence cannot hold it: shown under Details. */
  details?: readonly string[];
  mode?: Mode;
}

export const MODE: Record<Mode, Term> = {
  enforcing: { label: "Enforcing", help: "Can change the reply a device gets." },
  observing: { label: "Observing", help: "Never changes a reply. Produces findings, results or alerts for review." },
};

type Terms = Record<string, Term>;

export const QUEUE_WAIT = {
  rate_limited: { label: "Provider rate limited" },
  circuit_open: { label: "Provider circuit open" },
  invalid_credentials: { label: "Invalid credentials" },
  upstream_unreachable: {
    label: "Waiting for a reachable upstream",
    help: "DNSSEC checks wait until Core reaches a DoT or DoH member of its DNSSEC upstream group. If Core runs behind a UniFi gateway with a Picket edge, the edge's PicketEdge:DNS-Ext:* and PicketEdge:DNS-App:* policies reject that traffic unless an administrator ALLOW rule for Core sits above them (docs/unifi-controller.md, “First connection”).",
  },
  clock_unsynchronised: { label: "Clock not synchronised" },
  scheduled: { label: "Scheduled" },
  retry_backoff: { label: "Waiting to retry" },
  provider_busy: { label: "Waiting for a provider slot" },
  lane_full: { label: "Waiting for a lane slot" },
  disabled: { label: "Disabled" },
  not_configured: { label: "Not configured" },
} satisfies Record<import("@/api/schema").components["schemas"]["WaitingReason"], Term>;

export const QUEUE_DROP: Terms = {
  full: { label: "Queue full" }, too_old: { label: "Too old" },
  attempts: { label: "Out of retries" }, no_longer_applies: { label: "No longer applies" },
  daily_limit: { label: "Daily limit reached" },
};

export const QUEUE_STATE = {
  sampling: { label: "Awaiting first sample" }, unavailable: { label: "Counts unavailable" },
  ready: { label: "Ready" }, waiting: { label: "Waiting" },
  running: { label: "Running" }, idle: { label: "Idle" },
} satisfies Record<import("@/api/schema").components["schemas"]["QueueState"], Term>;

/** A bundle's purpose (`BundleDef.purpose`). */
export const BUNDLE_PURPOSE: Terms = {
  block: { label: "Block", help: "Names and addresses in this bundle are blocked for the profiles that use it.", mode: "enforcing" },
  allow: { label: "Allow", help: "Names in this bundle are answered even if a block bundle lists them, for the profiles that use it.", mode: "enforcing" },
  lookup_scope: { label: "Lookup scope", help: "Names that decide which queries are sent to a lookup provider. Never blocks or allows by itself." },
  reference: { label: "Reference", help: "Well-known names to compare block lists against in list safety checks. Never blocks or allows.", mode: "observing" },
  ids: { label: "IDS", help: "A Suricata rules file for a firewall's IDS, from the bundle's Suricata feeds. Never blocks or allows.", mode: "observing" },
};

/** A feed's category (`FeedDef.category`). */
export const CATEGORY: Terms = {
  security: { label: "Security", help: "Threats: malware, phishing, command and control." },
  privacy: { label: "Privacy", help: "Advertising and tracking." },
  mixed: { label: "Mixed", help: "Both, or not known." },
};

/** How a feed's file is parsed (`FeedDef.format`). A format is not a purpose. */
export const FEED_FORMAT: Terms = {
  adblock: { label: "Adblock", help: "Adblock-style rules: DNS, IP and browser rules." },
  hosts: { label: "Hosts", help: "Hosts-file lines: an address and a name." },
  plain: { label: "Plain domains", help: "One domain or address per line." },
  suricata: { label: "Suricata rules", help: "Suricata IDS rules. Rules that match only a DNS name, TLS SNI, HTTP host or certificate CN become name blocks, rules that match only listed addresses become IP blocks, and the bundle publishes every rule as written in its rules file." },
  "misp-warninglist": { label: "MISP warninglist", help: "A MISP warninglist file. It becomes reference data only in a reference bundle." },
};

export const RULE_TYPE: Terms = {
  dns: { label: "DNS", help: "Matched against the names of DNS queries and answers." },
  ip: { label: "IP", help: "Matched against the addresses in answers." },
  browser: { label: "Browser", help: "Published in browser lists for a content blocker; the edge does not use them." },
};

/** Where a block bundle's entries live on an edge (`BundleFeed.tier`). Block bundles only. */
export const TIER: Terms = {
  hot: { label: "In memory", help: "Checked for every query without a disk read." },
  cold: { label: "On disk", help: "Checked from the edge's disk when needed; uses little memory." },
  "auto": { label: "Automatic by use", help: "Entries that are hit stay in memory; the rest go to disk, within the bundle's memory cap." },
};

/** When an attached lookup provider is asked (`LookupAttachment.timing`). */
export const LOOKUP_TIMING = {
  before_answer: { label: "Before answering", help: "The edge waits for the verdict, within the time budget, and can block the query.", mode: "enforcing" },
  after_answer: { label: "After answering", help: "Core asks after the device got its answer, whether or not the query log keeps the query. It can raise an alert but not block.", mode: "observing" },
} satisfies Terms;

/** What core gets and keeps of a profile's queries that its log does not keep, under either choice that leaves some out. */
const UNLOGGED = [
  "For lookups, the edge sends core the name, type and profile of each query they need, never the device. Core asks the lookup providers about the names in their scope and keeps only what the checks need: the names, their verdicts and, per name, profile and edge, how many answers there were and when they were first and last seen.",
  "An answer a lookup provider marks bad still raises an alert if the profile's traffic alerts name that provider or, with none named, if it is a security provider the profile attaches. The alert gets no evidence from an answer that is not logged.",
  "During a rule update the edge sends core every query, with the device's address, so core can check the update. Of the queries the log doesn't keep, about 100,000 per update are checked, and the check reports the rest as not kept. Core keeps them only until the update is checked (until the query log retention, while a late report could still change the check), and nothing else can read them.",
  "An alert that check raises keeps copies of the records it concerns until the alert is deleted.",
];

/** The colours a profile can be shown in (`ProfileDef.colour`; `index.css` has the values), in the order new profiles take them. */
export const PROFILE_COLOUR = {
  teal: { label: "Teal" },
  indigo: { label: "Indigo" },
  orange: { label: "Orange" },
  pink: { label: "Pink" },
  olive: { label: "Olive" },
  cyan: { label: "Cyan" },
  magenta: { label: "Magenta" },
  brown: { label: "Brown" },
} satisfies Record<import("@/api/schema").components["schemas"]["ProfileColour"], Term>;

/**
 * Which of a profile's queries core keeps as records (`ProfileDef.query_log`): what the query log and everything
 * that reads it can see. Checks get the queries they need under every choice: lookups (decision record 0042) and
 * the check of each rule update, which takes every query served during the update (decision record 0043).
 */
export const QUERY_LOG: Terms = {
  all: {
    label: "All queries",
    help: "Every query is kept, so everything that reads queries works.",
    details: [
      "The query log, device views, traffic alerts (names found bad later included), the DNSSEC audit and trials all see every query.",
      "Alerts keep copies of the records they concern until the alert is deleted.",
    ],
  },
  blocked_and_problems: {
    label: "Blocked and problem queries",
    help: "Ordinary allowed queries are not kept. Lookups and rule updates still check them on core.",
    details: [
      "Kept: blocks, rewrites, refusals, answers the firewall replaced with SERVFAIL, queries whose lookup failed or timed out, and queries with an unchecked on-disk lookup.",
      "The query log, device views, alerts for names a feed lists later and the DNSSEC audit see almost nothing of the others.",
      "While a trial bundle is active on this profile, edges still forward queries matching the trial bundle so core records them until the trial ends; those records expire under normal short query-log retention.",
      ...UNLOGGED,
    ],
  },
  none: {
    label: "No queries",
    help: "No ordinary queries are kept; active trials record matches. Lookups and rule updates still check them on core.",
    details: [
      "Temporary allows are still recorded on core, with the name, the device and the profile.",
      "While a trial bundle is active on this profile, edges still forward queries matching the trial bundle so core records them until the trial ends; those records expire under normal short query-log retention.",
      ...UNLOGGED,
    ],
  },
};

/** The outcome of a feed update (`RunStatus`). Accepted updates passed their gates. */
export const UPDATE_STATUS: Terms = {
  accepted: { label: "Accepted", help: "Passed its safety gates and is now the feed's content. Edges get it when the bundles using the feed are built, published and applied." },
  held: { label: "Held", help: "Failed a gate that a confirming download can pass. The previous content stays in use." },
  rejected: { label: "Rejected", help: "Failed a gate that confirmation cannot pass. The previous content stays in use." },
  entries_expired: { label: "Entries expired", help: "Entries past their lifetime were removed from the feed. This changes its content, like an accepted update." },
};

/**
 * A safety finding's kind (`SafetyFinding.kind`). The two differ in effect, so they are worded
 * apart: one is advisory, the other means the entry does not block for some profiles.
 */
export const SAFETY_FINDING: Terms = {
  warn: { label: "Also on a reference list", help: "This blocking entry also appears in a reference bundle. It still blocks; review whether it should.", mode: "observing" },
  allow: { label: "Overridden by an allow bundle", help: "An allow bundle that a profile uses together with this block bundle allows the name, so the entry does not block for those profiles." },
};

/** Where a safety check of a block bundle against a reference or allow bundle stands (`SafetyCheck.state`, A-42). */
export const SAFETY_CHECK_STATE: Terms = {
  checked: { label: "Checked", help: "The newest check compared the block bundle's entries with every name the other bundle held." },
  pending: { label: "Waiting", help: "A check is due and has not ended, so what it finds is not recorded yet." },
  skipped: { label: "Not compared", help: "The other bundle was too large to load, so the newest check was skipped and found nothing." },
};

/** Why a safety check waits (`SafetyCheck.pending`). */
export const SAFETY_CHECK_PENDING: Terms = {
  recheck_waiting: { label: "A re-check of the reference or allow bundle is waiting" },
  build_waiting: { label: "The block bundle's build, which checks what it changes, runs or waits" },
  not_checked_yet: { label: "This pair has never been checked" },
};

/** What passed its limit when a safety check was skipped (`SafetyCheck.over`). */
export const SAFETY_CHECK_OVER: Terms = {
  patterns: { label: "patterns" },
  ip_rules: { label: "IP rules" },
};

/** What made a feed update (`RunKind`). */
export const UPDATE_KIND: Terms = {
  download: { label: "Download", help: "New content fetched from the provider." },
  save: { label: "Saved in editor", help: "Content saved in the manual feed editor." },
  reingest: { label: "Re-read", help: "The current content read again after a format or rule-policy change." },
  replay: { label: "Parser update", help: "The current content read again after a Picket update that reads lists differently. The provider was not asked." },
  expire: { label: "Expiry sweep", help: "Entries past their lifetime were closed." },
  import: { label: "Import", help: "Entries merged from an imported file." },
  rebuild: { label: "Rebuild", help: "The stored entries were damaged on disk and were built again from what could still be read and the downloads kept." },
};

/**
 * The checks a downloaded update must pass before it replaces a feed's content (`RunRow.gate`,
 * feeds/gates.rs). "Update gates", never "safety gates": safety is the list safety check.
 */
export const UPDATE_GATE: Terms = {
  change_ratio: {
    label: "Change limit",
    help: "The update adds and removes more entries at once than the feed's change limit allows. It is held, not refused: a later check that finds the same content confirms it.",
  },
  parser_scope: {
    label: "Lets more through",
    help: "A Picket update or a change of the feed's settings reads its lines differently, and some of the changes would allow more or skip more lookups. An administrator decides.",
  },
  drop: { label: "Large drop", help: "The update would remove nearly all entries of a rule type, which a broken source also looks like. It is rejected." },
  entries: { label: "Entry count", help: "The update has fewer or more entries than the feed allows. It is rejected." },
  parse_errors: { label: "Unreadable lines", help: "Too many of the file's lines cannot be read as rules. It is rejected." },
  format_mismatch: { label: "Format mismatch", help: "The downloaded file no longer matches this feed's confirmed format. It is rejected so active entries stay unchanged." },
  source_missing: { label: "File missing", help: "Picket no longer has the feed's current file, so it could not read it again after a Picket update or an edit of the feed's settings. The entries stay as they were read before, until the feed's next download." },
  source_unreadable: { label: "File damaged", help: "Picket's copy of the feed's current file cannot be read, so a Picket update could not read it again. The entries stay as they were read before, until the feed's next download." },
  replay_failed: { label: "Reading failed", help: "Reading the feed's current file again, after a Picket update or an edit of the feed's settings, stopped with an error. The entries stay as they were read before." },
  superseded: { label: "Replaced by a newer download", help: "A newer download arrived while this one waited, and was judged in its place." },
  import_stale: { label: "Import out of date", help: "The feed's format changed after the import was accepted, so the import was not applied. Import the file again." },
  import_dropped: { label: "Import given up", help: "The import could not be applied after several attempts. Import the file again." },
};

/** How a feed keeps a rule type's entries between updates (`ModeSpec.mode`). */
export const FEED_MODE: Terms = {
  replace: { label: "Replace", help: "Each update is the complete set: entries missing from it are removed." },
  aggregate: { label: "Keep adding", help: "Updates add and refresh entries; a missing entry stays until its lifetime ends." },
  drop: { label: "Not stored", help: "Entries of this rule type are not kept." },
};

/** How a line that is only a name matches (`FormatOptions.domains_as`). */
export const DOMAINS_AS: Terms = {
  exact: { label: "The name itself", help: "Only the listed name matches (AdGuard semantics)." },
  subdomains: {
    label: "The name and its subdomains",
    help: "The listed name and every name under it match. Single labels and public suffixes such as com and github.io still match only themselves.",
  },
};

/** What a line that is only an address or a CIDR block does (`FormatOptions.bare_ips`). */
export const BARE_IPS: Terms = {
  keep: { label: "Block the address", help: "The line is an IP rule for exactly those addresses." },
  ignore: { label: "Ignore the line", help: "The line is no rule. Each update counts the lines it ignored." },
};

/** When a feed provider is checked (`Trigger.kind`). */
export const CHECK_TRIGGER: Terms = {
  dynamic: { label: "Learned", help: "Picket learns when the provider's files usually change and checks then, never more often than the shortest interval." },
  cron: { label: "On a schedule", help: "Checked at the times of a schedule." },
  sqs: { label: "When a queue says so", help: "Checked when a message on an SQS queue announces a change." },
};

/** A bundle's build (`BundleStatus.status`, and `building`). A build says nothing about edges. */
export const BUILD_STATE: Terms = {
  ok: { label: "Built", help: "The last build succeeded. Whether edges run it is the delivery's to say." },
  failed: { label: "Build failed", help: "The last build failed. The bundle's page says why, and whether a previous build is retained." },
  never: { label: "Not built yet", help: "No build has finished. Nothing of this bundle is published." },
  building: { label: "Building", help: "A build is running or waiting its turn." },
};

/**
 * What a failed build leaves (`BundleStatus.previous`, and `previous` in `bundle_build_failed`'s
 * details). Core knows whether an earlier build is retained, not whether edges run it.
 */
export const PREVIOUS_BUILD = {
  version: "The previous build is retained",
  build: "The previous build is retained",
  none: "No build has succeeded yet",
} as const;

/** What a failed build means for the bundle, from what it left (`previous`). */
export function failedBuildEffect(previous: unknown): string {
  const left = typeof previous === "string" && Object.hasOwn(PREVIOUS_BUILD, previous) ? PREVIOUS_BUILD[previous as keyof typeof PREVIOUS_BUILD] : undefined;
  return [left && `${left}.`, "Newer feed content is not delivered."].filter(Boolean).join(" ");
}

/** What a lookup provider's failure means for a query asked before answering (`FailMode`). */
export const LOOKUP_FAIL_MODE: Terms = {
  open: { label: "Answer anyway", help: "When the provider fails or is too slow, the query is answered without its verdict." },
  closed: { label: "Block", help: "When the provider fails or is too slow, the query is blocked." },
};

/** A lookup provider's self-test (`SelfTestView.result`). */
export const SELF_TEST_RESULT: Terms = {
  pass: { label: "Passed", help: "The provider gave the verdict expected for the test name." },
  wrong: { label: "Wrong verdict", help: "The provider answered with a different verdict from the one the test name should get." },
  error: { label: "Error", help: "The provider call failed or timed out." },
  inconclusive: { label: "No verdict", help: "The test had no answer to judge, for example because of a rate limit, a pause or an open circuit breaker." },
};

/**
 * The two browser lists a profile publishes, by what each contains (`ListView.kind`; R20 of the
 * terminology record names them `not_covered_by_dns` and `all`).
 */
export const BROWSER_LIST_VARIANTS = [
  { kind: "not_covered_by_dns", name: "Browser rules Picket DNS doesn't already cover", who: "For a browser that always resolves through Picket." },
  { kind: "all", name: "All browser rules", who: "For a browser that may resolve elsewhere." },
] as const;

export const BROWSER_LIST_NOTE = "Names Picket blocks only by DNS are in neither list.";

/** What the edge did with a query (`LogRecord.decision`). */
export const DECISION: Terms = {
  allow: { label: "Allowed", help: "Answered normally." },
  block: { label: "Blocked", help: "Answered with the profile's block response." },
  rewrite: { label: "Rewritten", help: "Answered with a different record than the upstream gave." },
  refused: { label: "Refused", help: "Not answered: the source or the query was not admitted." },
  servfail: { label: "Failed", help: "No answer could be produced (SERVFAIL)." },
};

export const SEVERITY: Terms = {
  info: { label: "Info" },
  warning: { label: "Warning" },
  critical: { label: "Critical" },
};

export const ALERT_STATE: Terms = {
  open: { label: "Open" },
  resolved: { label: "Resolved" },
};

export const ALERT_TYPE: Terms = {
  security: { label: "Security" },
  operational: { label: "Operational" },
};

/** A temporary allow's state (`AllowState`). */
export const ALLOW_STATE: Terms = {
  active: { label: "Active", help: "In force on its edge." },
  revoked: { label: "Revoked", help: "The edge confirmed the revoke; its log has not reported the end yet." },
  ended: { label: "Ended", help: "The edge logged its end." },
  expired: { label: "Expired", help: "Past its reported expiry with no later news from the edge." },
};

/** Whose addresses a firewall grant covers (`FwGranularity`). */
export const FW_GRANULARITY: Terms = {
  per_device: {
    label: "Per device (its known addresses)",
    help: "The device that asked, plus its other addresses when its MAC is known; otherwise only the address that asked.",
  },
  global: { label: "Everyone on the edge", help: "Any device may reach an address once one device resolved it." },
};

export const FW_MODE: Terms = {
  enforce: { label: "Enforce", help: "Connections to addresses no device resolved are not let through by Picket's chain.", mode: "enforcing" },
  monitor: { label: "Monitor", help: "Counts what enforcement would not have let through; blocks nothing.", mode: "observing" },
  off: { label: "Off" },
};

/** What a profile does when the firewall set is full (`OnFull`). */
export const FW_ON_FULL: Terms = {
  reply_anyway: { label: "Answer anyway", help: "The device gets its answer; the connection may not be let through." },
  servfail: { label: "Fail the query", help: "The device gets SERVFAIL rather than an answer it cannot use." },
};

/**
 * Whether a network's answers wait for the edge's firewall (`NetworkPolicy.confirm_before_answer`).
 * Enforcing: on, a device gets a failed query in place of an answer it could not use.
 */
export const FW_CONFIRM = {
  true: {
    label: "Wait for the firewall",
    help: "An answer leaves only once the edge's firewall is confirmed open for every address in it; otherwise the query fails.",
    mode: "enforcing",
  },
  false: { label: "Answer without waiting", help: "An answer leaves after the edge's short wait, whether or not the firewall is confirmed open." },
} satisfies Terms;

/**
 * What confirming does not cover (issue #133's scope): said wherever the setting is offered, so
 * it is not taken for more than it is.
 */
export const FW_CONFIRM_LIMITS =
  "This confirms the firewall entry, not that the connection will work, and not which name or app uses the address afterwards: an address opened for one name is open for anything else at it. It does not stop DNS sent another way, such as encrypted DNS straight to a resolver's address. Where an edge's firewall only monitors or is off, nothing is confirmed and nothing is blocked.";

/** Why the edge's firewall failed a query in place of its answer (`fw.servfail` on a query record; `cause` of `fw_servfail`). */
export const FW_SERVFAIL: Terms = {
  ack_timeout: { label: "Firewall not confirmed in time", help: "The edge's firewall helper did not confirm an address of the answer within the edge's wait. Asking again usually succeeds." },
  helper_unreachable: { label: "Firewall helper unreachable", help: "The edge could not reach its firewall helper, so no address of the answer could be confirmed open." },
  helper_error: { label: "Firewall helper refused", help: "The edge's firewall helper refused to open an address of the answer." },
  set_full: { label: "Firewall set full", help: "The edge's firewall set, or the device's share of it, had no room for an address of the answer." },
  address_changed: { label: "Address moved to another device", help: "The source address belongs to another device now, so the firewall was not opened for it." },
};

export const BLOCK_RESPONSE: Terms = {
  nxdomain: { label: "No such name (NXDOMAIN)" },
  nodata: { label: "No records (NODATA)" },
  refused: { label: "Refused" },
  null_ip: { label: "Null address", help: "0.0.0.0 or :: for address queries, no records for other types." },
  custom_ip: { label: "Custom address", help: "The addresses set here for address queries, no records for other types." },
};

/** Which rules beyond plain blocks a feed keeps (`PolicyOption`). */
export const POLICY_OPTION: Terms = {
  drop: { label: "Drop" },
  keep: { label: "Keep" },
};

export const PRIVATE_REVERSE: Terms = {
  nxdomain: { label: "Answer locally (no such name)" },
  upstream: { label: "Send to the upstream group" },
};

export const RESPONSE_CHECKS: Terms = {
  skip_after_allow: { label: "Skip when an allow bundle matched" },
  all: { label: "Check every answer" },
};

export const PROTO: Terms = {
  udp: { label: "DNS (UDP)" },
  tcp: { label: "DNS (TCP)" },
  dot: { label: "DNS over TLS" },
  doh: { label: "DNS over HTTPS" },
};

/** What an edge answers on, by the id it reports (`ListenerCertView.listener`, `listener_failed`'s key). */
export const EDGE_LISTENER: Terms = {
  dns: { label: "DNS (UDP and TCP)", help: "Plain DNS. What every device speaks; queries are not encrypted on the way to the edge." },
  dot: { label: "DNS over TLS", help: "Encrypted DNS, usually on port 853. The device checks the edge's certificate." },
  doh: { label: "DNS over HTTPS", help: "Encrypted DNS over HTTPS, used by browsers. It also serves temporary allows." },
};

/** How an edge reaches an upstream (`UpstreamDef.protocol`). */
export const UPSTREAM_PROTOCOL: Terms = {
  dot: { label: "DNS over TLS", help: "Encrypted. The edge checks the upstream's certificate against its TLS name." },
  doh: { label: "DNS over HTTPS", help: "Encrypted. The edge checks the upstream's certificate against its TLS name." },
  udp: { label: "Plain DNS (UDP)", help: "Not encrypted: only for a resolver on your own network." },
  tcp: { label: "Plain DNS (TCP)", help: "Not encrypted: only for a resolver on your own network." },
};

/** How an upstream group picks an upstream for a query (`GroupStrategy`). */
export const GROUP_STRATEGY: Terms = {
  fastest: { label: "Fastest", help: "Each query goes to the upstream that has been answering faster; one that fails is left out until it answers again." },
  failover: { label: "In order", help: "Queries go to the first upstream in the list while it answers, and to the next one when it fails." },
};

/** What a forward zone does while its upstream group is down (`ZoneFallback`). */
export const ZONE_FALLBACK: Terms = {
  none: { label: "Fail the query", help: "Names in the zone get SERVFAIL while the zone's upstream group is down. They are never sent anywhere else." },
  default: { label: "Use the profile's upstream group", help: "While the zone's upstream group is down, names in the zone go to the profile's own upstream group." },
};

/**
 * A condition an edge reports as open (`StatusSummary.conditions[].kind`). `help` is the effect:
 * who is affected and whether filtering continues.
 */
export const EDGE_CONDITION: Terms = {
  upstream_down: { label: "Every upstream of a group is down", help: "Devices whose profile uses the group get no answers for names that are not cached." },
  redirect_missing: { label: "The port-53 redirect is unverified", help: "Some plain DNS queries may bypass filtering in any destination mode. Verify TCP and UDP port 53 on each network, including the configured IPv6 redirect or rejection." },
  helper_unreachable: { label: "The edge's helper is unreachable", help: "DNS filtering continues. The edge cannot change firewall entries until its helper answers again." },
  unifi_conflict: { label: "A UniFi setting conflicts with Picket", help: "A UniFi feature that answers or redirects DNS itself is on, so some queries may not reach this edge." },
  listener_failed: { label: "A DNS port could not be opened", help: "The edge does not answer on that port. Devices that use it get no answers from it." },
  ssd_unavailable: { label: "The SSD is unavailable", help: "Filtering continues. On-disk bundle data and the larger log spool are not available." },
  memory_low: { label: "Memory is low", help: "Filtering continues, but the edge's host may restart the edge." },
  fw_set_full: { label: "A firewall set is nearly full", help: "New destinations may not be let through for profiles that enforce the destination firewall." },
  spool_evicting: { label: "The log spool is dropping records", help: "Filtering continues. The query log will have gaps for this edge." },
  helper_disabled: { label: "Picket's firewall rules are disabled", help: "DNS filtering continues. UniFi rules still apply, including blocks that require a temporary Picket permission." },
  fw_layout_unknown: { label: "No place for the firewall check", help: "Picket cannot verify a safe place to permit destinations on this network. UniFi rules still apply. DNS filtering continues." },
  fw_catch_all: { label: "A network's destination block is unverified", help: "UniFi decides which destinations are reachable. Check the block and its position for each address family." },
  fw_drift: { label: "Firewall entries differ from the edge's own", help: "The edge repairs them. Until then some destinations may be wrongly let through or held back." },
  firmware_check_failed: { label: "The self-check after a firmware change failed", help: "The edge keeps running; what the new firmware changed may have broken part of its setup." },
  secrets_unavailable: { label: "The edge cannot use its secrets", help: "Its lookup providers keep the secret values they had. One that has none makes no calls until the edge can open what core sends it." },
  diag_off_ssd: { label: "Diagnostics cannot be written to the SSD", help: "Filtering continues. The edge's diagnostics go to the gateway's own storage instead, which wears it out." },
  spool_off_ssd: { label: "Waiting log records cannot be written to the SSD", help: "Filtering continues. The records go to the gateway's own storage instead, which wears it out." },
  oom_killed: { label: "The edge was killed for lack of memory", help: "It answered nothing until it restarted. After three such kills during the same configuration and bundle versions it stops trying them and keeps filtering with what it ran before." },
  external_health_failed: { label: "An external health check failed", help: "A local external health check drop-in reported a failure, stopped reporting, or could not be read." },
  external_health_repaired: { label: "An external health check repaired drift", help: "A local external health check drop-in detected drift and repaired it automatically." },
  ap_guard_deploy_failed: { label: "AP guard deployment failed", help: "The edge could not deploy or update picket-unifi-guard on a supported UniFi AP." },
  ap_guard_left_behind: { label: "AP guard left behind", help: "An access point that is no longer a target for picket-unifi-guard may still have it: the edge could not remove it, or cannot tell." },
  cold_unchecked: { label: "Cold lookups are unchecked", help: "Names stored only on the SSD cannot be checked right now, so queries for them pass without cold-set checking." },
  proxy_unreachable: { label: "A proxy cannot be reached", help: "Traffic routed through this proxy cannot connect until the proxy answers again." },
  unifi_assignment: { label: "Gateway refuses UniFi-assigned DNS", help: "This gateway has no current UniFi assignment lease or cannot verify its clock, so it refuses DNS queries until a valid assignment is active." },
  unifi_controller: { label: "UniFi controller request failed", help: "The gateway could not complete a controller read or write; existing assignments keep running until their lease ends." },
  unifi_assignment_conflict: { label: "UniFi profile assignment conflict", help: "A device matches multiple conflicting UniFi groups or tags; resolve the conflict in UniFi so Picket can assign one profile." },
  unifi_nat: { label: "UniFi port-53 NAT redirect needs attention", help: "A controller port-53 NAT rule conflicts with another rule, failed to apply, could not be verified, or still has cleanup pending, or a UniFi firewall policy may block redirected DNS." },
};

/** Why an edge cannot use its secrets (`secrets_unavailable`'s `reason`). */
export const SECRETS_UNAVAILABLE_REASON: Terms = {
  key_lost: { label: "Its secrets key was lost", help: "The edge made a new key. Core encrypts the secrets to it once the edge reports it." },
  key_unreadable: { label: "Its secrets key cannot be read", help: "Fix the key file's permissions on the edge, or make a new key there with picket-edge secrets-key rotate." },
  unopened: { label: "The edge cannot open the secrets core sent", help: "The secrets core sent do not open with the edge's key." },
  fetch: { label: "What core sent cannot be fetched", help: "The edge tries again on its next check." },
};

/** Why an edge's diagnostics go to the system journal instead of its SSD (`EdgeStatusView.diag_log.reason`). */
export const DIAG_LOG_REASON: Terms = {
  not_configured: { label: "no SSD is configured" },
  not_routed: { label: "the edge runs in a terminal, which keeps them" },
  not_checked: { label: "the SSD has not been checked since the edge started" },
  unmounted: { label: "the SSD is not mounted" },
  stale_mount: { label: "the SSD's mount is stale" },
  no_marker: { label: "the SSD has no Picket marker" },
  foreign: { label: "the SSD belongs to another Picket installation" },
  not_writable: { label: "the SSD cannot be written" },
  low_space: { label: "the SSD is low on space" },
  dir_refused: { label: "the logs directory's owner or permissions are refused" },
  floor: { label: "the SSD is down to its free-space floor" },
  write_error: { label: "writes to the SSD fail" },
  backlog: { label: "lines come faster than the SSD takes them" },
};

/** Something an edge reported happening (`EdgeStatusView.events[].kind`). */
export const EDGE_EVENT: Terms = {
  activated: { label: "Applied a version", help: "The edge started using a configuration, bundle or lookup data version." },
  activation_failed: { label: "Could not apply a version", help: "What the edge serves now is in its rollout status: the version it had, or, while it undoes a partly applied version, a mix of both." },
  update_ok: { label: "Software updated" },
  update_failed: { label: "Software update failed", help: "The edge keeps running its previous software version." },
  rules_repaired: { label: "Firewall rules repaired", help: "The edge put back firewall rules that were missing or changed." },
  panic: { label: "Internal error", help: "A task on the edge failed. A query's task answers that query with an error; other tasks restart, or stop the edge if it cannot run without them." },
  page_file_refetched: { label: "Page file could not be verified" },
  helper_protocol_mismatch: { label: "Helper version mismatch", help: "The edge and its helper speak different protocol versions." },
  tls_version_refused: { label: "A device's TLS handshake was refused", help: "A device tried an encrypted listener with a TLS handshake the edge does not accept: no TLS 1.3, or no signature algorithms." },
  tls_refusals_unlogged: { label: "TLS refusals not tied to a device", help: "When it stopped, the edge reported encrypted-listener refusals it had counted while it had no room to note which devices made them." },
  condition: { label: "Condition changed", help: "A condition the edge reports opened or cleared." },
  activation_started: { label: "Started applying a version", help: "The edge began staging or switching to a newly published configuration." },
  activation_completed: { label: "Finished applying a version", help: "The edge confirmed the published configuration is active." },
  activation_reverted: { label: "Reverted a failed version", help: "A configuration change failed mid-activation and the edge restored its previous rules." },
  activation_unstaged: { label: "Cleared a staged version", help: "The edge discarded a staged configuration that was superseded or could not proceed." },
  recovery_unavailable: { label: "Could not restore previous rules", help: "Activation failed and the edge could not complete rollback to its previous rules." },
  unifi_redirect_stop: { label: "Stopped a UniFi redirect", help: "The edge stopped or tore down a managed UniFi port-53 redirect." },
};

/** Something core asked an edge to do (`RequestView.kind`). */
export const EDGE_REQUEST: Terms = {
  flush_dns: { label: "Flush the answer cache" },
  flush_lookups: { label: "Flush a lookup provider's cached verdicts" },
  install_now: { label: "Install the software update" },
  revoked_allows: { label: "Revoke temporary allows" },
};

/** Where a request to an edge stands (`RequestState`). */
export const REQUEST_STATE: Terms = {
  pending: { label: "Waiting for the edge", help: "Core sends it until the edge reports it done." },
  applied: { label: "Done", help: "The edge reported it done." },
  retired: { label: "No longer applies", help: "It stopped applying before the edge did it, so core no longer sends it." },
};

/** Why a request stopped applying before the edge did it (`RequestView.retired_reason`). */
export const REQUEST_RETIRED: Terms = {
  provider_not_on_edge: {
    label: "The lookup provider no longer runs on this edge",
    help: "No profile uses it before answering any more, or it was deleted, so the edge keeps no cached verdicts of it to flush.",
  },
  release_not_offered: { label: "That software release is no longer offered", help: "Core offers another release now, or none. Ask for the update again to install the one offered." },
};

/** Where a secret stands on an edge that needs it (`DeliveryState`). */
export const SECRET_DELIVERY: Terms = {
  applied: { label: "In use", help: "The edge reports using the current value." },
  pending: {
    label: "Not in use yet",
    help: "Core sends the current value, encrypted to the edge's key. A new value shows as in use only once the edge reports using it.",
  },
  waiting_for_key: { label: "Waiting for the edge's key", help: "The edge has not reported the key core encrypts its secrets to, so none are sent yet. It reports it when it connects." },
  source_unavailable: { label: "Its source cannot be reached", help: "The store that holds the value does not answer now. The edge keeps the value it has." },
  no_value: { label: "No value", help: "The secret has no value, so what needs it on this edge cannot sign in to its service." },
};

/** How a rule took part in a decision (`Match.role`). */
export const MATCH_ROLE: Terms = {
  decisive: { label: "Decided", help: "This rule decided the reply." },
  also_matched: { label: "Also matched", help: "Matched too, but another rule had already decided." },
  overridden: { label: "Overridden", help: "Matched, but an exception cancelled it." },
  would_block: { label: "Would have blocked", help: "A rule of a bundle on trial. It did not change the reply.", mode: "observing" },
};

/**
 * Why a request got its profile: the edge's way (`selected` on a query record, `Observed.selected`,
 * `Reach.by_reason`) and core's for a plain request (`Configured.reason`), API-NEEDS A-4.
 */
/** Where an effective setting value comes from (DESIGN §6.3). */
export const PROVENANCE: Terms = {
  override: { label: "Overridden", help: "This value is set on this object." },
  preset: { label: "Inherited from", help: "This value comes from the preset the object was made from." },
  default: { label: "Picket default", help: "Nothing is overridden here; Picket's default applies." },
  managed: { label: "Managed by Picket", help: "Picket computes or protects this value; it cannot be changed here." },
};

/** The stages of delivery to edges (terminology §4). "Applied" is reserved for edges. */
export const ROLLOUT_STAGE: Terms = {
  saved: { label: "Saved", help: "Core stored the change." },
  built: { label: "Built", help: "The bundle compiled with the current feed content." },
  published: { label: "Published", help: "Core serves this version to edges." },
  applied: { label: "Applied", help: "An edge reports it is running this version." },
};

/** Why a version core published is not applied on an edge (`RolloutItem.reason`, API-NEEDS A-3). `help` is what happens next. */
export const ROLLOUT_REASON: Terms = {
  offline: { label: "Offline", help: "Core has not heard from the edge since it published this version. It applies it when it reconnects." },
  activating: { label: "Applying", help: "The edge is working on it and nothing has failed." },
  waiting_for_download: { label: "Waiting for a download", help: "The edge cannot fetch, check or store one of its files yet, and tries again." },
  over_budget: { label: "Over the memory budget", help: "It does not fit the edge's memory budget. The edge keeps running the previous version." },
  retrying: { label: "Retrying", help: "A step failed and the edge tries again." },
  reverting: {
    label: "Undoing a failed attempt",
    help: "A step failed after the edge had applied part of the new version. The edge keeps filtering while it goes back to what it ran before, then tries again.",
  },
  rejected: { label: "Refused by the edge", help: "The edge refused it and keeps running the previous version until core publishes another." },
  behind_failure: { label: "Waiting on another part", help: "Another part of the same configuration failed, and this one waits for it." },
  storage_unavailable: { label: "No SSD", help: "The edge runs it, but its part on the SSD is not loaded: there is no usable SSD." },
  not_loaded: { label: "SSD part not loaded", help: "The edge runs it, but its part on the SSD is not loaded yet." },
  unknown: { label: "Not reported", help: "The edge is online and does not run it, and its release does not say why." },
};

/** What an edge's DoT or DoH serves, as the edge reports it now (`ListenerCertState`, #160). `help` is what happens next. */
export const LISTENER_CERT_STATE: Terms = {
  current: { label: "Current root", help: "Its certificate comes from the current root." },
  other_root: {
    label: "Another root",
    help: "Its certificate comes from another root: the one before a zones change until its edge re-issues, which an online edge does within moments, or one core never made. Devices that trust the current root refuse it meanwhile.",
  },
  none: { label: "No certificate yet", help: "Its edge reports no certificate for it yet. An online edge asks core for one by itself." },
  offline: { label: "Edge offline", help: "Not known: its edge has no connection to core. When the edge reconnects it gets a certificate from the root that is current at that time." },
};

/** The areas alerts are filed under (core's `Area`): each has a tab on Alerts. */
export type AlertArea = "traffic" | "lists" | "health";

export const ALERT_AREA: Record<AlertArea, Term> = {
  traffic: { label: "Traffic", help: "A device made a request: something was blocked, or an answered name was found bad." },
  lists: { label: "Lists", help: "Rule quality: safety findings, broad rules, dropped rules, held updates, new feeds." },
  health: { label: "System health", help: "Edges, core, providers and storage." },
};

/**
 * One short name per alert kind, in user wording: the same words in Alerts, in the attention list
 * and under Settings, Alerts (the delay before alerting). The alert's own title says what happened
 * to what. Which area a kind belongs to is not here: every alert carries its own (`Alert.area`),
 * and core's catalogue (`GET alert-kinds`) says it for a kind (features/alerts/kinds.ts), with a
 * title for a kind that has no entry here yet.
 */
export const ALERT_KIND: Record<string, string> = {
  alert_evidence_full: "Alert evidence storage is full",
  allow_override: "Allow bundle overrides blocks",
  attribution_mismatch: "Replay disagrees with the edge",
  attribution_unavailable: "A decision cannot be replayed",
  broad_allow: "Very broad allow rule",
  broad_block: "Very broad block rule",
  bundle_build_failed: "Bundle build failed",
  bundle_cold_share: "Many blocks answered from disk",
  bundle_over_budget: "Bundle over its memory budget",
  bundle_guardrail: "Bundle guardrail finding",
  category_answered: "Answered name found bad later",
  category_blocked: "Blocked request on an alerting list",
  core_disk_low: "Core is low on disk space",
  crosscheck_paused: "Independent DNS checks paused",
  dns_redirect_exposure: "DNS redirect may have been bypassed",
  dns_redirect_repaired: "DNS redirect repaired without exposure",
  dnssec_bogus: "DNSSEC validation failed",
  dnssec_unavailable: "The DNSSEC audit is not progressing",
  guard_missing: "Picket Guard is not installed",
  network_cleanup_failed: "Deleted network cleanup failed",
  temporary_allow_refused: "Temporary allow refused by gateway",
  edge_activation_failed: "Edge could not apply a version",
  edge_crash_loop: "Edge keeps restarting",
  edge_firmware_check_failed: "Self-check after a firmware change failed",
  edge_firmware_unsupported: "Edge firmware is not supported",
  edge_fw_catch_all: "An edge's firewall has a catch-all rule in the way",
  edge_fw_drift: "Firewall entries differ from the edge's own",
  edge_fw_layout_unknown: "An edge's firewall layout is not recognised",
  edge_fw_repairs: "Firewall rules were repaired",
  edge_fw_ack_late: "Firewall confirmations are running late",
  edge_fw_set_full: "Firewall set nearly full",
  edge_helper_disabled: "Picket's firewall rules are disabled",
  edge_helper_unreachable: "An edge's helper cannot be reached",
  edge_key_mismatch: "Edge connected with an unexpected key",
  edge_listener_failed: "Edge can't open a DNS port",
  edge_memory_low: "Edge memory is low",
  edge_offline: "An edge is offline",
  edge_page_file_refetched: "Page file could not be verified",
  edge_panic: "Internal error on an edge",
  edge_redirect_missing: "An edge's port-53 redirect is unverified",
  edge_spool_evicting: "Edge is dropping query records",
  edge_secrets_unavailable: "An edge cannot use its secrets",
  edge_oom_killed: "An edge ran out of memory",
  edge_proxy_unreachable: "An edge cannot reach a proxy",
  edge_external_health_failed: "An edge's external health check failed",
  edge_external_health_repaired: "An edge's external health check repaired drift",
  edge_ap_guard_deploy_failed: "AP guard deployment failed",
  edge_ap_guard_left_behind: "AP guard left behind",
  possible_overblock: "Block that a feed's own exception covers",
  proxy_unreachable: "Core cannot reach a proxy",
  edge_ssd_unavailable: "An edge's disk is unavailable",
  edge_diag_off_ssd: "An edge's diagnostics are off its SSD",
  edge_spool_off_ssd: "An edge's waiting log records are off its SSD",
  edge_cold_unchecked: "An edge let names through unchecked",
  edge_tls_version_refused: "Device's TLS handshake refused",
  edge_unifi_nat: "UniFi DNS redirect needs attention",
  edge_unifi_assignment: "Edge refuses UniFi-assigned access",
  edge_unifi_controller: "UniFi controller request failed",
  edge_unifi_assignment_conflict: "UniFi assignment conflict",
  unifi_read_failed: "UniFi controller read failed",
  unifi_snapshot_stale: "UniFi reconciliation stopped",
  unifi_snapshot_expired: "UniFi snapshot expired",
  unifi_profile_object: "UniFi group or tag needs attention",
  unifi_member_without_client: "UniFi group member has no client record",
  edge_unifi_conflict: "UniFi setting conflicts with Picket",
  edge_update_failed: "Edge software update failed",
  edge_upstream_down: "An edge cannot reach its upstreams",
  feed_added: "New feed discovered",
  feed_down: "A feed cannot be downloaded",
  feed_held: "Feed update held",
  feed_limit_reached: "Provider's feed limit reached",
  feed_parser_replay: "Feed not re-read after a Picket update",
  feed_provider_down: "A feed provider cannot be reached",
  feed_provider_listing_incomplete: "Provider's file listing incomplete",
  sqs_queue_down: "Reading or deleting an SQS queue's messages keeps failing",
  feed_rebuilt: "Feed entries rebuilt after damage",
  feed_redirect_added: "Feed now redirects names",
  feed_rules_dropped: "Rules dropped by the rule policy",
  feed_stale: "Feed has not changed for too long",
  lookup_provider_down: "A lookup provider cannot be reached",
  lookup_provider_auth_failed: "Lookup provider credentials failed",
  lookup_self_test_failed: "Lookup provider self-test failed",
  recovery_unavailable: "Edge could not restore the previous rules after activation failed",
  release_invalid: "Software release failed verification",
  lanca_listener_other_root: "An edge's certificate isn't from the current LAN CA root",
  ui_auth_failures: "Repeated failed sign-ins",
  upstream_disagrees: "Upstream answer differs from other resolvers",
  upstream_invalid_spike: "Many invalid answers from an upstream",
  safety_check_incomplete: "Safety check skipped because reference bundle is too large",
  safety_finding: "Blocking entry on a reference list",
  transition_false_allow: "Query allowed or wrongly rewritten during a rule transition",
  transition_false_block: "Query blocked only during a rule transition",
  trust_store_certificate_expired: "Certificate in a trust store has expired",
  trust_store_certificate_expiring: "Certificate in a trust store expires soon",
  wire_mismatch: "Edge's log differs from the answer on the wire",
};

/** The kind in words; a kind core added since is shown readable until it gets a label. */
export function alertKindLabel(kind: string): string {
  return (Object.hasOwn(ALERT_KIND, kind) ? ALERT_KIND[kind] : undefined) ?? kind.replaceAll("_", " ");
}

/**
 * The term for a value. A value core added that has no entry yet is shown as written, with
 * underscores as spaces — readable, and `terms.test.ts` names it so an entry gets written.
 */
export function term(terms: Terms, value: string | null | undefined): Term {
  if (value === null || value === undefined || value === "") return { label: "—" };
  return (Object.hasOwn(terms, value) ? terms[value] : undefined) ?? { label: value.replace(/[_-]+/g, " ") };
}

export function label(terms: Terms, value: string | null | undefined): string {
  return term(terms, value).label;
}

/** Options for a select: every value of a vocabulary with its label and help. */
export function options(terms: Terms): { value: string; label: string; help?: string }[] {
  return Object.entries(terms).map(([value, t]) => ({ value, label: t.label, help: t.help }));
}

/**
 * Why core refused an HTTP feed's archive (`ArchiveRefusal`), shown with the check's error, which
 * names the member and the limit. The limits are the provider's archive limits.
 */
export const ARCHIVE_REFUSAL: Terms = {
  compressed_too_large: { label: "Archive download too large", help: "The archive as downloaded is larger than the provider's compressed size limit." },
  expanded_too_large: { label: "Archive expands too far", help: "Unpacked, the archive is larger than the provider's expanded size limit. This is how a decompression bomb is stopped." },
  member_too_large: { label: "Archive member too large", help: "A file in the archive is larger than the provider's limit for one file." },
  too_many_members: { label: "Too many archive members", help: "The archive holds more files and directories than the provider's member limit." },
  path_too_long: { label: "Archive path too long", help: "A path in the archive is longer than the provider's path limit." },
  unsafe_path: { label: "Unsafe path", help: "A path in the archive is absolute, climbs out of its directory, or has a backslash, colon, control character or bytes that are not UTF-8 text." },
  conflict: { label: "Conflicting paths", help: "Two entries in the archive have the same path, or one file's path is also used as a directory." },
  special_entry: { label: "Link or special entry", help: "The archive holds a link, device, FIFO, sparse file or another entry that is neither a file nor a directory. Picket reads only files." },
  nested: { label: "Nested archive", help: "A selected file is itself a gzip, tar or ZIP archive. Picket does not unpack an archive inside an archive." },
  truncated: { label: "Incomplete archive", help: "The archive ends early: the download was cut short or the file is damaged." },
  trailing_data: { label: "Data after the archive", help: "More data follows the end of the archive, such as a second gzip stream." },
  malformed: { label: "Damaged or unsupported header", help: "A tar header or the gzip stream is damaged, or uses a feature Picket does not read." },
  format_mismatch: { label: "Not the expected format", help: "The file does not match the provider's archive setting." },
  zip_unsupported: { label: "ZIP refused", help: "Picket does not read ZIP archives, so encrypted ZIP entries are never opened. Publish the lists as gzip, tar or tar.gz." },
  timed_out: { label: "Archive time limit reached", help: "Reading the archive took longer than the provider's time limit." },
};

/** Offline query preview results and policy inputs. */
export const QUERY_PREVIEW_OUTCOME: Terms = {
  answer: { label: "Answer" }, block_response: { label: "Block response" },
  servfail: { label: "Resolution failed" }, refused: { label: "Refused" }, unknown: { label: "Outcome depends on unknown state" },
};
export const QUERY_PREVIEW_POLICY: Terms = {
  serving: { label: "Serving policy" }, proposed: { label: "Proposed policy" },
  historical_bundle: { label: "Retained bundle with serving configuration" },
};

export const QUERY_PREVIEW_CONFIRMATION: Terms = {
  confirmed: { label: "Edge confirmed" }, unconfirmed: { label: "Edge unconfirmed" },
};
export const QUERY_PREVIEW_ADDRESS_FROM: Terms = {
  request: { label: "entered address" }, device_key: { label: "device key" },
  last_seen: { label: "last seen on this edge" }, unknown: { label: "unknown" },
};
export const QUERY_PREVIEW_MAC_FROM: Terms = {
  device_key: { label: "device key" }, controller: { label: "UniFi inventory" }, unknown: { label: "unknown" },
};
export const QUERY_PREVIEW_STAGE: Terms = {
  query: { label: "Query name" }, cname: { label: "CNAME target" },
  answer_ip: { label: "Answer address" }, provider_scope: { label: "Provider scope" },
};
export const QUERY_PREVIEW_MATCH: Terms = {
  none: { label: "No matching rule" }, exception: { label: "Exception" },
  block: { label: "Block" }, allow: { label: "Allow" }, in_scope: { label: "In scope" },
  rewrite: { label: "DNS rewrite" }, host_mapping: { label: "Host mapping" },
};
/** HTTP feed archive modes accepted by this build. */
export const ARCHIVE_FORMATS = [
  { value: "auto", label: "Detect from file contents" },
  { value: "none", label: "Read as a single file" },
  { value: "gzip", label: "Gzip" },
  { value: "tar", label: "Tar or compressed tar" },
];
