import { EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, blockId, KIDS_BUNDLE, KIDS_VIDEO, random } from "./ids";
import { required } from "./required";
// The demo's Investigate area (DESIGN §10, area 1): what Alerts, an alert's page and its evidence,
// Temporary allows, the DNSSEC audit, a query record's context and Check a name read and change,
// in core's shapes. It is called before the other areas' modules and passes on what is not its own.
//
// What it keeps: alerts with their history (resolve, delete; an alert whose condition
// still holds is raised again a few seconds after it is resolved), evidence copied from the demo's
// own query log, temporary allows that can be revoked (an online edge confirms after a few
// seconds, an offline one does not), DNSSEC results, and the rules a manual list
// gained from "Allow permanently" or "Block this name", which Explain then reads and the bundles
// holding the list are built again for. Explain is seeded with a block, an allow, an exception, a
// replaced answer and a name in a lookup's scope, so Check a name has each case to show.
import type { components } from "../src/api/schema";
import type { Alert, LogRecord } from "../src/api/types";
import { captureQueries, deviceIdOf, mac } from "./unifi";
import { FILE_DOWN } from "./lists";
import { ANSWERED_BY, BOOTS, capturedStatus, recordManualRun, TABLET, KIDS, LISTED, areaOfKind, compareKeyDesc, feedRuns, hex, includesDns, iso, logCursorKey, observeDemoLogs, pageByKey, RUNNING, startBuild, type DemoBundle, type DemoState, VIDEO_ALLOW } from "./seed";
import { getEvidencePerAlert, onEvidenceCapChange } from "./system";
import { splitRule } from "../src/features/bundles/rule-comment";
import { nameOfRule } from "../src/features/feeds/rule-name";
import { ignoredBy, previewIgnore, ruleTarget } from "./ignore";
import { PICKET_RULES } from "./picket";
import { lookupsOf } from "./trace";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;
type Rec = Record<string, unknown>;

const ok = (body: unknown): Answer => ({ status: 200, body });
const done: Answer = { status: 204, body: undefined };
const refuse = (status: number, code: string, message: string): Answer => ({ status, body: { error: { code, message } } });

const SEC = 1000;
const MIN = 60 * SEC;
const HOUR = 60 * MIN;

/** How long an online edge takes to confirm a revoke, and core to raise a resolved alert whose condition holds. */
const ACK_MS = 6 * SEC;
const RERAISE_MS = 8 * SEC;

interface Allow extends Rec {
  edge: string;
  allow_id: string;
  source_addr: string | null;
  device: string | null;
  kind: "dns" | "ip";
  target: string;
  /** The profile a name's allow holds under; an address's has none. */
  profile: string | null;
  created_at: string;
  expires_at: string;
  ended_at: string | null;
  state: "active" | "revoked" | "ended" | "expired";
  revoke_requested_at: string | null;
  revoke_acked_at: string | null;
  revoke_pending: boolean;
}

interface HistoryRow {
  at: string;
  change: "raised" | "repeated" | "resolved" | "reopened" | "reopened_by_hand";
  detail: unknown;
}

/** One rule of a demo list, as Explain reads it. */
export interface Rule {
  feed: string;
  text: string;
  line: number;
  name: string;
  does: "block" | "allow" | "rewrite";
  cname?: string;
  /** The code a rewrite answers with instead of records. */
  rcode?: number;
  recordKind?: "ip" | "regex" | "source" | "browser" | "substring";
  mispType?: string;
}

/** Distinct clients and names one alert counts before overflow into `*_other` (matches Core `MAX_DISTINCT`). */
const MAX_DISTINCT_COUNTS = 1000;

interface StoredEvidence {
  rowId: number;
  record: LogRecord;
}

interface AlertEvidenceStore {
  ruleKey: string;
  /** Stored copies kept ordered by `(record.ts ASC, rowId ASC)` to match Core's eviction victim selection. */
  rows: StoredEvidence[];
  /** Strictly synchronized with currently retained `rows` (`storedIds.size === rows.length <= cap`). */
  storedIds: Set<string>;
  /** Persistent cumulative counts (never decremented on cap eviction or deletion). */
  clientCounts: Map<string, number>;
  nameCounts: Map<string, number>;
  clientOther: number;
  nameOther: number;
}

interface Investigate {
  allows: Allow[];
  history: Map<number, HistoryRow[]>;
  /** Alerts resolved by hand whose condition still holds: raised again at this time. */
  reraise: Map<number, number>;
  results: Rec[];
  rules: Rule[];
  /** Independently stored per-alert evidence copies captured at log insertion time. */
  evidence: Map<number, AlertEvidenceStore>;
  nextEvidenceId: number;
}

const states = new WeakMap<DemoState, Investigate>();

const stripDotLower = (s: string) => s.replace(/\.$/, "").toLowerCase();
const under = (name: string, zone: string) => {
  const n = stripDotLower(name);
  const z = stripDotLower(zone);
  return z.length > 0 && (n === z || n.endsWith(`.${z}`));
};

/** Core's record id: the hour of the record's partition, its edge, boot and sequence number. */
export function recordId(ts: number, edge: string, seq: number) {
  return Buffer.from(`${iso(ts).slice(0, 13)}\t${edge}\t${BOOTS[edge]}\t${seq}`).toString("base64url");
}

function fallbackLogTemplate(s: DemoState, deviceKey: string, now: number): LogRecord {
  const dev = s.devices.find((d) => d.key === deviceKey);
  const edgeId = dev?.edge ?? s.edges[0]?.def.id ?? EDGE_HOME;
  return {
    id: recordId(now, edgeId, 0),
    ts: iso(now),
    edge: edgeId,
    boot: BOOTS[edgeId] ?? "",
    seq: 0,
    ...(edgeId === EDGE_OFFICE ? { listener: "dns", proto: "udp" } : { listener: "doh", proto: "doh" }),
    source_addr: dev?.addresses[0] ?? "192.0.2.1",
    device: dev?.key ?? deviceKey,
    ctag: "picket_default",
    profile: "default",
    qname: "www.example.com",
    qtype: "A",
    rcode: "NOERROR",
    decision: "allow",
    reason: null,
    answers: ["203.0.113.10"],
    targets: [],
    cname: [],
    truncated: false,
    tc: false,
    answer_missing: false,
    do: false,
    upstream: { ...ANSWERED_BY, cached: false, group: "cloudflare", ms: 18, stale: false },
    us: { filter: 10, total: 18_080 },
    cold_unchecked: [],
    wire_check: "ok",
    incomplete: false,
  } as LogRecord;
}

/** Adds records to the demo's query log: the requests an alert's evidence is copied from. */
export function addRecords(s: DemoState, now: number, like: { device: string; qname: string; decision: "allow" | "block"; bundle?: string; allowId?: string; minutesAgo: number[] }): LogRecord[] {
  const dev = s.devices.find((d) => d.key === like.device);
  const template = s.logs.find((r) => r.device === like.device) ?? fallbackLogTemplate(s, like.device, now);
  const allowed = like.allowId ? { step: 1, kind: "temp_allow", stage: "query", allow_id: like.allowId } : null;
  const added = like.minutesAgo.map((m, i) => {
    const ts = now - m * MIN - i * 173;
    const seq = 10_000 + s.logs.length + i;
    return {
      ...template,
      id: recordId(ts, template.edge, seq),
      ts: iso(ts),
      seq,
      qname: like.qname,
      qtype: "A",
      rcode: "NOERROR",
      decision: like.decision,
      reason: like.decision === "block" ? { step: 3, bundle: like.bundle, key: like.qname, kind: "subs", stage: "query", block_id: blockId(like.qname) } : allowed,
      answers: like.decision === "block" ? ["0.0.0.0"] : ["203.0.113.44"],
      upstream: like.decision === "block" ? null : { ...ANSWERED_BY, cached: false, group: "cloudflare", ms: 18, stale: false },
      us: { filter: 10, total: like.decision === "block" ? 80 : 18_080 },
    } as LogRecord;
  });
  Array.prototype.push.apply(s.logs, added);
  s.logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));
  if (dev) dev.queries = s.logs.filter((r) => r.device === dev.key).length;
  return added;
}

function attachDeviceContext(s: DemoState, a: Alert, records: LogRecord[]) {
  const firstContext = records[0] ? s.unifi.contexts.get(records[0].id) : undefined;
  if (firstContext) s.unifi.alerts.set(a.id, firstContext);
  // A feed replay raises one occurrence for the batch, anchored at its first answer.
  // Live blocks raise a separate occurrence for each request.
  const latest = records.at(-1);
  const context = a.kind === "category_blocked" && latest ? s.unifi.contexts.get(latest.id) : firstContext;
  if (context) {
    a.details = { ...a.details as Rec, answered_at: context.at, record: context.record, device_key: context.device_key,
      assignment: context.assignment, network: context.network, mac: context.mac, selected: context.selected };
  }
}

// A live block is raised at query time. A replay alert is raised when the feed changes.
function alertHistory(s: DemoState) {
  const history = new Map<number, HistoryRow[]>();
  for (const a of s.alerts) {
    const traffic = a.kind === "category_blocked" || a.kind === "category_answered";
    const records = traffic && a.state === "open" ? copiesOf(s, a, HOUR).sort((x, y) => x.ts.localeCompare(y.ts)) : [];
    const copied = records.map(r => Date.parse(r.ts));
    attachDeviceContext(s, a, records);
    let raises: number[];
    if (copied.length > 0 && a.kind !== "category_answered") {
      raises = copied;
      a.count = copied.length;
      a.first_seen = iso(required(copied[0], "first alert occurrence"));
      a.last_seen = iso(required(copied.at(-1), "last alert occurrence"));
    } else {
      const first = Date.parse(a.first_seen);
      const last = Date.parse(a.last_seen);
      const n = Math.max(1, a.count);
      raises = Array.from({ length: n }, (_, i) => (n === 1 ? first : Math.round(first + ((last - first) * i) / (n - 1))));
    }
    const rows: HistoryRow[] = raises.map((at, i) => ({
      at: iso(at),
      change: i ? "repeated" : "raised",
      // Each occurrence names its own query, also where a feed's change raised them all at once.
      detail: records[i]
        ? { ...(a.details as Rec), record: records[i].id }
        : a.details,
    }));
    if (a.state === "resolved") rows.push({ at: iso(Date.parse(a.last_seen) + 20 * MIN), change: "resolved", detail: { cleared: iso(Date.parse(a.last_seen) + 20 * MIN) } });
    history.set(a.id, rows);
  }
  return history;
}

/** Why the validator rejected the sample zone, on its result and its alert. */
const DNSSEC_PROOF = "the A records' signature expired";

function seedInvestigate(s: DemoState, now: number): Investigate {
  // The seeded traffic alert gains what core's details carry: who asked for what, and the request.
  const tv = "02:00:00:00:00:1b";
  const tvRecords = addRecords(s, now, { device: tv, qname: "c2.malware-hub.example", decision: "block", bundle: "block-common", minutesAgo: [14, 22, 31, 40] });
  const blocked = s.alerts.find((a) => a.kind === "category_blocked");
  if (blocked && tvRecords[0]) {
    blocked.details = { source_addr: "192.0.2.27", device: tv, domain: "malware-hub.example", name: "c2.malware-hub.example", edge: EDGE_HOME, profile: "default", feeds: [{ category: "security", feed: "hagezi-adblock-tif" }], record: tvRecords[0].id };
    blocked.dedupe_key = `category_blocked:${EDGE_HOME}/mac:${tv}:malware-hub.example`;
    blocked.last_seen = tvRecords[0].ts;
  }

  let id = Math.max(0, ...s.alerts.map((a) => a.id)) + 1;
  const alert = (a: Partial<Alert> & Pick<Alert, "kind" | "severity" | "title">, agoMs: number, lastAgoMs = Math.floor(agoMs / 3)): Alert =>
    ({
      id: id++,
      type: "operational",
      area: areaOfKind(s.fixtures, a.kind),
      dedupe_key: `${a.kind}:${a.feed ?? a.edge ?? a.bundle ?? id}`,
      details: {},
      edge: null,
      feed_provider: null,
      feed: null,
      bundle: null,
      first_seen: iso(now - agoMs),
      last_seen: iso(now - (a.count === undefined ? agoMs : lastAgoMs)),
      count: 1,
      state: "open",
      resolved_by_hand: false,
      ...a,
    }) as Alert;

  // A name a device reached that a list has blocked since: the alert that offers "Add to manual block feed".
  const answered = addRecords(s, now, { device: KIDS, qname: "telemetry.badcdn.example", decision: "allow", minutesAgo: [24 * 60 + 10, 48 * 60 + 10] });
  const earlier = required(answered[1], "answered request");
  // The tablet's allow, in use.
  addRecords(s, now, { device: TABLET, qname: "videos.example.tv", decision: "allow", allowId: VIDEO_ALLOW.id, minutesAgo: [6, 19] });
  // The answers the DNSSEC audit checked.
  addRecords(s, now, { device: TABLET, qname: "www.dnssec-failed.example", decision: "allow", minutesAgo: [52, 58] });
  const tabletRecords = addRecords(s, now, { device: TABLET, qname: "c2.malware-hub.example", decision: "block", bundle: "block-common", minutesAgo: [48 * 60] });
  s.alerts.push(
    alert(
      {
        kind: "category_answered",
        type: "security",
        severity: "warning",
        title: "Kids console got an answer for badcdn.example, which feed HaGeZi Threat Intelligence Feeds now blocks",
        edge: EDGE_HOME,
        feed: "hagezi-adblock-tif",
        dedupe_key: `category_answered:feed:hagezi-adblock-tif:${EDGE_HOME}:${EDGE_HOME}/mac:${KIDS}:badcdn.example`,
        count: 2,
        details: { source: "feed", feed: "hagezi-adblock-tif", category: "security", domain: "badcdn.example", name: "telemetry.badcdn.example", stage: "query", value: "telemetry.badcdn.example", line: 91_204, rule: "||telemetry.badcdn.example^", run: 11, added_at: iso(now - 10 * MIN), answered_at: earlier.ts, source_addr: earlier.source_addr, device: KIDS, edge: EDGE_HOME, profile: "kids", record: earlier.id, matches: 2 },
      },
      10 * MIN,
      10 * MIN,
    ),
    alert(
      {
        kind: "dnssec_bogus",
        type: "security",
        severity: "critical",
        title: "DNSSEC validation failed for dnssec-failed.example (EDE 7 Signature Expired)",
        dedupe_key: "dnssec_bogus:dnssec-failed.example",
        edge: EDGE_HOME,
        details: {
          zone: "dnssec-failed.example",
          ede: 7,
          ede_text: "Signature Expired",
          proof: DNSSEC_PROOF,
          validator_group: "cloudflare",
          validator_answered_by: [{ group: "cloudflare", upstream: "cloudflare--dot-v4a", ip: "1.1.1.1", port: 853, tls_host: "one.one.one.one", operator: "cloudflare", route: "direct" }],
          check: "logged answer, with the chain from the validator group's view",
          names: [{ name: "www.dnssec-failed.example", qtype: "A", kind: "answer", edges: [EDGE_HOME], clients: [TABLET], groups: ["cloudflare"], resolved_by: [{ edge: EDGE_HOME, client: TABLET, group: "cloudflare" }] }],
          edges: [EDGE_HOME],
        },
      },
      50 * MIN,
    ),
    alert(
      {
        kind: "wire_mismatch",
        severity: "warning",
        dedupe_key: `wire_mismatch:${EDGE_OFFICE}:${RUNNING[EDGE_OFFICE]}`,
        title: `Edge Office (${RUNNING[EDGE_OFFICE]}): core's decode of a logged answer disagrees with what the edge logged`,
        edge: EDGE_OFFICE,
        details: { answer_id: "4575132879dd0098", edge: EDGE_OFFICE, kinds: ["cname", "answers", "targets"], qname: "www.example.com", release: RUNNING[EDGE_OFFICE] },
      },
      7 * HOUR,
    ),
    // An answer a lookup provider blocks, for queries no profile that alerts on it logs whole:
    // core holds no record of them, and the alert says so (#186, A-52).
    alert(
      {
        kind: "category_answered",
        type: "security",
        severity: "warning",
        title: "A client got an answer for update.files-cdn.example that lookup provider Quad9 blocks",
        dedupe_key: "category_answered:provider:q9:unrecorded:update.files-cdn.example",
        edge: EDGE_HOME,
        count: 3,
        details: {
          by: "provider",
          provider: "q9",
          provider_name: "Quad9",
          name: "update.files-cdn.example",
          domain: "files-cdn.example",
          score: null,
          reason: "Blocked (EDE 15)",
          detail: { server: "9.9.9.9", transport: "dot", rcode: "NXDOMAIN", ede: [15], answers: [], cname: [], soa: false, rule: "d0a90000000040008000000000000001" },
          obtained_at: iso(now - 4 * HOUR),
          block_source: "core",
          answers: 3,
          unrecorded_answers: 3,
          evidence_retained: false,
          add_to_manual_block: { feed: "manual-block", line: "||files-cdn.example^" },
        },
      },
      4 * HOUR,
      40 * MIN,
    ),
    // Resolved ones, so the list has a past to show.
    alert({ kind: "feed_down", severity: "warning", title: "Feed HaGeZi Threat Intelligence Feeds: every check is failing", feed: "hagezi-adblock-tif", feed_provider: "hagezi", state: "resolved", details: { since: iso(now - 31 * HOUR), last_error: FILE_DOWN, file_gone: false, provider: "hagezi" } }, 30 * HOUR, 27 * HOUR),
    alert(
      {
        kind: "category_blocked",
        type: "security",
        severity: "warning",
        title: "Family tablet was blocked from malware-hub.example by a feed its profile alerts on",
        dedupe_key: `category_blocked:${EDGE_HOME}/mac:${TABLET}:malware-hub.example`,
        edge: EDGE_HOME,
        state: "resolved",
        details: { source_addr: "192.0.2.24", device: TABLET, domain: "malware-hub.example", name: "c2.malware-hub.example", edge: EDGE_HOME, profile: "kids", feeds: [{ category: "security", feed: "hagezi-adblock-tif" }] },
      },
      48 * HOUR,
    ),
    alert({ kind: "bundle_guardrail", severity: "warning", title: "Feed Video sites in bundle Kids: video and social blocks major sites: example.com, example.org", dedupe_key: `bundle_guardrail:${KIDS_BUNDLE}:major_site:${KIDS_VIDEO}`, bundle: KIDS_BUNDLE, feed: KIDS_VIDEO, state: "resolved", details: { bundle: KIDS_BUNDLE, warning: "major_site", feed: KIDS_VIDEO, count: 2, sites: [{ name: "example.com", rule: "||example.com^", line: 30 }, { name: "example.org", rule: "||example.org^", line: 31 }] } }, 52 * HOUR, 50 * HOUR),
  );

  captureQueries(s);
  attachDeviceContext(s, required(s.alerts.find((a) => a.kind === "category_blocked" && a.state === "resolved"), "resolved traffic alert"), tabletRecords);
  const history = alertHistory(s);

  const allow = (a: Pick<Allow, "edge" | "allow_id" | "source_addr" | "device" | "kind" | "target" | "profile" | "state"> & { madeAgo: number; expiresIn: number; endedAgo?: number; ackedAgo?: number }): Allow => ({
    edge: a.edge,
    allow_id: a.allow_id,
    source_addr: a.source_addr,
    device: a.device,
    kind: a.kind,
    target: a.target,
    profile: a.profile,
    state: a.state,
    created_at: iso(now - a.madeAgo),
    expires_at: iso(now + a.expiresIn),
    ended_at: a.endedAgo === undefined ? null : iso(now - a.endedAgo),
    revoke_requested_at: a.ackedAgo === undefined ? null : iso(now - a.ackedAgo - 4 * SEC),
    revoke_acked_at: a.ackedAgo === undefined ? null : iso(now - a.ackedAgo),
    revoke_pending: false,
  });
  const allows: Allow[] = [
    // The allow the query log's "temporary allow" answers name (demo/seed.ts `VIDEO_ALLOW`).
    allow({ edge: EDGE_HOME, allow_id: VIDEO_ALLOW.id, source_addr: "192.0.2.24", device: TABLET, kind: "dns", target: "videos.example.tv", profile: "kids", state: "active", madeAgo: VIDEO_ALLOW.minutes * MIN, expiresIn: 35 * MIN }),
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:20", 12), source_addr: "192.0.2.23", device: KIDS, kind: "dns", target: "chat.example.social", profile: "kids", state: "active", madeAgo: 8 * MIN, expiresIn: 112 * MIN }),
    // The office workstation's, a name and an address: an address's allow has no profile.
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:21", 12), source_addr: "192.0.2.20", device: mac(20), kind: "dns", target: "telemetry.vendor.example", profile: "default", state: "active", madeAgo: 12 * MIN, expiresIn: 48 * MIN }),
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:22", 12), source_addr: "192.0.2.20", device: mac(20), kind: "ip", target: "203.0.113.80", profile: null, state: "active", madeAgo: 11 * MIN, expiresIn: 49 * MIN }),
    // On the offline edge: as it last reported. A revoke waits for the edge to come back.
    allow({ edge: EDGE_CABIN, allow_id: "a-" + random("allow:3", 12), source_addr: "192.168.7.12", device: mac(51), kind: "ip", target: "203.0.113.77", profile: null, state: "active", madeAgo: 4 * HOUR, expiresIn: 4 * HOUR }),
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:18", 12), source_addr: "192.0.2.24", device: TABLET, kind: "dns", target: "videos.example.tv", profile: "kids", state: "revoked", madeAgo: 5 * HOUR, expiresIn: -4 * HOUR, ackedAgo: 4 * HOUR + 30 * MIN }),
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:17", 12), source_addr: "192.0.2.23", device: KIDS, kind: "dns", target: "videos.example.tv", profile: "kids", state: "ended", madeAgo: 22 * HOUR, expiresIn: -21 * HOUR, endedAgo: 21 * HOUR }),
    allow({ edge: EDGE_HOME, allow_id: "a-" + random("allow:16", 12), source_addr: "192.0.2.20", device: mac(20), kind: "ip", target: "198.51.100.20", profile: null, state: "expired", madeAgo: 9 * HOUR, expiresIn: -8 * HOUR, endedAgo: 8 * HOUR }),
  ];

  const result = (n: number, name: string, qtype: string, outcome: string, agoMs: number, more: Rec = {}): Rec => ({
    id: n,
    name,
    qtype,
    outcome,
    kind: "answer",
    zone: null,
    ede: null,
    ede_text: null,
    proof: null,
    group: "cloudflare",
    edges: [EDGE_HOME],
    clients: [TABLET],
    groups: ["cloudflare"],
    answer_id: hex(`answer:${n}`, 16),
    received_at: iso(now - agoMs - 90 * SEC),
    at: iso(now - agoMs),
    ...more,
  });
  const results = [
    result(12, "www.dnssec-failed.example", "A", "bogus", 50 * MIN, { zone: "dnssec-failed.example", ede: 7, ede_text: "Signature Expired", proof: DNSSEC_PROOF }),
    result(11, "portal.broken-chain.example", "AAAA", "bogus", 3 * HOUR, { kind: "fallback", zone: "broken-chain.example", ede: 9, ede_text: "DNSKEY Missing, or a key too short to check", proof: "No DNSKEY matches the DS record at the parent.", received_at: null, edges: [EDGE_OFFICE], clients: ["10.20.0.31"] }),
    result(10, "slow-ns.example.net", "A", "indeterminate", 4 * HOUR, { proof: "The zone's name servers did not answer the DNSKEY query.", edges: [EDGE_HOME, EDGE_OFFICE], clients: [TABLET, "10.20.0.5"] }),
    result(9, "www.example.com", "A", "insecure", 5 * HOUR),
    result(8, "cdn.example.net", "A", "insecure", 6 * HOUR, { clients: [KIDS, "02:00:00:00:00:1b"] }),
    result(7, "mail.example.org", "A", "secure", 6 * HOUR + 10 * MIN, { edges: [EDGE_OFFICE], clients: ["10.20.0.31"] }),
    result(6, "docs.example.dev", "AAAA", "secure", 8 * HOUR),
    result(5, "time.example.pool", "A", "secure", 11 * HOUR, { kind: "fallback", received_at: null }),
  ];
  // What the demo's lists hold, beside the blocks demo/seed.ts lists: one of each kind of answer Explain gives.
  const rules: Rule[] = [
    ...Object.entries(LISTED).map(([name, l]): Rule => ({ feed: l.feed, text: l.rule, line: l.line, name, does: "block" })),
    // Allowed for everyone, though the kids' video list blocks the site it is under.
    { feed: "manual-allow", text: "@@||learn.videos.example.tv^", line: 5, name: "learn.videos.example.tv", does: "allow" },
    // An exception inside a block list: it passes over that bundle only.
    { feed: "manual-block", text: "@@||cdn.tracker.example.com^", line: 5, name: "cdn.tracker.example.com", does: "allow" },
    // A replaced answer: the safe variant of a search site.
    { feed: KIDS_VIDEO, text: "||search.example.com^$dnsrewrite=NOERROR;CNAME;safe.search.example.com", line: 21, name: "search.example.com", does: "rewrite", cname: "safe.search.example.com" },
    // A name a lookup provider is never asked about (the scope bundle lookup-exclude).
    { feed: "lookup-exclude", text: "||bank.example.com^", line: 5, name: "bank.example.com", does: "block" },
    // What the block bundles leave out of the providers' feeds.
    { feed: "manual-ignore", text: "downloads.example.org  # Breaks app updates", line: 1, name: "downloads.example.org", does: "block" },
    { feed: "manual-ignore", text: "203.0.113.0/24  # Partner network", line: 2, name: "", does: "block", recordKind: "ip" },
    // What Core puts into its own feeds (config/picket.rs).
    ...Object.keys(PICKET_RULES).flatMap((feed) => picketRules(feed)),
  ];

  // One profile asks a lookup provider, so a lookup's scope has something to show: the provider
  // (q9, from core's captured answers) skips names in lookup-exclude and allow-common.
  const first = s.profiles.find((p) => p.id === "default");
  if (first && (first.lookup_providers ?? []).length === 0) first.lookup_providers = [{ provider: "q9", timing: "after_answer", include_bundles: [], exclude_bundles: [] }] as typeof first.lookup_providers;

  const inv: Investigate = { allows, history, reraise: new Map(), results, rules, evidence: new Map(), nextEvidenceId: 1 };
  for (const a of s.alerts) ensureAlertStore(inv, s, a, s.logs);
  observeDemoLogs(s, (added) => captureLogsForAlerts(inv, s, added));
  onEvidenceCapChange(s, (cap) => {
    for (const store of inv.evidence.values()) trimStoreToCap(store, cap);
  });
  return inv;
}

/** What a list of Picket's own holds: its rules that are on. */
function picketRules(feed: string, off: readonly string[] = []): Rule[] {
  return (PICKET_RULES[feed] ?? []).filter((r) => !off.includes(r.id)).map((r, i) => ({
    feed,
    text: r.rule,
    line: 2 * i + 2,
    name: nameOfRule(r.rule),
    ...(feed === "picket--block" ? { does: "rewrite" as const, rcode: 3 } : { does: feed === "picket--allow" ? ("allow" as const) : ("block" as const) }),
  }));
}

const picketView = (feed: string, rules: readonly Rule[]) =>
  (PICKET_RULES[feed] ?? []).map((r) => {
    const on = rules.some((x) => x.feed === feed && x.text === r.rule);
    return { ...r, on, why: on ? null : "admin" };
  });

/** `PUT feeds/{id}/picket-rules/{rule}`. */
function switchPicketRule(s: DemoState, inv: Investigate, feed: string, rule: string, on: boolean, now: number): Answer {
  const view = picketView(feed, inv.rules);
  const was = view.find((r) => r.id === rule)?.on;
  if (was === undefined) return refuse(404, "not_found", "the list has no such rule");
  const off = view.filter((r) => (r.id === rule ? !on : !r.on)).map((r) => r.id);
  inv.rules = [...inv.rules.filter((r) => r.feed !== feed), ...picketRules(feed, off)];
  if (was !== on) {
    recordManualRun(s, feed, now, on ? { dns: 1 } : {}, on ? {} : { dns: 1 });
    for (const b of s.bundles) if ((b.def.feeds ?? []).some((x) => x.feed === feed)) startBuild(s, b, now);
  }
  return ok(picketView(feed, inv.rules));
}

/** Eagerly initializes demo Investigate state and log-capture hooks at startup (idempotent). */
export function initInvestigate(s: DemoState, now = s.startedAt): Investigate {
  let inv = states.get(s);
  if (!inv) {
    inv = seedInvestigate(s, now);
    states.set(s, inv);
  }
  return inv;
}

/** Moves the demo forward to `now`: revokes confirmed, allows past their expiry, resolved alerts raised again. */
function settle(s: DemoState, inv: Investigate, now: number) {
  for (const a of inv.allows) {
    if (a.state !== "active") continue;
    const online = s.edges.find((e) => e.def.id === a.edge)?.online ?? false;
    if (a.revoke_pending && online && a.revoke_requested_at && now >= Date.parse(a.revoke_requested_at) + ACK_MS) {
      a.state = "revoked";
      a.revoke_pending = false;
      a.revoke_acked_at = iso(Date.parse(a.revoke_requested_at) + ACK_MS);
    } else if (online && now >= Date.parse(a.expires_at)) {
      a.state = "ended";
      a.ended_at = a.expires_at;
      a.revoke_pending = false;
    }
  }
  for (const [id, at] of inv.reraise) {
    if (now < at) continue;
    inv.reraise.delete(id);
    const a = s.alerts.find((x) => x.id === id);
    if (!a || a.state === "open") continue;
    a.state = "open";
    a.resolved_by_hand = false;
    a.count += 1;
    a.last_seen = iso(at);
    inv.history.get(id)?.push({ at: iso(at), change: "reopened", detail: a.details });
  }
}

/** Whether the condition an alert is about still holds in the demo: resolving it by hand does not make it go away. */
function stillHolds(s: DemoState, a: Alert): boolean {
  if (a.kind === "edge_offline") return s.edges.some((e) => e.def.id === a.edge && !e.online);
  return false;
}

/** An alert's history. One added after the start, as in the Full data, begins with what its own fields say. */
function historyOf(inv: Investigate, a: Alert): HistoryRow[] {
  const known = inv.history.get(a.id);
  if (known) return known;
  const rows: HistoryRow[] = [{ at: a.first_seen, change: "raised", detail: a.details }];
  if (a.count > 1) rows.push({ at: a.last_seen, change: "repeated", detail: a.details });
  if (a.state === "resolved") rows.push({ at: a.last_seen, change: "resolved", detail: null });
  inv.history.set(a.id, rows);
  return rows;
}

const padId = (id: unknown) => String(Number(id) || 0).padStart(16, "0");

/** The kinds whose alerts keep copies of their queries (alerts/kinds.rs). */
const KEEP_EVIDENCE = new Set(["dnssec_bogus", "upstream_disagrees", "category_answered", "category_blocked", "transition_false_block", "transition_false_allow"]);

function alertRule(a: Alert): { domain: string; device: string | null } | null {
  if (a.kind === "wire_mismatch") return null;
  const d = (a.details ?? {}) as Rec;
  if (d.evidence_retained === false || !KEEP_EVIDENCE.has(a.kind)) return null;
  let domain: string | null = null;
  if (a.kind === "dnssec_bogus" && typeof d.zone === "string") domain = d.zone;
  else if (typeof d.domain === "string") domain = d.domain;
  else if (typeof d.name === "string") domain = d.name;
  if (!domain) return null;
  const device = typeof d.device === "string" ? d.device : null;
  return { domain, device };
}

function alertRuleKey(a: Alert): string {
  const rule = alertRule(a);
  if (!rule) return "";
  const domain = stripDotLower(rule.domain);
  return domain.length > 0 ? `${domain}\u001f${rule.device ?? ""}` : "";
}

function matchesAlertRule(a: Alert, r: LogRecord): boolean {
  const rule = alertRule(a);
  if (!rule) return false;
  const dev = r.device ?? r.source_addr;
  return under(r.qname, rule.domain) && (!rule.device || dev === rule.device);
}

/** Backfill rule: scopes initial seeding/re-targeted alert backfill to the alert's window. */
function matchesAlertBackfill(a: Alert, r: LogRecord, slackMs = 0): boolean {
  if (!matchesAlertRule(a, r)) return false;
  // A later feed verdict can refer to answers that predate the alert.
  const answeredAt = (a.details as Rec | null)?.answered_at;
  const since = Date.parse(a.kind === "category_answered" && typeof answeredAt === "string" ? answeredAt : a.first_seen) - slackMs;
  // What came after a resolved alert is no evidence of it.
  if (a.state === "resolved" && Date.parse(r.ts) > Date.parse(a.last_seen) + slackMs) return false;
  return Number.isNaN(since) || Date.parse(r.ts) >= since;
}

/** The records an alert about a device's request copies during initial backfill. */
function copiesOf(s: DemoState, a: Alert, slackMs = 0): LogRecord[] {
  return s.logs.filter((r) => matchesAlertBackfill(a, r, slackMs));
}

function compareEvictionOrder(a: StoredEvidence, b: StoredEvidence): number {
  if (a.record.ts !== b.record.ts) return a.record.ts < b.record.ts ? -1 : 1;
  return a.rowId - b.rowId;
}

function insertOrderedEvidence(rows: StoredEvidence[], entry: StoredEvidence): void {
  let lo = 0;
  let hi = rows.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compareEvictionOrder(required(rows[mid], "query"), entry) <= 0) lo = mid + 1;
    else hi = mid;
  }
  rows.splice(lo, 0, entry);
}

function incrementCumulativeCount(map: Map<string, number>, key: string): boolean {
  const prev = map.get(key);
  if (prev !== undefined) {
    map.set(key, prev + 1);
    return true;
  }
  if (map.size < MAX_DISTINCT_COUNTS) {
    map.set(key, 1);
    return true;
  }
  return false;
}

export function trimStoreToCap(store: AlertEvidenceStore, cap: number): void {
  const limit = Math.max(2, Math.floor(cap));
  const excess = store.rows.length - limit;
  if (excess <= 0) return;
  const half = Math.floor(limit / 2);
  const evicted = store.rows.splice(half, excess);
  for (const victim of evicted) store.storedIds.delete(victim.record.id);
}

function captureOneRow(inv: Investigate, store: AlertEvidenceStore, r: LogRecord, cap: number): void {
  if (store.storedIds.has(r.id)) return;
  if (!incrementCumulativeCount(store.clientCounts, r.device ?? r.source_addr)) store.clientOther += 1;
  if (!incrementCumulativeCount(store.nameCounts, r.qname)) store.nameOther += 1;
  const entry: StoredEvidence = { rowId: inv.nextEvidenceId++, record: structuredClone(r) };
  insertOrderedEvidence(store.rows, entry);
  store.storedIds.add(r.id);
  trimStoreToCap(store, cap);
}

function appendCapturedRows(inv: Investigate, store: AlertEvidenceStore, records: readonly LogRecord[], cap: number): void {
  for (const r of records) captureOneRow(inv, store, r, cap);
}

function makeEmptyStore(rk: string): AlertEvidenceStore {
  return {
    ruleKey: rk,
    rows: [],
    storedIds: new Set(),
    clientCounts: new Map(),
    nameCounts: new Map(),
    clientOther: 0,
    nameOther: 0,
  };
}

/**
 * Ensures `a` has an independent evidence store matching its current rule. On initial creation (or
 * when a test re-targets `a.details` to a new domain/device), backfills from `backfill` in Core's
 * oldest-first backfill order while respecting `alerts.evidence_per_alert`.
 */
function ensureAlertStore(
  inv: Investigate,
  s: DemoState,
  a: Alert,
  backfill?: readonly LogRecord[],
): AlertEvidenceStore {
  const rk = alertRuleKey(a);
  const existing = inv.evidence.get(a.id);
  if (existing?.ruleKey === rk) {
    trimStoreToCap(existing, getEvidencePerAlert(s));
    return existing;
  }
  const store = makeEmptyStore(rk);
  inv.evidence.set(a.id, store);
  if (rk && backfill && backfill.length > 0) {
    const matched = backfill.filter((r) => matchesAlertBackfill(a, r));
    matched.sort((x, y) => compareKeyDesc(logCursorKey(y), logCursorKey(x)));
    appendCapturedRows(inv, store, matched, getEvidencePerAlert(s));
  }
  return store;
}

/**
 * Captures newly inserted live log records into each matching alert's independent evidence store at
 * insertion time in exact capture order (including late records whose timestamp precedes
 * `alert.first_seen`, matching Core's `EvidenceRule::matches`).
 */
function captureLogsForAlerts(inv: Investigate, s: DemoState, added: readonly LogRecord[]): void {
  const liveAlertIds = new Set(s.alerts.map((a) => a.id));
  for (const id of inv.evidence.keys()) {
    if (!liveAlertIds.has(id)) inv.evidence.delete(id);
  }
  const cap = getEvidencePerAlert(s);
  let priorLogs: LogRecord[] | undefined;
  for (const a of s.alerts) {
    const prev = inv.evidence.get(a.id);
    const rk = alertRuleKey(a);
    let store = prev;
    if (store?.ruleKey !== rk) {
      if (priorLogs === undefined) {
        const addedSet = new Set(added);
        priorLogs = s.logs.filter((r) => !addedSet.has(r));
      }
      store = ensureAlertStore(inv, s, a, priorLogs);
    }
    if (!rk || added.length === 0) continue;
    const matched = added.filter((r) => !store.storedIds.has(r.id) && matchesAlertRule(a, r));
    if (matched.length === 0) continue;
    appendCapturedRows(inv, store, matched, cap);
  }
}

/** Explicitly ingests records into `s.logs` in insertion order so alert evidence is captured immediately. */
export function ingestDemoLogs(s: DemoState, ...records: LogRecord[]): void {
  for (const record of records) s.logs.push(record);
  s.logs.sort((a, b) => compareKeyDesc(logCursorKey(a), logCursorKey(b)));
}

/** Read-only summary of per-alert evidence bookkeeping sizes (for boundedness tests). */
export function demoEvidenceBookkeeping(s: DemoState): {
  alertCount: number;
  totalRows: number;
  totalStoredIds: number;
  maxRowsPerAlert: number;
  maxStoredIdsPerAlert: number;
  maxDistinctClientsPerAlert: number;
  maxDistinctNamesPerAlert: number;
} {
  const inv = states.get(s);
  if (!inv) {
    return { alertCount: 0, totalRows: 0, totalStoredIds: 0, maxRowsPerAlert: 0, maxStoredIdsPerAlert: 0, maxDistinctClientsPerAlert: 0, maxDistinctNamesPerAlert: 0 };
  }
  let totalRows = 0;
  let totalStoredIds = 0;
  let maxRowsPerAlert = 0;
  let maxStoredIdsPerAlert = 0;
  let maxDistinctClientsPerAlert = 0;
  let maxDistinctNamesPerAlert = 0;
  for (const store of inv.evidence.values()) {
    totalRows += store.rows.length;
    totalStoredIds += store.storedIds.size;
    maxRowsPerAlert = Math.max(maxRowsPerAlert, store.rows.length);
    maxStoredIdsPerAlert = Math.max(maxStoredIdsPerAlert, store.storedIds.size);
    maxDistinctClientsPerAlert = Math.max(maxDistinctClientsPerAlert, store.clientCounts.size);
    maxDistinctNamesPerAlert = Math.max(maxDistinctNamesPerAlert, store.nameCounts.size);
  }
  return {
    alertCount: inv.evidence.size,
    totalRows,
    totalStoredIds,
    maxRowsPerAlert,
    maxStoredIdsPerAlert,
    maxDistinctClientsPerAlert,
    maxDistinctNamesPerAlert,
  };
}

/** Deletes specific stored copies from one alert's evidence without touching `s.logs`, other alerts, or cumulative counts. */
export function deleteAlertEvidence(s: DemoState, alertId: number, recordIds: readonly string[]): number {
  const inv = states.get(s);
  const store = inv?.evidence.get(alertId);
  if (!store) return 0;
  const drop = new Set(recordIds);
  const before = store.rows.length;
  const kept: StoredEvidence[] = [];
  for (const entry of store.rows) {
    if (drop.has(entry.record.id)) {
      store.storedIds.delete(entry.record.id);
    } else {
      kept.push(entry);
    }
  }
  store.rows = kept;
  return before - store.rows.length;
}

function buildEvidenceCounts(store: AlertEvidenceStore): { counts: Record<string, Record<string, number>>; incomplete: boolean } {
  const counts: Record<string, Record<string, number>> = {};
  if (store.clientCounts.size > 0) counts.client = Object.fromEntries(store.clientCounts);
  if (store.clientOther > 0) counts.client_other = { "": store.clientOther };
  if (store.nameCounts.size > 0) counts.name = Object.fromEntries(store.nameCounts);
  if (store.nameOther > 0) counts.name_other = { "": store.nameOther };
  return { counts, incomplete: store.clientOther > 0 || store.nameOther > 0 };
}

/** `GET alerts/{id}/evidence`: copies newest stored first, the counts on the first page, the examples of a wire mismatch. */
/** The record's lookups as an evidence copy keeps them. */
const evidenceLookups = (r: LogRecord): components["schemas"]["EvidenceLookup"][] =>
  lookupsOf(r).map(({ source, ms, verdict, ...l }) => ({ ...l, verdict: verdict ?? "unknown", cached: source !== "provider", ms: ms ?? 0, gen: hex(`generation:${l.provider}`, 16) }));

function evidence(inv: Investigate, s: DemoState, a: Alert, q: URLSearchParams) {
  const d = (a.details ?? {}) as Rec;
  if (a.kind === "wire_mismatch") {
    const captured = s.fixtures["/alerts/{wire_mismatch}/evidence"] as { examples: { record: Rec }[] };
    const examples = captured.examples.map((e) => ({ ...e, record: { ...e.record, edge: a.edge, ts: a.first_seen }, at: a.first_seen }));
    return { items: [], next_cursor: null, total: 0, examples, counts: {}, incomplete: false, answers: [], rule: null };
  }
  const store = ensureAlertStore(inv, s, a, s.logs);
  const rows = store.rows;
  const page = pageByKey(rows, q, (e) => padId(e.rowId));
  const first = !q.get("cursor");
  const { counts, incomplete } = first ? buildEvidenceCounts(store) : { counts: {}, incomplete: false };
  const answers =
    a.kind === "dnssec_bogus" && first
      ? [{ answer_id: hex(`answer:${a.id}`, 16), source: "validator", wire: Buffer.from(`demo answer ${a.id}`).toString("base64"), records: ["dnssec-failed.example. 3600 IN DNSKEY 257 3 13 (demo key)", "www.dnssec-failed.example. 300 IN RRSIG A 13 3 300 (expired)"] }]
      : [];
  return {
    items: page.items.map(({ record: r }) => ({ ...r, device_id: deviceIdOf(s, r.device), age_s: null, answer_id: null, received_at: null, lookups: evidenceLookups(r), versions: { bundles: {}, config: hex("config:1").slice(0, 16) } })),
    next_cursor: page.next_cursor,
    total: rows.length,
    examples: [],
    counts,
    incomplete,
    answers,
    rule: typeof d.domain === "string" ? { domain: d.domain, ...(typeof d.device === "string" ? { device: d.device } : {}) } : null,
  };
}

/** Whether a rule covers a name: an Adblock `||name^` and a signature also cover the names below it, a bare name only if its feed says so. */
function covers(s: DemoState, rule: Rule, name: string) {
  const f = s.feeds.find((x) => x.id === rule.feed);
  // One pipe starts at the name itself, two take the names below it too.
  if (/^(@@)?\|[^|]/.test(rule.text)) return stripDotLower(name) === stripDotLower(rule.name);
  const exact = /^[^|@]/.test(rule.text) && (f?.format === "adblock" || f?.format === "plain" || f?.format === "hosts");
  return exact && f.format_options?.domains_as !== "subdomains" ? stripDotLower(name) === stripDotLower(rule.name) : under(name, rule.name);
}

/** What a block bundle answers when the rule decides. */
function blockOutcome(r: Rule): unknown {
  if (r.does === "allow") return "exception";
  if (r.does !== "rewrite") return "block";
  return { rewrite: r.rcode === undefined ? { cname: r.cname } : { rcode: r.rcode } };
}

/** The kind of rule that decides. */
function decidingStep(winner: Rule | undefined) {
  if (!winner) return null;
  return winner.does === "rewrite" ? "rewrite" : "network";
}

/** What a matching rule did beside the one that decides. */
function matchRole(r: Rule, winner: Rule | undefined) {
  if (r === winner) return "decisive";
  return r.does === winner?.does ? "also_matched" : "overridden";
}

/** `GET bundles/{id}/explain`: the bundle's rules as its lists stand now, each list by the bundle's kind. */
function explain(s: DemoState, inv: Investigate, b: DemoBundle, q: URLSearchParams, ignoring?: string) {
  const name = (q.get("name") ?? "").toLowerCase().replace(/\.$/, "");
  const feeds = new Set((b.def.feeds ?? []).filter(includesDns).map((f) => f.feed ?? ""));
  const action = b.def.purpose ?? "block";
  const ignored = action === "block" ? ignoredBy(s, inv.rules, b.def, ignoring) : () => false;
  const hits = inv.rules.filter((r) => feeds.has(r.feed) && covers(s, r, name) && !ignored(r));
  let outcome: unknown = "none";
  let winner: Rule | undefined;
  if (action === "allow") {
    winner = hits.find((r) => r.does === "allow");
    if (winner) outcome = "allow";
  } else if (action === "lookup_scope") {
    winner = hits.find((r) => r.does !== "allow");
    if (winner) outcome = "in_scope";
  } else {
    // An exception lifts the blocks and replaced answers of its own feed alone (docs/decisions/0310-feed-local-exceptions.md).
    const lifted = new Set(hits.filter((r) => r.does === "allow").map((r) => r.feed));
    const standing = hits.filter((r) => !lifted.has(r.feed));
    winner = standing.find((r) => r.does === "rewrite") ?? standing.find((r) => r.does === "block") ?? hits.find((r) => r.does === "allow");
    if (winner) outcome = blockOutcome(winner);
  }
  const runs = feedRuns(s, b);
  const same =
    Object.keys(runs).length === Object.keys(b.runs).length &&
    Object.entries(runs).every(([feed, run]) => Object.hasOwn(b.runs, feed) && b.runs[feed]! >= run);
  let built: "not_built" | "same" | "differs" = "differs";
  if (!b.head) built = "not_built";
  else if (same) built = "same";
  return {
    bundle: b.def.id,
    name,
    outcome,
    step: decidingStep(winner),
    feed_runs: runs,
    built,
    matches: hits.map((r) => ({ feed: r.feed, rule: r.text, line: r.line, role: matchRole(r, winner) })),
    partial: false,
    block_cancelled_in: action === "block" ? [...new Set(hits.filter((r) => r.does === "allow").map((r) => r.feed))] : [],
    allow_cancelled_by: [],
    allow_leaves_answer: false,
    rewrite_order_unknown: false,
    represents: { kind: "current_feeds", head: null, built_at: null },
  };
}

/** Core's warnings of a save of a list: names it blocks and Picket allows (`allowed_anyway`, config/picket.rs). */
function allowedAnyway(s: DemoState, inv: Investigate, feed: string): components["schemas"]["Issue"][] {
  const allowed = s.feeds.find((f) => f.id === "picket--allow");
  const takesDns = (bundles: readonly string[] | undefined, id: string) =>
    s.bundles.some(({ def }) => bundles?.includes(def.id ?? "") && def.feeds?.some((x) => x.feed === id && (x.rule_types ?? ["dns"]).includes("dns")));
  if (!allowed || !s.profiles.some((p) => takesDns(p.allow, "picket--allow") && takesDns(p.block, feed))) return [];
  const own = inv.rules.filter((r) => r.feed === feed);
  const has = (allow: boolean, name: string) => own.some((r) => (r.does === "allow") === allow && covers(s, r, name));
  return inv.rules
    .filter((r) => r.feed === allowed.id)
    .filter(({ name }) => has(false, name) && !has(true, name))
    .map(({ name }) => ({
      severity: "warning",
      entity: "feed",
      id: feed,
      field: "file",
      code: "picket_allows",
      message: `This list blocks ${name}, but Picket allows it, so the block has no effect where a profile uses both. To block it, switch its rule off in the list “${allowed.name}”.`,
    }));
}

/**
 * `POST feeds/{id}/file/lines`: the list gains the lines as one new run, and every bundle holding
 * it is built again. The whole batch is checked first, so a refused one changes nothing.
 */
function appendLines(s: DemoState, inv: Investigate, feed: string, body: unknown, now: number): Answer {
  const f = s.feeds.find((x) => x.id === feed);
  if (!f) return refuse(404, "not_found", "no such feed");
  if (f.provider || f.picket) return refuse(409, "conflict", "only a manual list can be edited");
  const lines: unknown[] = Array.isArray((body as { lines?: unknown } | undefined)?.lines) ? (body as { lines: unknown[] }).lines : [];
  const parsed: { text: string; rule: string; name: string }[] = [];
  for (const line of lines) {
    // A line is a string without a line break, as core takes it.
    const text = typeof line === "string" && !/[\r\n]/.test(line) ? line.trim() : "";
    const { rule } = splitRule(text);
    const name = /^(?:@@)?\|\|([a-z0-9_.-]+)\^$/i.exec(rule)?.[1] ?? ruleTarget(rule);
    if (!name) return refuse(422, "invalid", `the demo adds only names, addresses and rules of the form ||name^ or @@||name^, not ${JSON.stringify(line)}`);
    parsed.push({ text, rule, name: name.toLowerCase() });
  }
  const mine = inv.rules.filter((r) => r.feed === feed);
  const rules = new Set(mine.map((r) => splitRule(r.text).rule));
  let last = mine.reduce((n, r) => Math.max(n, r.line), 0);
  let added = 0;
  for (const { text, rule, name } of parsed) {
    if (rules.has(rule)) continue;
    rules.add(rule);
    const ip = /[:/]|^[\d.]+$/.test(name);
    inv.rules.push({ feed, text, line: ++last, name: ip ? "" : name, does: rule.startsWith("@@") ? "allow" : "block", ...(ip ? { recordKind: "ip" } : {}) });
    added++;
  }
  if (added) {
    const ip = inv.rules.filter((r) => r.feed === feed).slice(-added).filter((r) => r.recordKind === "ip").length;
    recordManualRun(s, feed, now, { dns: added - ip, ip });
    for (const b of s.bundles) {
      if ((b.def.feeds ?? []).some((x) => x.feed === feed)) startBuild(s, b, now);
    }
  }
  return ok({ version: (s.manualRuns.get(feed)?.[0] ?? capturedStatus(s, feed)?.latest_run)?.version, changed: added > 0, warnings: allowedAnyway(s, inv, feed) });
}

/**
 * Answers the Investigate pages' requests, and passes everything else to `inner`.
 */
export function withInvestigate(inner: Inner): Inner {
  return (s, method, rawPath, q, body, now) => {
    const inv = initInvestigate(s, now);
    settle(s, inv, now);
    const path = rawPath.replace(/\/$/, "") || "/";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);
    const pass = () => inner(s, method, rawPath, q, body, now);

    if (seg[0] === "alerts" && seg.length > 1) {
      const a = s.alerts.find((x) => String(x.id) === seg[1]);
      if (!a) return refuse(404, "not_found", "no such alert");
      if (method === "GET" && seg.length === 2) return ok({ alert: a, device_id: deviceIdOf(s, (a.details as Rec | null)?.device), device_context: s.unifi.alerts.get(a.id), history: historyOf(inv, a), history_dropped: 0 });
      if (method === "GET" && seg[2] === "evidence" && seg.length === 3) return ok(evidence(inv, s, a, q));
      if (method === "POST" && seg[2] === "resolve") {
        if (a.state === "open") {
          const history = historyOf(inv, a);
          a.state = "resolved";
          a.resolved_by_hand = true;
          history.push({ at: iso(now), change: "resolved", detail: { by: "hand" } });
          if (stillHolds(s, a)) inv.reraise.set(a.id, now + RERAISE_MS);
        }
        return ok(a);
      }
      if (method === "POST" && seg[2] === "reopen") {
        if (a.state === "resolved") {
          if (!a.resolved_by_hand) return refuse(409, "conflict", `alert ${a.id} can't be reopened: its cause cleared. It is raised again if the cause returns`);
          const history = historyOf(inv, a);
          a.state = "open";
          a.resolved_by_hand = false;
          inv.reraise.delete(a.id);
          history.push({ at: iso(now), change: "reopened_by_hand", detail: null });
        }
        return ok(a);
      }
      if (method === "DELETE" && seg.length === 2) {
        s.alerts = s.alerts.filter((x) => x !== a);
        inv.reraise.delete(a.id);
        inv.evidence.delete(a.id);
        return done;
      }
      return pass();
    }

    if (seg[0] === "feeds" && seg[2] === "picket-rules" && PICKET_RULES[seg[1] ?? ""]) {
      const feed = seg[1] ?? "";
      if (method === "GET") return ok(picketView(feed, inv.rules));
      if (method === "PUT" && seg[3]) return switchPicketRule(s, inv, feed, seg[3], (body as { on: boolean }).on, now);
    }

    if (method === "POST" && seg[0] === "edges" && seg[2] === "allows" && seg[4] === "revoke") {
      const a = inv.allows.find((x) => x.edge === seg[1] && x.allow_id === seg[3]);
      if (!a) return refuse(404, "not_found", "no such allow");
      if (a.state !== "active") return refuse(409, "conflict", "the allow has ended");
      if (!a.revoke_pending) {
        a.revoke_pending = true;
        a.revoke_requested_at = iso(now);
      }
      return ok({});
    }

    if (method === "GET" && path === "/dnssec/results") {
      const outcome = q.get("outcome");
      return ok(pageByKey(inv.results.filter((r) => !outcome || r.outcome === outcome), q, (r) => padId(r.id)));
    }

    if (method === "GET" && path === "/ignore-preview") {
      return ok(previewIgnore(s, inv.rules, q, (def, name, target) => {
        const b = s.bundles.find((x) => x.def === def);
        const result = b && explain(s, inv, b, new URLSearchParams({ name }), target);
        const match = result?.outcome === "block" ? result.matches.find((m) => m.role === "decisive") : undefined;
        return match ? { feed: match.feed, rule: match.rule, line: match.line, bundle: def.id ?? "" } : null;
      }));
    }

    if (seg[0] === "bundles" && seg.length === 3 && method === "GET" && seg[2] === "explain") {
      const b = s.bundles.find((x) => x.def.id === seg[1]);
      if (b) return ok(explain(s, inv, b, q));
    }
    // The hold ends with the decision, and its alert with it.
    if (method === "POST" && seg[0] === "feeds" && seg[2] === "runs" && (seg[4] === "accept" || seg[4] === "discard")) {
      const a = pass();
      const held = s.alerts.find((x) => x.kind === "feed_held" && x.feed === seg[1]);
      if (a.status === 200 && held) {
        if (held.state === "open") inv.history.get(held.id)?.push({ at: iso(now), change: "resolved", detail: { run: Number(seg[3]) } });
        held.state = "resolved";
        held.resolved_by_hand = false;
      }
      return a;
    }
    if (method === "POST" && seg[0] === "feeds" && seg[2] === "file" && seg[3] === "lines") return appendLines(s, inv, seg[1] ?? "", body, now);

    return pass();
  };
}
