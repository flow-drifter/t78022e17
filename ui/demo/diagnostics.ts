import { EDGE_CABIN, EDGE_HOME, EXAMPLE_THREATS } from "./ids";
// System → Diagnostics: core's own lines and each edge's, for the page's filters, Follow and Load
// older. Some lines are fixed moments that agree with what the rest of the demo shows (the checks
// that failed, the port that can't open); others repeat, so a narrow window has lines too. An
// offline edge's lines can't be read, as with core.
import type { components } from "../src/api/schema";
import { EXAMPLE, REPUTATION } from "./plugin-ids";
import { HELD_CHANGE, iso, pageByKey, RELEASE, RUNNING, type DemoState } from "./seed";

type Schemas = components["schemas"];
type Severity = Schemas["DiagSeverity"];
type DiagArea = Schemas["DiagArea"];

interface Answer {
  status: number;
  body: unknown;
}

/** A line written once, `ago` minutes before the demo started, or every `every` minutes (from `since` minutes before it started). */
type Written = { severity: Severity; target?: string; plugin?: string; text: string } & ({ ago: number } | { every: number; since?: number });

const MIN = 60_000;
/** How far back the repeated lines go. */
const KEPT_MS = 24 * 60 * MIN;
const SEVERITIES: Severity[] = ["trace", "debug", "info", "warn", "error"];

const CORE: Written[] = [
  { every: 180, severity: "info", plugin: EXAMPLE, text: `18204 entries, 12 new, 3 gone provider=${EXAMPLE_THREATS}` },
  { every: 180, severity: "info", plugin: EXAMPLE, text: `checking https://lists.example/threats provider=${EXAMPLE_THREATS}` },
  { ago: 1_100, severity: "warn", plugin: EXAMPLE, text: `a call failed: https://lists.example/threats: the server answered 503 provider=${EXAMPLE_THREATS}` },
  { every: 240, severity: "info", plugin: REPUTATION, text: "asked the service about 64 names in 4 batches" },
  { every: 10, severity: "debug", target: "picket_core::edges::publish", text: `edge manifest unchanged edge=${EDGE_HOME}` },
  { every: 35, severity: "debug", target: "picket_core::feeds::check", text: "feed provider check provider=hagezi cause=trigger feeds=6" },
  { every: 47, severity: "info", target: "picket_core::feeds::sqs", text: "SQS messages queue=lists messages=1 providers=1" },
  { every: 360, severity: "info", target: "picket_core::retention", text: "log partition deleted (retention)" },
  { ago: 120, severity: "warn", target: "picket_core::feeds::ingest", text: `feed run held feed=hagezi-adblock-pro run=12 gate=change_ratio added=${HELD_CHANGE.added} removed=${HELD_CHANGE.removed}` },
  { ago: 192, severity: "warn", target: "picket_core::edges::hub", text: `edge session ended edge=${EDGE_CABIN} error=connection timed out` },
  { ago: 267, severity: "warn", target: "picket_core::feeds::check", text: "feed provider check failed provider=hagezi error=gitlab: 503 Service Unavailable" },
  { ago: 300, severity: "info", target: "picket_core::edges::publish", text: `edge manifest published edge=${EDGE_HOME}` },
  { ago: 302, severity: "warn", target: "picket_core::feeds::check", text: "feed provider check failed provider=hagezi error=gitlab: 503 Service Unavailable" },
  { ago: 420, severity: "error", target: "picket_core::metrics::outbox", text: "cannot store core metrics error=database is locked; they are kept and written again" },
  { ago: 1_560, severity: "info", target: "picket_core::feeds::ingest", text: "feed run stored feed=hagezi-adblock-light run=11 added=310 removed=120" },
  { ago: 2_880, severity: "info", target: "picket_core::run", text: `edge release registered version=${RELEASE} arches=["aarch64", "x86_64"]` },
];

type Process = "edge" | "helper" | "updater";

/** What every connected edge writes, `version` being the one it runs. */
const edgeLines = (version = RELEASE): Record<Process, Written[]> => ({
  edge: [
    { every: 20, severity: "debug", text: "helper: the firewall sets hold what they should" },
    { every: 60, severity: "info", text: "log shipper: 412 records acknowledged by core" },
    { ago: 300, severity: "info", text: "config applied; 4 bundles loaded" },
    { ago: 1_555, severity: "info", text: "edge session up" },
    { ago: 1_556, severity: "info", text: "started; waiting for a config, core or the SSD" },
  ],
  helper: [
    { every: 60, severity: "debug", text: "rules re-asserted; nothing had changed" },
    { ago: 640, severity: "warn", text: "iptables-restore failed; retrying at the next re-assert" },
    { ago: 1_557, severity: "info", text: "started; picket-edge connected" },
  ],
  updater: [
    { ago: 1_558, severity: "info", text: `${version} installed and confirmed` },
    { ago: 1_560, severity: "info", text: `installing ${version}: signature and checksums verified` },
  ],
});

/** What one edge writes beside that. */
const OWN: Record<string, Written[]> = {
  [EDGE_HOME]: [
    { every: 10, since: 47, severity: "warn", text: "listener doh ([::]:9853): address already in use; trying again" },
    { ago: 47, severity: "error", text: "listener doh ([::]:9853) could not be opened: address already in use" },
  ],
};

/** As Core sorts its lines (`Area::of` in diag.rs), for those that the demo has. */
function areaOf(target: string): DiagArea {
  const part = target.split("::")[1] ?? "";
  if (part === "feeds" || part === "lookups" || part === "logs" || part === "web") return part;
  if (part === "edges" || part === "unifi") return "gateways";
  if (part === "alerts") return "logs";
  if (part === "compiler" || part === "store") return "rules";
  return part === "dnssec" ? "dns" : "system";
}

/** What only Core's lines say. */
function ofCore({ target, plugin }: Written): { target?: string; area?: DiagArea; plugin?: string | null } {
  if (plugin) return { target: "", area: "plugin", plugin };
  return target ? { target, area: areaOf(target), plugin: null } : {};
}

function linesOf(written: Written[], startedAt: number, now: number) {
  return written.flatMap((w, n) => {
    const times: number[] = [];
    if ("ago" in w) times.push(startedAt - w.ago * MIN);
    // A second apart per line, so lines that repeat together keep one order.
    else {
      const oldest = Math.max(now - KEPT_MS, w.since === undefined ? 0 : startedAt - w.since * MIN);
      for (let t = Math.floor(now / (w.every * MIN)) * w.every * MIN - n * 1_000; t > oldest; t -= w.every * MIN) times.push(t);
    }
    return times.map((t) => ({ id: `${t}-${n}`, at: iso(t), severity: w.severity, ...ofCore(w), text: w.text }));
  });
}

/** One page of the lines the filters match, newest first. */
function linesPage(written: Written[], s: DemoState, q: URLSearchParams, now: number, edge = false): Answer {
  const least = SEVERITIES.indexOf((q.get("severity") ?? "trace") as Severity);
  const text = (q.get("q") ?? "").toLowerCase();
  const components = (q.get("component") ?? "").split(",").filter(Boolean);
  const [from = null, to = null] = [q.get("from"), q.get("to")].map((t) => (t ? Date.parse(t) : null));
  const items = linesOf(written, s.startedAt, now).filter(
    (l) =>
      SEVERITIES.indexOf(l.severity) >= least &&
      (components.length === 0 || components.includes(l.plugin ? `plugin:${l.plugin}` : (l.area ?? ""))) &&
      `${l.text}\n${l.target ?? ""}`.toLowerCase().includes(text) &&
      (from === null || Date.parse(l.at) >= from) &&
      (to === null || Date.parse(l.at) < to),
  );
  const page = pageByKey(items, q, (l) => `${l.at}\u001f${l.id}`, 200, 200);
  return { status: 200, body: edge ? { ...page, gaps: [] } : { ...page, gap: null } };
}

/** `GET diagnostics/…`, or null for a path the demo doesn't answer (an export). */
export function diagnostics(s: DemoState, seg: string[], q: URLSearchParams, now: number): Answer | null {
  if (seg[1] === "core" && seg.length === 2) return linesPage(CORE, s, q, now);
  if (seg[1] === "edges" && seg.length === 3) {
    const e = s.edges.find((x) => x.def.id === seg[2]);
    if (!e) return { status: 404, body: { error: { code: "not_found", message: "no such edge" } } };
    if (!e.online) return { status: 503, body: { error: { code: "offline", message: "the edge isn't connected" } } };
    const process = (q.get("process") ?? "edge") as Process;
    return linesPage([...edgeLines(RUNNING[seg[2] ?? ""])[process], ...(process === "edge" ? (OWN[seg[2] ?? ""] ?? []) : [])], s, q, now, true);
  }
  return null;
}
