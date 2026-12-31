import { EDGE_CABIN, EDGE_HOME, EXAMPLE_THREATS, PARTNER_THREATS, random } from "./ids";
import { FAILING_FOR, GIT_DOWN, NO_ANSWER } from "./lists";
// System → Diagnostics: core's own lines and each edge's, for the page's filters, Follow and Load
// older. Some lines are fixed moments that agree with what the rest of the demo shows (the checks
// that failed); others repeat, so a narrow window has lines too. An
// offline edge's lines can't be read, as with core.
import type { components } from "../src/api/schema";
import { EXAMPLE, REPUTATION } from "./plugin-ids";
import { required } from "./required";
import { HELD_CHANGE, iso, pageByKey, RELEASE, RUNNING, type DemoState } from "./seed";

type Schemas = components["schemas"];
type Severity = Schemas["DiagSeverity"];
type DiagArea = Schemas["DiagArea"];

interface Answer {
  status: number;
  body: unknown;
}

/** A line written once, `ago` minutes before the demo started, or every `every` minutes. */
type Written = { severity: Severity; target?: string; plugin?: string; text: string | ((at: number) => string) } & ({ ago: number } | { every: number });

const MIN = 60_000;
/** How far back the repeated lines go. */
const KEPT_MS = 24 * 60 * MIN;
const SEVERITIES: Severity[] = ["trace", "debug", "info", "warn", "error"];

/** The hour whose queries are wholly past the 72 hours of retention. */
const lastHour = (at: number) => iso(Math.floor(at / (60 * MIN) - 73) * 60 * MIN).slice(0, 19) + "Z";
const PUBLISHED = ["manifest", "config", "secrets", "assignment"].map((part) => part + "=" + random("published:" + part, 16)).join(" ");
// What Core and the edges write, word for word. Core keeps "info" and above, an edge "warn" and above.
const CORE: Written[] = [
  { every: 180, severity: "info", plugin: EXAMPLE, text: `18204 entries, 12 new, 3 gone provider=${EXAMPLE_THREATS}` },
  { every: 180, severity: "info", plugin: EXAMPLE, text: `checking https://lists.example/threats provider=${EXAMPLE_THREATS}` },
  { ago: 1_100, severity: "warn", plugin: EXAMPLE, text: `a call failed: https://lists.example/threats: the server answered 503 provider=${EXAMPLE_THREATS}` },
  { every: 240, severity: "info", plugin: REPUTATION, text: "asked the service about 64 names in 4 batches" },
  { ago: 1, severity: "warn", target: "picket_core::edges::status", text: `firewall confirmations came late: answers left before the helper confirmed their addresses edge=${EDGE_HOME} late=5 window_s=300` },
  { every: 47, severity: "info", target: "picket_core::feeds::sqs", text: "SQS messages queue=partner-events messages=1 providers=1" },
  { every: 60, severity: "info", target: "picket_core::logs", text: (at) => `log partition deleted (retention) hour=${lastHour(at)}` },
  { ago: 162, severity: "warn", target: "picket_core::feeds::ingest", text: `feed run stored feed=hagezi-adblock-pro run=12 status="held" kind="download" added=${HELD_CHANGE.added} removed=${HELD_CHANGE.removed}` },
  { ago: 192, severity: "info", target: "picket_core::edge_api::session", text: `edge session ended: Connection reset by peer (os error 104) edge=${EDGE_CABIN}` },
  // Loud when a provider begins to fail, not at each check while it lasts.
  { ago: 302, severity: "warn", target: "picket_core::feeds::check", text: `feed provider check failed provider=hagezi error=${GIT_DOWN}` },
  { ago: required(FAILING_FOR.at(-1), "first failed check"), severity: "warn", target: "picket_core::feeds::check", text: `feed provider check failed provider=${PARTNER_THREATS} error=every file failed: ${NO_ANSWER}` },
  ...[267, 302].flatMap((ago, i): Written[] => ["light", "pro", "tif", "ultimate", "fake", "popupads"].map((list) => (
    { ago, severity: "info", target: "picket_core::feeds::check", text: `feed check failed feed=hagezi-adblock-${list} failures=${2 - i} error=${GIT_DOWN}` }))),
  ...FAILING_FOR.map((ago, i): Written => (
    { ago, severity: "info", target: "picket_core::feeds::check", text: `feed check failed feed=${PARTNER_THREATS} failures=${FAILING_FOR.length - i} error=${NO_ANSWER}` })),
  { ago: 22, severity: "info", target: "picket_core::feeds::ingest", text: 'feed run stored feed=hagezi-adblock-fake run=12 status="rejected" kind="download" added=0 removed=0' },
  { ago: 300, severity: "info", target: "picket_core::edges::publish", text: `edge manifest published edge=${EDGE_HOME} ${PUBLISHED}` },
  { ago: 420, severity: "warn", target: "picket_core::metrics", text: "cannot store core metrics error=database is locked" },
  { ago: 1_562, severity: "info", target: "picket_core::feeds::ingest", text: 'feed run stored feed=hagezi-adblock-light run=11 status="accepted" kind="download" added=310 removed=120' },
  { ago: 9 * 24 * 60, severity: "info", target: "picket_core::edges::releases", text: `edge release registered version="${RELEASE}" arches=["aarch64", "x86_64"]` },
];

type Process = "edge" | "helper" | "updater";

/** What every connected edge writes, `version` being the one it runs. */
const edgeLines = (version = RELEASE): Record<Process, Written[]> => ({
  edge: [
    { ago: 300, severity: "warn", text: "core session ended: the connection was closed" },
    { ago: 1_555, severity: "warn", text: "core session ended: connecting to core: Connection refused (os error 111)" },
  ],
  helper: [
    { ago: 640, severity: "warn", text: 'picket_edge_helper::engine: iptables-restore failed; retrying at the next re-assert family="ipv4" error=Resource temporarily unavailable (os error 11)' },
    { ago: 1_556, severity: "info", text: "picket_edge_helper::engine: rules.json written" },
    { ago: 1_557, severity: "info", text: "picket_edge_helper::server: edge user resolved uid=986" },
  ],
  updater: [
    { ago: 1_558, severity: "info", text: `result ${random("update:" + version, 16)}: Success for "${version}"` },
  ],
});

/** As Core sorts its lines (`Area::of` in diag.rs), for those that the demo has. */
function areaOf(target: string): DiagArea {
  const part = target.split("::")[1] ?? "";
  if (part === "feeds" || part === "lookups" || part === "logs" || part === "web") return part;
  if (part === "edges" || part === "edge_api" || part === "unifi") return "gateways";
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
      const oldest = now - KEPT_MS;
      for (let t = Math.floor(now / (w.every * MIN)) * w.every * MIN - n * 1_000; t > oldest; t -= w.every * MIN) times.push(t);
    }
    return times.map((t) => ({ id: `${t}-${n}`, at: iso(t), severity: w.severity, ...ofCore(w), text: typeof w.text === "string" ? w.text : w.text(t) }));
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
    return linesPage(edgeLines(RUNNING[seg[2] ?? ""])[process], s, q, now, true);
  }
  return null;
}
