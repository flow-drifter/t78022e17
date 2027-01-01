// System → Diagnostics: the lines that Core and each gateway write, for the page's filters, Follow and Load older. Some
// stand at a moment that the rest of the sample tells of, others repeat, so that a short range has lines too.
import type { Core } from "../../core";
import { EDGE_CABIN, EDGE_HOME, random } from "../../ids";
import { pageOf } from "../../paging";
import { FileAnswer, found, Refusal, type Call, type Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";
import { FEED, PLUGIN, PROVIDER, QUEUE } from "../../world";

type Severity = Schemas["DiagSeverity"];
type DiagArea = Schemas["DiagArea"];
type Process = Schemas["EdgeProcess"];
type Filters = { from?: string; to?: string; q?: string; severity?: Severity; component?: string };

/** A line written once, some time before the start, or again and again. */
type Written = { severity: Severity; target?: string; plugin?: string; text: string | ((at: number) => string) } & ({ ago: number } | { every: number });
interface Line {
  id: string;
  at: number;
  severity: Severity;
  target: string;
  area: DiagArea;
  plugin: string | null;
  text: string;
}

const KEPT = 3 * DAY;
const MOST = 200;
const SEVERITIES: readonly Severity[] = ["trace", "debug", "info", "warn", "error"];

const partition = (at: number) => `${iso(Math.floor(at / HOUR - 73) * HOUR).slice(0, 19)}Z`;
const NO_ANSWER = "connecting to lists.partner.example: Connection timed out (os error 110)";
const published = ["manifest", "config", "secrets", "assignment"].map((part) => part + "=" + random(`published:${part}`, 16)).join(" ");

/** What Core writes, word for word. It keeps "info" and above. */
const installation = (core: Core): Written[] => [
  { every: HOUR, severity: "info", target: "picket_core::logs", text: (at) => `log partition deleted (retention) hour=${partition(at)}` },
  { ago: core.areas.system.installedMs() - 5 * SECOND, severity: "info", target: "picket_core::edges::releases", text: `edge release registered version="${core.world.gateways[0]?.version ?? ""}" arches=["aarch64", "x86_64"]` },
  { ago: core.areas.system.installedMs() - 2 * SECOND, severity: "info", target: "picket_core::web", text: "console listening port=18443" },
];
const household: Written[] = [
  { every: 3 * HOUR, severity: "info", plugin: PLUGIN.example, text: "checking https://lists.example/threats" },
  { every: 3 * HOUR, severity: "info", plugin: PLUGIN.example, text: "18204 entries, 12 new, 3 gone" },
  { ago: 1_100 * MINUTE, severity: "warn", plugin: PLUGIN.example, text: "a call failed: https://lists.example/threats: the server answered 503" },
  { every: 4 * HOUR, severity: "info", plugin: PLUGIN.reputation, text: "asked the service about 64 names in 4 batches" },
  { ago: MINUTE, severity: "warn", target: "picket_core::edges::status", text: `firewall confirmations came late: answers left before the helper confirmed their addresses edge=${EDGE_HOME} late=5 window_s=300` },
  { every: 47 * MINUTE, severity: "info", target: "picket_core::feeds::sqs", text: `SQS messages queue=${QUEUE.partner} messages=1 providers=1` },
  { ago: 162 * MINUTE, severity: "warn", target: "picket_core::feeds::ingest", text: `feed run stored feed=${FEED.pro} run=12 status="held" kind="download"` },
  { ago: 192 * MINUTE, severity: "info", target: "picket_core::edge_api::session", text: `edge session ended: Connection reset by peer (os error 104) edge=${EDGE_CABIN}` },
  { ago: 5 * HOUR, severity: "warn", target: "picket_core::feeds::check", text: `feed provider check failed provider=${PROVIDER.partner} error=every file failed: ${NO_ANSWER}` },
  ...[1, 2, 3, 4, 5].map((n): Written => ({ ago: n * HOUR, severity: "info", target: "picket_core::feeds::check", text: `feed check failed feed=${FEED.partner} failures=${6 - n} error=${NO_ANSWER}` })),
  { ago: 300 * MINUTE, severity: "info", target: "picket_core::edges::publish", text: `edge manifest published edge=${EDGE_HOME} ${published}` },
  { ago: 420 * MINUTE, severity: "warn", target: "picket_core::metrics", text: "cannot store core metrics error=database is locked" },
  { ago: 1_562 * MINUTE, severity: "info", target: "picket_core::feeds::ingest", text: `feed run stored feed=${FEED.light} run=11 status="accepted" kind="download" added=310 removed=120` },
];

const restarts = (core: Core): Written[] => core.outages.flatMap((o): Written[] => [
  { ago: core.startedAt - o.from + SECOND, severity: "error", target: "picket_core::store", text: "cannot write to /data: No space left on device (os error 28)" },
  { ago: core.startedAt - o.to, severity: "info", target: "picket_core::run", text: "core started after an unclean stop" },
  ...core.world.gateways.map((g, i): Written => ({ ago: core.startedAt - o.to - (i + 2) * SECOND, severity: "info", target: "picket_core::edge_api::session", text: `edge session opened edge=${g.id}` })),
]);

/** What every connected gateway writes. It keeps "warn" and above, its helper and updater more. */
const ofGateway = (version: string): Record<Process, Written[]> => ({
  edge: [
    { ago: 5 * HOUR, severity: "warn", text: "core session ended: the connection was closed" },
    { ago: 1_555 * MINUTE, severity: "warn", text: "core session ended: connecting to core: Connection refused (os error 111)" },
  ],
  helper: [
    { ago: 640 * MINUTE, severity: "warn", text: 'picket_edge_helper::engine: iptables-restore failed; retrying at the next re-assert family="ipv4" error=Resource temporarily unavailable (os error 11)' },
    { ago: 1_556 * MINUTE, severity: "info", text: "picket_edge_helper::engine: rules.json written" },
    { ago: 1_557 * MINUTE, severity: "info", text: "picket_edge_helper::server: edge user resolved uid=986" },
  ],
  updater: [{ ago: 1_558 * MINUTE, severity: "info", text: ["result ", random("update:" + version, 16), `: Success for "${version}"`].join("") }],
});

const AREAS: Record<string, DiagArea> = { edges: "gateways", edge_api: "gateways", unifi: "gateways", alerts: "logs", compiler: "rules", store: "rules", dnssec: "dns", feeds: "feeds", lookups: "lookups", logs: "logs", web: "web" };
/** As Core sorts its lines (`Area::of` in diag.rs). */
const areaOf = (target: string): DiagArea => AREAS[target.split("::")[1] ?? ""] ?? "system";

function linesOf(core: Core, written: readonly Written[]): Line[] {
  const now = core.now();
  const oldest = Math.max(now - KEPT, core.startedAt - core.areas.system.installedMs());
  return written.flatMap((w, n) => {
    const times: number[] = [];
    if ("ago" in w) times.push(core.startedAt - w.ago);
    // A second apart, so that lines that repeat together keep one order.
    else for (let t = Math.floor(now / w.every) * w.every - n * SECOND; t > oldest; t -= w.every) times.push(t);
    const { severity, target = "", plugin = null, text } = w;
    return times.filter((t) => t >= oldest && !core.wasDown(t)).map((at): Line => ({
      id: `${at}-${n}`, at, severity, target, plugin, area: plugin ? "plugin" : areaOf(target), text: typeof text === "string" ? text : text(at),
    }));
  }).sort((a, b) => b.at - a.at || a.id.localeCompare(b.id));
}

function filtered(lines: readonly Line[], { from, to, q = "", severity = "trace", component = "" }: Filters): Line[] {
  const least = SEVERITIES.indexOf(severity);
  const components = component.split(",").filter(Boolean);
  const text = q.toLowerCase();
  return lines.filter((l) =>
    SEVERITIES.indexOf(l.severity) >= least &&
    (components.length === 0 || components.includes(l.plugin ? `plugin:${l.plugin}` : l.area)) &&
    `${l.text}\n${l.target}`.toLowerCase().includes(text) &&
    (!from || l.at >= Date.parse(from)) && (!to || l.at < Date.parse(to)));
}

const coreLines = (core: Core) => linesOf(core, [...installation(core), ...(core.sample === "new" ? [] : household), ...restarts(core)]);

function gatewayLines(core: Core, id: string, process: Process = "edge"): Line[] {
  found(core.config.edges.get(id), "edge");
  const gateway = core.world.gateways.find((g) => g.id === id);
  if (!gateway || !core.gatewayOnline(id)) throw new Refusal(503, "offline", "the edge isn't connected");
  const { version } = gateway;
  return linesOf(core, ofGateway(version)[process]);
}

export function coreDiagnostics(core: Core, { query }: Call<"GET /diagnostics/core">): Schemas["DiagPage"] {
  const page = pageOf(filtered(coreLines(core), query), query, (l) => l.id, MOST, MOST);
  return { ...page, items: page.items.map((l) => ({ ...l, at: iso(l.at) })), gap: null };
}

export function gatewayDiagnostics(core: Core, { path, query }: Call<"GET /diagnostics/edges/{id}">): Schemas["EdgeDiagPage"] {
  const page = pageOf(filtered(gatewayLines(core, path.id, query.process), query), query, (l) => l.id, MOST, MOST);
  return { ...page, items: page.items.map(({ id, at, severity, text }) => ({ id, at: iso(at), severity, text })), gaps: [] };
}

function textFile(core: Core, name: string, lines: readonly Line[]): FileAnswer {
  const at = iso(core.now()).slice(0, 19).replaceAll(/[-:]/g, "");
  const text = [...lines].reverse().map((l) => [iso(l.at), l.severity.toUpperCase(), l.target || l.plugin, l.text].filter(Boolean).join(" ")).join("\n");
  return new FileAnswer(`${text}\n`, "text/plain; charset=utf-8", `picket-${name}-diagnostics-${at}Z.txt`);
}
export const exportCore = (core: Core, { query }: Call<"GET /diagnostics/core/export">) => textFile(core, "core", filtered(coreLines(core), query));
export const exportGateway = (core: Core, { path, query }: Call<"GET /diagnostics/edges/{id}/export">) =>
  textFile(core, path.id, filtered(gatewayLines(core, path.id, query.process), query));

export const sources = (core: Core): Schemas["DiagSource"][] => [
  { kind: "core", id: "core", name: "Picket Core", available: true, online: true, last_seen: null, diag_log: null },
  ...core.config.edges.list().map(({ id = "", name = id }): Schemas["DiagSource"] => {
    const online = core.gatewayOnline(id);
    const seen = core.lastSeen(id);
    return { kind: "edge", id, name, available: online, online, last_seen: seen === null ? null : iso(seen), diag_log: seen === null ? null : { destination: "ssd", reason: null, lost: 0 } };
  }),
];
