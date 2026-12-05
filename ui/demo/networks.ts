// The demo's networks (decision record 0220, "Networks"): core's built-in ones from the captured
// fixtures, the household's own (home LAN, guest Wi-Fi, IoT devices, monitoring hosts, NAS and
// printers), created, replaced and deleted with the refusals core makes: a built-in network is
// read-only and its id taken, an entry must be an address, a range or a MAC address, and a
// network something still names can't be deleted. It wraps the rest of the demo's API (`inner`).
import { isIPv6 } from "node:net";
import type { EdgeView, NetworkDef, ProfileDef, Settings } from "../src/api/types";
import type { DemoState } from "./seed";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;

const ok = (body: unknown): Answer => ({ status: 200, body });
const refuse = (status: number, code: string, message: string, issues?: unknown[]): Answer => ({ status, body: { error: { code, message, ...(issues ? { issues } : {}) } } });
const page = <T>(items: T[]) => ({ items, next_cursor: null });

const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/;
const mac = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;
/** An IPv6 address, or a range of one (a prefix of 0 to 128); no zone. */
function isV6Entry(e: string) {
  const [address = "", prefix, ...more] = e.split("/");
  if (more.length > 0 || address.includes("%") || !isIPv6(address)) return false;
  return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= 128);
}

/** What core takes as an entry, roughly: an IPv4 address or range, an IPv6 one, or a MAC address. */
const isEntry = (e: string) => {
  const m = v4.exec(e);
  if (m) return m.slice(1, 5).every((p) => Number(p) <= 255) && (m[6] === undefined || Number(m[6]) <= 32);
  return mac.test(e) || isV6Entry(e);
};

/** The networks core builds in: from its captured answer. */
const builtIns = (s: DemoState) => (s.fixtures["/networks"] as { items: NetworkDef[] }).items;

/** What names a network, as core's references say it (profiles, edges' firewalls, Settings' allow lists). */
function users(s: DemoState, inner: Inner, id: string, now: number): string[] {
  const read = <T>(path: string) => inner(s, "GET", path, new URLSearchParams(), undefined, now).body as T;
  const out: string[] = [];
  for (const p of read<{ items: ProfileDef[] }>("/profiles").items) if ((p.admitted_sources ?? []).some((r) => "network" in r && r.network === id)) out.push(`profile "${p.id}" (admitted_sources)`);
  for (const e of read<{ items: EdgeView[] }>("/edges").items) {
    if ((e.firewall?.always_reachable ?? []).some((r) => r.network === id)) out.push(`edge "${e.id}" (firewall.always_reachable)`);
    if ((e.firewall?.exempt_sources ?? []).some((r) => r.network === id)) out.push(`edge "${e.id}" (firewall.exempt_sources)`);
  }
  const settings = read<{ settings: Settings }>("/settings").settings;
  for (const [key, list] of [
    ["web.allow_networks", settings.web?.allow_networks],
    ["lists.allow_networks", settings.lists?.allow_networks],
    ["metrics.allow_networks", settings.metrics?.allow_networks],
  ] as const) {
    if ((list ?? []).some((r) => r.network === id)) out.push(`setting ${key}`);
  }
  return out;
}

/** Core's refusals of a network's body, as issues. */
function issuesOf(n: NetworkDef): unknown[] {
  const issue = (field: string, code: string, message: string) => ({ severity: "error", entity: "network", id: n.id, field, code, message });
  const out: unknown[] = [];
  if (!n.name.trim()) out.push(issue("name", "bad_name", "the name must be 1–128 characters without control characters"));
  if (n.entries.length === 0) out.push(issue("entries", "no_entries", "a network needs at least one address range, address or MAC address"));
  if (n.entries.length > 256) out.push(issue("entries", "too_many", "a network holds at most 256 entries"));
  for (const e of n.entries) if (!isEntry(e)) out.push(issue("entries", "bad_entry", `"${e}" is neither an address range, an address nor a MAC address`));
  return out;
}

/** Every network: the built-in ones, then the admin's. */
const allOf = (s: DemoState) => [...builtIns(s), ...s.networks];

function getNetwork(s: DemoState, id: string | undefined): Answer {
  if (id === undefined) return ok(page(allOf(s)));
  const n = allOf(s).find((x) => x.id === id);
  return n ? ok(n) : refuse(404, "not_found", `no network "${id}"`);
}

function deleteNetwork(s: DemoState, inner: Inner, id: string, now: number): Answer {
  const at = s.networks.findIndex((n) => n.id === id);
  if (at < 0) return refuse(404, "not_found", `no network "${id}"`);
  const named = users(s, inner, id, now);
  if (named.length > 0) return refuse(409, "conflict", `network "${id}" is still used by ${named.join(", ")}; remove it there first`);
  s.networks.splice(at, 1);
  return ok({ id, entity: null, warnings: [] });
}

function createNetwork(s: DemoState, def: NetworkDef): Answer {
  if (allOf(s).some((n) => n.id === def.id)) return refuse(409, "conflict", `network "${def.id}" already exists`);
  const issues = issuesOf(def);
  if (issues.length > 0) return refuse(422, "validation", "the network was refused", issues);
  s.networks.push(def);
  return { status: 201, body: { id: def.id, entity: def, warnings: [] } };
}

function replaceNetwork(s: DemoState, inner: Inner, republish: (s: DemoState, now: number) => void, id: string, def: NetworkDef, now: number): Answer {
  const at = s.networks.findIndex((n) => n.id === id);
  if (at < 0) return refuse(404, "not_found", `no network "${id}"`);
  const issues = issuesOf({ ...def, id });
  if (issues.length > 0) return refuse(422, "validation", "the network was refused", issues);
  s.networks[at] = { ...def, id };
  if (users(s, inner, id, now).length > 0) republish(s, now);
  return ok({ id, entity: s.networks[at], warnings: [] });
}

/** `republish`: core names a new configuration for every edge (a network's edit reaches the edges that expand it). */
export function withNetworks(inner: Inner, republish: (s: DemoState, now: number) => void): Inner {
  return (s, method, rawPath, q, body, now) => {
    const path = rawPath.replace(/\/$/, "") || "/";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);
    if (seg[0] !== "networks" || seg.length > 2) return inner(s, method, rawPath, q, body, now);
    const id: string | undefined = seg[1];
    if (method === "GET") return getNetwork(s, id);
    const builtIn = id !== undefined && builtIns(s).some((n) => n.id === id);
    if (builtIn && (method === "PUT" || method === "DELETE")) return refuse(403, "forbidden", `network "${id}" is built in: it can't be edited or deleted`);
    const def = { ...(body as NetworkDef), system: false };
    if (method === "DELETE" && id) return deleteNetwork(s, inner, id, now);
    if (method === "POST" && id === undefined) return createNetwork(s, def);
    if (method === "PUT" && id) return replaceNetwork(s, inner, republish, id, def, now);
    return inner(s, method, rawPath, q, body, now);
  };
}
