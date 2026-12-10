import type { EdgeRollout } from "@/components/patterns/rollout";
import type { components } from "@/api/schema";
import type { EdgeStatusView, EdgeView, ListenerDef, ListenerEdgeFit } from "@/api/types";
import { formatRelative } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { canonicalIp, isWildcardOrLoopback, splitBind } from "@/features/network/addresses";
import { hasInventory, inventoryOf } from "@/features/network/inventory";

// Journey 8 (DESIGN §9): whether a listener can work on each edge it is assigned to. Two moments:
// before saving, what is known about the draft on each edge; after saving, what each edge reports.
// Before saving, core checks the draft against what each edge permits (`hello.allowed_binds`,
// matched as exact text or `*`) and against the interfaces and addresses it reports
// (`POST /listener-checks`, #125), and against the other listeners of each edge: the page words
// core's answer. "Permitted" is never shown as "this
// will work": that is said only of an edge whose current report holds everything the draft names.
// After saving, an edge reports a `listener_failed` condition with the reason when it could not
// open a listener, and a `listener_rejected` event.

/** Core's check of a listener on one edge (`EdgeStatusView.listeners[].fit`). */
export type ListenerFit = components["schemas"]["ListenerFit"];

/**
 * One fact about a listener on an edge: `problem` is known to break it, `partial` to leave out
 * some of what it names (another edge may have it), `unknown` could not be checked.
 */
export interface CheckLine {
  code: "bind_conflict" | "bind_not_permitted" | "permits" | "permits_unknown" | "interface_missing" | "address_missing" | "inventory_unknown" | "inventory_ok" | "offline";
  tone: "problem" | "partial" | "unknown" | "fine" | "note";
  text: string;
}

export interface EdgeCheck {
  edge: string;
  name: string;
  online: boolean | null;
  /** `ok` only when everything could be checked and nothing is wrong. */
  state: "ok" | "problem" | "partial" | "unknown";
  lines: CheckLine[];
  /** The exact addresses this edge permits, when it permits only some: choices for the form. */
  permits: string[] | null;
}

/** What the listener form has, as far as the checks need it. */
export interface ListenerDraft {
  bind: string;
  edges: string[];
  interfaces: string[];
}

/** Core's check of a draft on one edge (`POST /listener-checks`), or why the page has none. */
export type CoreFit = { state: "read"; fit: ListenerEdgeFit } | { state: "checking" } | { state: "failed"; reason: string };

/** The addresses an edge's own configuration permits; null when it has not said (no hello yet). */
export function permittedBinds(status: EdgeStatusView | undefined): string[] | null {
  return status?.hello ? (status.hello.allowed_binds ?? []) : null;
}

/** Whether an edge permits a bind: exact text or `*`, as the edge and core match it. Null: not known. */
export function bindPermitted(status: EdgeStatusView | undefined, bind: string): boolean | null {
  const allowed = permittedBinds(status);
  return allowed === null ? null : allowed.some((b) => b === "*" || b === bind);
}

/**
 * What a listener needs of an edge's interface report, in words: the address it binds (an IP
 * address that is not a wildcard or loopback one, which every edge holds, in any spelling, as core
 * judges it) and the interfaces it names. Null: nothing.
 */
export function inventoryNeeds(bind: string, interfaces: string[]): string | null {
  const at = splitBind(bind);
  const address = at !== null && canonicalIp(at.ip) !== null && !isWildcardOrLoopback(at.ip) ? at.ip : null;
  if (address && interfaces.length > 0) return "the address " + address + " and the interfaces exist";
  if (address) return "the address " + address + " exists";
  return interfaces.length > 0 ? "the interfaces exist" : null;
}

/**
 * Why core's check against an edge's interfaces could not say yes or no, from the report it used.
 * `online`: the edge's status; a stale report is "offline" only when that says so (after a restart
 * core may count an edge online before hearing from it).
 */
export function whyNotKnown(fit: Pick<ListenerFit, "inventory" | "state">, online: boolean | null = null): string {
  if (fit.inventory === "never") return "it has not reported its interfaces yet.";
  if (fit.inventory === "unavailable") return "this edge cannot list its interfaces.";
  if (fit.inventory === "stale") return (online === false ? "it is offline" : "core has not heard from it recently") + ", and its last report of interfaces may no longer hold.";
  // A current report, and still not `ok` with nothing else wrong: the report is cut short.
  return "its report of interfaces is cut short, and what the listener names is not in the part core has.";
}

/** The problems core found with a draft on an edge; none while it has not answered. */
const problemsOf = (core: CoreFit) => (core.state === "read" ? core.fit.problems : []);

/** The other listener core says already has the draft's address; `listeners` (the saved ones) only names it. */
function clashLine(draft: ListenerDraft, core: CoreFit, listeners: ListenerDef[]): CheckLine | null {
  const clash = problemsOf(core).find((p) => p.code === "bind_conflict");
  if (!clash) return null;
  const other = listeners.find((l) => l.id === clash.detail);
  const bound = other?.bind ?? draft.bind;
  const same = bound === draft.bind ? "" : ` (the same address as ${draft.bind})`;
  return { code: "bind_conflict", tone: "problem", text: `The listener ${other?.name || clash.detail} already uses ${bound}${same} on this edge. Core refuses two listeners on one address and port of an edge.` };
}

/** Whether the edge's own configuration permits the draft's address, and the addresses it permits when it does not. */
function permitLine(draft: ListenerDraft, status: EdgeStatusView | undefined, core: CoreFit): { line: CheckLine; permits: string[] | null } {
  const allowed = permittedBinds(status);
  const listed = bindPermitted(status, draft.bind);
  const refusal = problemsOf(core).find((p) => p.code === "bind_not_permitted");
  // Core's answer where there is one; until then the edge's own list, matched the same way.
  const refused = core.state === "read" ? refusal !== undefined : listed === false;
  if (refused && listed !== false) {
    // The edge's list as last read can lag core's answer (it permits the address, or anything):
    // core's answer is said then, with what it concerns, not a list the edge no longer has.
    const what = refusal?.detail ? escapeControl(refusal.detail) : draft.bind;
    return { line: { code: "bind_not_permitted", tone: "problem", text: `Core says its own configuration does not permit ${what}, so it would not open it. The edge's list as last read here may be older.` }, permits: null };
  }
  if (refused) {
    const permits = (allowed ?? []).filter((b) => b !== "*");
    const text = permits.length === 0 ? `Its own configuration permits no listener address, so it would not open ${draft.bind}.` : `Its own configuration permits only ${permits.join(", ")}, so it would not open ${draft.bind}. The match is exact.`;
    return { line: { code: "bind_not_permitted", tone: "problem", text }, permits };
  }
  if (allowed === null) return { line: { code: "permits_unknown", tone: "unknown", text: "It has not connected yet, so which addresses its own configuration permits is not known." }, permits: null };
  return { line: { code: "permits", tone: "fine", text: `Its own configuration permits ${allowed.includes("*") ? "any address" : draft.bind}.` }, permits: null };
}

/** The interfaces and the address core says the edge lacks; `opens`: nothing else stops the edge opening the listener. */
function missingLines(draft: ListenerDraft, core: CoreFit, opens: boolean): CheckLine[] {
  const lines: CheckLine[] = [];
  const absent = problemsOf(core).filter((p) => p.code === "interface_missing").map((p) => p.detail);
  const gone = problemsOf(core).filter((p) => p.code === "address_missing").map((p) => p.detail);
  if (absent.length > 0) {
    // The names apply on every edge the listener is on: an edge that has some of them still
    // serves those, so one without the rest is partly covered, not broken.
    // Only while nothing else stops it opening: a refused bind, a missing address or another
    // listener on the same address leaves no other network to serve.
    const partly = absent.length < draft.interfaces.length && opens && gone.length === 0;
    const text = "It reports no interface named " + absent.join(", ") + ", so the listener would accept nothing from " + (absent.length === 1 ? "it" : "them");
    lines.push({ code: "interface_missing", tone: partly ? "partial" : "problem", text: text + (partly ? " on this edge, only from the other networks chosen." : ".") });
  }
  if (gone.length > 0) lines.push({ code: "address_missing", tone: "problem", text: `None of its interfaces has the address ${gone.join(", ")}, so it could not open the listener there.` });
  return lines;
}

/** What the draft needs of the edge's interface report: what is missing, not known, or all there. */
function inventoryLines(draft: ListenerDraft, status: EdgeStatusView | undefined, core: CoreFit, online: boolean | null, opens: boolean): CheckLine[] {
  const needs = inventoryNeeds(draft.bind, draft.interfaces);
  const missing = missingLines(draft, core, opens);
  if (missing.length > 0) return missing;
  const unknown = (what: string, why: string): CheckLine[] => [{ code: "inventory_unknown", tone: "unknown", text: `Not known whether ${what} on it: ${why}` }];
  // Without core's answer a clash is not known either, so nothing is called fine.
  const unasked = needs ?? "another listener already uses the address";
  if (core.state === "checking") return unknown(unasked, "core is checking it against what the edge reports.");
  if (core.state === "failed") return unknown(unasked, `core could not check it (${core.reason}).`);
  // A wildcard or loopback address with no interface named needs nothing of the report, as the
  // saved listener's check says (`fitLine`): nothing is unknown about it.
  const at = splitBind(draft.bind);
  if (needs === null && at !== null && isWildcardOrLoopback(at.ip)) return [{ code: "inventory_ok", tone: "fine", text: "It needs nothing of the edge's interfaces: every edge holds this address, and it names none." }];
  // A refused or taken bind makes core's answer `problem` and hides an `unknown` (something not in
  // a report cut short): "among those it reports" is said only when that cannot be.
  const inv = inventoryOf(status);
  const cut = core.fit.state !== "ok" && hasInventory(inv) && inv.truncated;
  if (core.fit.inventory !== "ok" || core.fit.state === "unknown" || cut) return unknown(needs ?? "the interfaces exist", whyNotKnown(core.fit, online));
  return [{ code: "inventory_ok", tone: "fine", text: "The address and interfaces are among those it reports now." }];
}

/**
 * What is known, before saving, about a draft listener on one edge: core's check of it in words.
 * Core decides what is missing and which listener clashes; nothing is compared here.
 */
export function checkDraftOnEdge(draft: ListenerDraft, edge: EdgeView, status: EdgeStatusView | undefined, core: CoreFit, listeners: ListenerDef[]): EdgeCheck {
  const id = edge.id ?? "";
  const online = status ? status.online : (edge.status?.online ?? null);
  const clash = clashLine(draft, core, listeners);
  const { line: permit, permits } = permitLine(draft, status, core);
  const opens = clash === null && permit.tone !== "problem";
  const lines: CheckLine[] = [...(clash ? [clash] : []), permit, ...inventoryLines(draft, status, core, online, opens)];
  if (online === false) {
    const seen = status?.last_seen ?? edge.status?.last_seen;
    lines.push({ code: "offline", tone: "note", text: seen ? `Offline, last seen ${formatRelative(seen)}: it gets the change when it reconnects.` : "It has not connected yet: it gets the listener when it does." });
  }
  return { edge: id, name: edge.name || id, online, state: checkState(lines), lines, permits };
}

/** What an edge reports about a saved listener. */
export type OnEdgeState = "serving" | "failed" | "refused" | "pending" | "unreported";

export interface ListenerOnEdge {
  edge: string;
  name: string;
  state: OnEdgeState;
  /** The state in a sentence, with the edge's reason for a failure. */
  detail: string;
  offline: boolean;
  /**
   * Core's check of the saved listener against the interfaces the edge reports
   * (`EdgeStatusView.listeners[].fit`): what it names that the edge lacks, or why that is not
   * known. Null when there is nothing to say: everything it needs is reported, it needs nothing
   * of the report, or core's check is not of this listener as saved.
   */
  fit: FitLine | null;
}

/** The worst of a check's lines: broken, then partly covered, then not fully known. */
function checkState(lines: CheckLine[]): EdgeCheck["state"] {
  for (const tone of ["problem", "partial", "unknown"] as const) if (lines.some((l) => l.tone === tone)) return tone;
  return "ok";
}

/** A saved listener's fit to an edge's interfaces in a sentence: `problem` is known to break it, or part of it. */
export interface FitLine {
  tone: "problem" | "unknown";
  text: string;
}

/**
 * Core's check of a saved listener on an edge (`EdgeStatusView.listeners[].fit`), the same check
 * `POST /listener-checks` makes of a draft. Null when the status has none for the listener as this
 * page holds it: a check of another bind is of a version the page has not read. (A check of other
 * interfaces with the same bind is caught in `fitLine`.)
 */
export function savedFit(listener: ListenerDef, status: EdgeStatusView | undefined): ListenerFit | null {
  const flag = (status?.listeners ?? []).find((f) => f.id === listener.id);
  if (!flag || flag.bind !== listener.bind) return null;
  const fit = (flag as { fit?: unknown }).fit;
  if (fit === null || typeof fit !== "object") return null;
  const f = fit as Partial<ListenerFit>;
  return typeof f.state === "string" && typeof f.inventory === "string" && Array.isArray(f.problems) ? (f as ListenerFit) : null;
}

/**
 * Core's check of a saved listener on an edge in words; `bind_not_permitted` is said as `refused`,
 * not here. A missing name the listener as held here does not name is from a check of another
 * version of it (its interfaces changed, its bind did not): it is not said.
 */
export function fitLine(listener: ListenerDef, fit: ListenerFit | null, online: boolean | null = null): FitLine | null {
  if (!fit) return null;
  const names = listener.interfaces ?? [];
  const absent = fit.problems.filter((p) => p.code === "interface_missing" && names.includes(p.detail)).map((p) => p.detail);
  const gone = fit.problems.filter((p) => p.code === "address_missing").map((p) => p.detail);
  if (absent.length > 0 || gone.length > 0) {
    const them = absent.length === 1 ? "it" : "them";
    // The other networks it names still serve, unless it cannot open at all (an address missing, a refused bind).
    const opens = gone.length === 0 && !fit.problems.some((p) => p.code === "bind_not_permitted");
    const others = absent.length < names.length && opens ? " there, only from the other networks it names." : " there.";
    const lines = [absent.length > 0 && "The edge reports no interface named " + absent.join(", ") + ", so this listener accepts nothing from " + them + others, gone.length > 0 && "None of the edge's interfaces has the address " + gone.join(", ") + ", so it cannot open this listener."];
    return { tone: "problem", text: lines.filter(Boolean).join(" ") };
  }
  // `problem` with nothing missing is a refused bind, said as "Refused"; it can hide an `unknown`,
  // which is not repeated under it.
  if (fit.state !== "unknown") return null;
  const what = inventoryNeeds(listener.bind ?? "", names);
  return what ? { tone: "unknown", text: "Not known whether " + what + " on it: " + whyNotKnown(fit, online) } : null;
}

interface ConditionLike {
  kind?: unknown;
  key?: unknown;
  detail?: unknown;
  since?: unknown;
}

/** The `listener_failed` condition an edge holds for a listener, with its reason. */
export function listenerFailure(status: EdgeStatusView | undefined, listener: string): { reason: string; since: string | null } | null {
  const c = ((status?.conditions ?? []) as ConditionLike[]).find((x) => x.kind === "listener_failed" && x.key === listener);
  if (!c) return null;
  return { reason: typeof c.detail === "string" && c.detail ? c.detail : "the edge gave no reason", since: typeof c.since === "string" ? c.since : null };
}

/**
 * A saved listener on one edge, from what the edge reported. `rollout` is the edge's state for
 * the configuration that holds the listener (features/rollout `configRollout`, with the followed
 * save when there is one): the edge's reports count only for a configuration it applied.
 */
export function listenerOnEdge(listener: ListenerDef, edge: EdgeView, status: EdgeStatusView | undefined, rollout: EdgeRollout | undefined): ListenerOnEdge {
  const id = edge.id ?? "";
  const base = { edge: id, name: edge.name || id, offline: status ? !status.online : false, fit: fitLine(listener, savedFit(listener, status), status?.online ?? null) };
  if (!status) return { ...base, state: "unreported", detail: typeof rollout?.reason === "string" ? rollout.reason : "Its status has not been read." };
  const bind = listener.bind ?? "";
  // Refused by the edge's own configuration: known from its hello, whatever configuration it runs.
  if (bindPermitted(status, bind) === false) {
    const allowed = permittedBinds(status) ?? [];
    return {
      ...base,
      state: "refused",
      detail: `The edge's own configuration does not permit ${bind}${allowed.length > 0 ? ` (it permits only ${allowed.join(", ")})` : ""}, so the edge does not open this listener. Change the listener's address, or permit it in the edge's configuration file (allowed_binds).`,
    };
  }
  const failure = listenerFailure(status, listener.id ?? "");
  if (rollout?.state === "applied") {
    if (failure) {
      return { ...base, state: "failed", detail: `The edge could not open it${failure.since ? ` (since ${formatRelative(failure.since)})` : ""}: ${failure.reason}. It keeps trying.${status.online ? "" : " This is its last report before it went offline."}` };
    }
    if (bindPermitted(status, bind) === null) return { ...base, state: "unreported", detail: "The edge has not reported which addresses it permits." };
    return { ...base, state: "serving", detail: `The edge applied the configuration and reports no problem with this listener${status.online ? "" : "; it is offline now"}.` };
  }
  if (rollout?.state === "pending") {
    return {
      ...base,
      state: "pending",
      detail: status.online ? "Core published the configuration; the edge has not confirmed it yet." : status.last_seen ? `Offline, last seen ${formatRelative(status.last_seen)}: it opens the listener when it reconnects.` : "It has not connected yet: it opens the listener when it does.",
    };
  }
  return { ...base, state: "unreported", detail: typeof rollout?.reason === "string" ? rollout.reason : "The edge has not reported on the configuration that holds this listener." };
}
