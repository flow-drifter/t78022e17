import type {
  ControllerView,
  EdgeStatusView,
  LookupProviderDef,
  PolicyRow,
  ProfileDef,
  UnifiDeviceView,
  UnifiEdgeStatus,
} from "@/api/types";
import { at } from "@/features/lists/inherit";
import { assignmentReason } from "@/features/unifi/reasons";
import { escapeControl } from "@/lib/text";
import { derFingerprint, pemProblem, rootCertificate } from "@/lib/pem";
import { DIAG_LOG_REASON, EDGE_CONDITION, EDGE_EVENT, SECRETS_UNAVAILABLE_REASON, label, term } from "@/lib/terms";
import { queryTime } from "../../../console/routes";

// What an edge's status says, as the pages word it. Pure, so the wording is tested by itself.

/** A key fingerprint as `picket-edge key` prints it. */
export const KEY_RE = /^SHA256:[A-Za-z0-9+/]{43}=?$/;

/** Canonicalises a `SHA256:…` fingerprint for equality comparisons, matching Core's `normalize_key`. */
export function normalizeEdgeKey(key: string): string {
  let trimmed = key.trim();
  while (trimmed.endsWith("=")) {
    trimmed = trimmed.slice(0, -1);
  }
  return trimmed;
}

export type PolicyNatEntry = PolicyRow["nat"][number];

/**
 * Whether a `cleanup_pending` NAT marker can be dismissed via `DELETE unifi/network-policies/cleanup/{marker}`.
 * Matches Core `apps/picket-core/src/unifi/nat.rs::dismiss`: rules still proven owned under the edge's
 * current controller generation are removed automatically by Picket and return `409 still_owned`.
 */
export function isNatCleanupDismissible(policy: Pick<PolicyRow, "generation">, nat: PolicyNatEntry): boolean {
  if (nat.state !== "cleanup_pending" || !nat.marker) return false;
  const code = nat.error?.code;
  if (code === "unproven" || code === "released") return true;
  return !policy.generation || nat.generation !== policy.generation;
}

export interface EdgePolicyDeleteSummary {
  redirected: Array<{
    network: string;
    label: string;
    suspended: string | null;
    familySummary: string;
  }>;
  cleanupEntries: Array<{
    network: string;
    networkLabel: string;
    family: string;
    marker: string | null;
    dismissible: boolean;
    code: string | null;
    detail: string | null;
  }>;
  incompleteNat: Array<{
    network: string;
    networkLabel: string;
    family: string;
    state: string;
    detail: string | null;
  }>;
}

function familyLabel(family: string | undefined): string {
  return (family ?? "ipv4").toUpperCase();
}

const NAT_STATE_LABELS: ReadonlyArray<readonly [string, string]> = [
  ["conflict", "conflict"],
  ["failed", "failed"],
  ["unsupported", "unsupported"],
  ["no_target", "waiting for listener target"],
  ["missing", "redirect missing"],
  ["accepted", "NAT accepted, unverified"],
];

function describeFamilyState(natStates: ReadonlySet<string>, reportedDns: string | undefined): string {
  for (const [state, text] of NAT_STATE_LABELS) {
    if (natStates.has(state)) return text;
  }
  if (natStates.has("verified")) {
    if (reportedDns === "redirect") return "verified";
    if (reportedDns === "redirect_after_sign_in") return "verified after sign-in";
    return reportedDns ? `NAT verified, gateway ${reportedDns}` : "NAT verified, gateway unconfirmed";
  }
  return reportedDns || "unconfirmed";
}

function describePolicyFamilies(policy: PolicyRow): string {
  const reported = new Map<string, NonNullable<NonNullable<PolicyRow["status"]>["families"]>[number]>();
  for (const f of policy.status?.families ?? []) {
    if (f.family) reported.set(f.family, f);
  }
  const natStatesByFamily = new Map<string, Set<string>>();
  for (const n of policy.nat) {
    if (!n.state || n.state === "cleanup_pending") continue;
    const fam = n.family ?? "ipv4";
    const set = natStatesByFamily.get(fam) ?? new Set<string>();
    set.add(n.state);
    natStatesByFamily.set(fam, set);
  }
  const families = new Set<string>([...reported.keys(), ...natStatesByFamily.keys()]);
  if (families.size === 0) {
    if (policy.suspended) return "suspended";
    return policy.status ? "reported" : "unconfirmed";
  }
  const parts = [...families]
    .sort((a, b) => a.localeCompare(b))
    .map((fam) => {
      const natStates = natStatesByFamily.get(fam) ?? new Set<string>();
      const stateText = describeFamilyState(natStates, reported.get(fam)?.dns);
      return `${familyLabel(fam)} ${stateText}`;
    });
  if (policy.suspended) parts.push("suspended");
  return parts.join(", ");
}

/** Summarises redirect intent, effective per-family status, and incomplete NAT/cleanup work before gateway deletion. */
export function summarizeEdgePoliciesForDelete(policies: readonly PolicyRow[]): EdgePolicyDeleteSummary {
  const redirected: EdgePolicyDeleteSummary["redirected"] = [];
  const cleanupEntries: EdgePolicyDeleteSummary["cleanupEntries"] = [];
  const incompleteNat: EdgePolicyDeleteSummary["incompleteNat"] = [];

  for (const p of policies) {
    const networkLabel = p.name || p.network;
    const hasCustomPolicy =
      (p.policy.destination !== undefined && p.policy.destination !== "off");
    if (p.redirect || hasCustomPolicy) {
      redirected.push({
        network: p.network,
        label: networkLabel,
        suspended: p.suspended ?? null,
        familySummary: describePolicyFamilies(p),
      });
    }
    for (const n of p.nat) {
      if (n.state === "cleanup_pending") {
        cleanupEntries.push({
          network: p.network,
          networkLabel,
          family: familyLabel(n.family),
          marker: n.marker ?? null,
          dismissible: isNatCleanupDismissible(p, n),
          code: n.error?.code ?? null,
          detail: n.error?.detail ?? null,
        });
      } else if (n.state && n.state !== "verified") {
        incompleteNat.push({
          network: p.network,
          networkLabel,
          family: familyLabel(n.family),
          state: n.state,
          detail: n.error?.detail || n.error?.code || null,
        });
      }
    }
  }
  return { redirected, cleanupEntries, incompleteNat };
}

/** A condition the edge holds open (`conditions[]`: `{kind, key?, since, detail?}`). */
export interface Condition {
  kind: string;
  key: string | null;
  since: string | null;
  /** The edge's own words about it, when it gave any. */
  detail: string | null;
  /** Whether Core rates it critical. */
  critical: boolean;
}

const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/** A value the edge sent as detail, as text: its words when it is text, else its fields. */
export function detailText(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "string") return v === "" ? null : v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return v.map((x) => detailText(x) ?? "").join(", ") || null;
  const pairs = Object.entries(v as Record<string, unknown>)
    .map(([k, x]) => [k, detailText(x)] as const)
    .filter(([, x]) => x !== null);
  return pairs.length > 0 ? pairs.map(([k, x]) => `${k.replaceAll("_", " ")}: ${x}`).join("; ") : null;
}

/** The open conditions in a status or a status summary, whatever shape the list has. */
export function conditionsOf(raw: unknown): Condition[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((c): Condition | null => {
      const r = (c ?? {}) as Record<string, unknown>;
      const kind = text(r.kind);
      // Why the edge can't use its secrets, in words rather than its code.
      const reason = kind === "secrets_unavailable" ? text((r.detail as { reason?: unknown } | null | undefined)?.reason) : null;
      const detail = reason ? `${term(SECRETS_UNAVAILABLE_REASON, reason).label}. ${term(SECRETS_UNAVAILABLE_REASON, reason).help ?? ""}`.trim() : detailText(r.detail);
      return kind ? { kind, key: text(r.key), since: text(r.since), detail, critical: r.severity === "critical" } : null;
    })
    .filter((c): c is Condition => c !== null);
}

const UNIFI_ASSIGNMENT_KEYS: Record<string, string> = {
  missing: "no assignment issued yet",
  expired: "assignment lease expired",
  unverifiable: "clock unsynchronised; lease cannot be verified",
  clock_ahead: "the gateway's clock is ahead",
};

const UNIFI_NAT_KEYS: Record<string, string> = {
  conflict: "conflicts with an existing rule",
  cleanup_pending: "cleanup pending",
  failed: "controller update failed",
  unverified: "read-back did not match",
  missing: "redirect rule missing",
  unsupported: "unsupported by controller",
  dns_firewall_unknown_field: "unknown setting in a firewall policy",
};

/** The name of a resource that a text about a gateway is about, or its ID. */
export type NameOf = (kind: "bundles" | "lookup-providers" | "proxies" | "upstream-groups", id: string) => string;

/** The conditions whose key is a resource's ID. */
const KEY_OF: ReadonlyMap<string, Parameters<NameOf>[0]> = new Map([
  ["cold_unchecked", "bundles"],
  ["proxy_unreachable", "proxies"],
  ["upstream_down", "upstream-groups"],
]);

function conditionKeyLabel(kind: string, key: string | null, nameOf: NameOf): string | null {
  if (!key) return null;
  const resource = KEY_OF.get(kind);
  if (resource) return nameOf(resource, key);
  if (kind === "unifi_assignment" && Object.hasOwn(UNIFI_ASSIGNMENT_KEYS, key)) {
    return UNIFI_ASSIGNMENT_KEYS[key] ?? key;
  }
  if (kind === "unifi_nat" && Object.hasOwn(UNIFI_NAT_KEYS, key)) {
    return UNIFI_NAT_KEYS[key] ?? key;
  }
  return key;
}

/** A condition as a title and its effect: what it is, on what, and what it means for devices. */
export function conditionWords(c: Condition, nameOf: NameOf): { title: string; effect: string } {
  const t = term(EDGE_CONDITION, c.kind);
  const keyText = conditionKeyLabel(c.kind, c.key, nameOf);
  const title = keyText ? `${t.label}: ${keyText}` : t.label;
  const effect = [t.help, c.detail ? `The edge says: ${c.detail}` : null].filter(Boolean).join(" ");
  return { title, effect: effect || "The edge reports this condition without saying more." };
}

/**
 * Where an edge's diagnostics go (#248), in words: on its SSD, or in the system journal (on UniFi,
 * the gateway's own storage) and why; and lines lost when the journal refused them too.
 */
export function diagLogWords(d: EdgeStatusView["diag_log"]): { tone: "ok" | "neutral" | "attention"; text: string } | null {
  if (!d) return null;
  const lost = d.lost ?? 0;
  let text = diagLogWhere(d);
  if (lost > 0) {
    const lines = lost === 1 ? "line" : "lines";
    text += ` · ${lost} ${lines} lost since it started (the journal refused them too)`;
  }
  return { tone: diagLogTone(d, lost), text };
}

function diagLogWhere(d: NonNullable<EdgeStatusView["diag_log"]>): string {
  if (d.destination === "ssd") return "On its SSD";
  if (!d.reason) return "In the system journal";
  return `In the system journal: ${label(DIAG_LOG_REASON, d.reason)}`;
}

function diagLogTone(d: NonNullable<EdgeStatusView["diag_log"]>, lost: number): "ok" | "neutral" | "attention" {
  if (lost > 0) return "attention";
  if (d.destination === "ssd") return "ok";
  // An edge without an SSD keeps its diagnostics in the journal by design: nothing to attend to.
  if (d.reason === "not_configured") return "neutral";
  return "attention";
}

/** How the reader of connection names is, and what to do when it doesn't work. */
export function nameReaderWords(
  view: NonNullable<EdgeStatusView["name_reader"]>,
  online: boolean,
): { tone: "green" | "amber" | "gray"; word: string; help?: string } {
  if (!online) return { tone: "gray", word: "Unknown, the gateway is offline" };
  if (!view.status) return { tone: "gray", word: "Waiting for the gateway" };
  const reason = view.status.reason;
  if (!reason) return { tone: "green", word: "Working" };
  return { tone: "amber", word: "Not working", help: NAME_READER_REASON[reason] ?? escapeControl(reason) };
}

const NAME_READER_REASON: Record<string, string> = {
  accounting_off: "UniFi doesn't count the packets of connections. Switch on Traffic Identification in UniFi.",
  helper: "The gateway's firewall helper doesn't answer.",
  helper_disabled: "The firewall helper was disabled on the gateway. To enable it, run /data/picket/bin/current/picket-edge-helper enable there as root.",
  not_running: "The reader doesn't run or keeps stopping. After a start this takes a few seconds; if it stays, look at the journal of picket-edge-names.service on the gateway.",
};

/** How an edge is connected, in words: never just a colour. */
export function connectionWords(online: boolean | null | undefined, lastSeen: string | null | undefined): { tone: "ok" | "critical" | "attention"; word: string } {
  if (online) return { tone: "ok", word: "Online" };
  if (!lastSeen) return { tone: "attention", word: "Never connected" };
  return { tone: "critical", word: "Offline" };
}

/** The release core offers the edge, when its status names one. */
export function offeredRelease(s: EdgeStatusView | undefined): string | null {
  return text((s?.release as { version?: unknown } | null | undefined)?.version);
}

export type ReleaseNext = EdgeStatusView["release_state"]["next"];
export type ReleaseRelation = EdgeStatusView["release_state"]["relation"];

/** The release an edge runs against the one core offers it, as the page reads it. */
export interface Release {
  running: string | null;
  offered: string | null;
  coreVersion: string | null;
  relation: ReleaseRelation;
  /** What brings the edge and core back to one release; core decides it, the page does not compare versions. */
  next: ReleaseNext;
}

const NEXT: readonly ReleaseNext[] = ["none", "automatic", "update", "downgrade", "updates_disabled", "blocked"];
const RELATIONS: readonly ReleaseRelation[] = ["same", "edge_older", "edge_newer", "unknown"];

/**
 * An edge's release state as core reports it (`release_state`). Read defensively: a status
 * without it offers no action, since which of two versions is the newer one is core's to say.
 */
export function releaseOf(s: EdgeStatusView | undefined): Release {
  const r = (s as { release_state?: unknown } | undefined)?.release_state as
    | { running?: unknown; offered?: unknown; core_version?: unknown; relation?: unknown; next?: unknown }
    | null
    | undefined;
  const next = NEXT.find((n) => n === r?.next) ?? "none";
  const relation = RELATIONS.find((rel) => rel === r?.relation) ?? "unknown";
  return {
    running: text(r?.running) ?? text(s?.hello?.edge_version),
    offered: text(r?.offered) ?? offeredRelease(s),
    coreVersion: text(r?.core_version),
    relation,
    next,
  };
}

/** What happens to the offered release next, beside its version; null when there is nothing to say. */
export function releaseNextWords(r: Release): string | null {
  switch (r.next) {
    case "automatic":
      return "the gateway installs it automatically";
    case "update":
      return "manual update via CLI or Core API";
    case "downgrade":
      return "older than the running release; requires an explicit Core downgrade request";
    case "updates_disabled":
      return "not installed: updates are turned off in the gateway's own configuration (updates_enabled)";
    case "blocked":
      return "not installed: an update to it failed on this gateway";
    default:
      return null;
  }
}

/** A request of this kind the edge has not confirmed yet. */
export function pendingRequest(s: EdgeStatusView | undefined, kind: string) {
  return s?.requests.find((r) => r.kind === kind && r.pending);
}

const short = (id: unknown) => (typeof id === "string" ? id.slice(0, 16) : "");

function formatTriesSuffix(raw: unknown): string {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return "";
  const unit = raw === 1 ? "try" : "tries";
  return ` after ${raw} ${unit}`;
}

/** What a version event is about: the configuration, a bundle, or a lookup provider's verdicts. */
function versionSubject(d: Record<string, unknown>, nameOf: NameOf): string {
  if (typeof d.bundle === "string") return `bundle ${nameOf("bundles", d.bundle)}`;
  if (typeof d.verdict_set === "string") return `the lookup verdicts of ${nameOf("lookup-providers", d.verdict_set)}`;
  return "the configuration";
}

/** An event's fields with the name of the list or provider it is about. */
function withNames(d: Record<string, unknown>, nameOf: NameOf): Record<string, unknown> {
  const named = { ...d };
  for (const [field, kind] of [["bundle", "bundles"], ["provider", "lookup-providers"], ["verdict_set", "lookup-providers"]] as const) {
    const id = d[field];
    if (typeof id === "string") named[field] = nameOf(kind, id);
  }
  return named;
}

function conditionEvent(d: Record<string, unknown>, nameOf: NameOf): { title: string; text: string } {
  const c = term(EDGE_CONDITION, text(d.kind) ?? "");
  const key = conditionKeyLabel(text(d.kind) ?? "", text(d.key), nameOf);
  const on = key ? ` (${key})` : "";
  const said = detailText(d.detail);
  const saidText = said ? `. The edge said: ${said}` : "";
  return { title: d.change === "cleared" ? "Condition cleared" : "Condition opened", text: `${c.label}${on}${saidText}` };
}

function failedText(d: Record<string, unknown>, nameOf: NameOf): string {
  const step = d.stage ? `, at the step "${detailText(d.stage)}"` : "";
  return `Could not apply ${versionSubject(d, nameOf)}, version ${short(d.head)}${step}: ${detailText(d.reason) ?? "the edge gave no reason"}. Its rollout status shows what it serves now.`;
}

function revertedText(d: Record<string, unknown>, nameOf: NameOf): string {
  const target = short(d.target ?? d.head ?? d.config);
  const subject = target ? `version ${target}` : versionSubject(d, nameOf);
  const reason = detailText(d.reason);
  const reasonSuffix = reason ? `: ${reason}` : "";
  return `Reverted ${subject}${reasonSuffix}.`;
}

function recoveryText(d: Record<string, unknown>): string {
  const target = short(d.target ?? d.claimed_target);
  const targetSuffix = target ? ` (target ${target})` : "";
  const reason = detailText(d.reason) ?? "rollback did not complete";
  const tries = formatTriesSuffix(d.tries);
  return `Could not restore previous rules${targetSuffix}${tries}: ${reason}.`;
}

function updateFailedText(d: Record<string, unknown>): string {
  const what = d.version ? `Version ${detailText(d.version)}` : "The update";
  if (d.stage === "interrupted") {
    return `${what} was interrupted twice and is now blocked. The edge keeps its previous software.`;
  }
  const step = d.stage ? ` at the step "${detailText(d.stage)}"` : "";
  const reason = d.reason ? `: ${detailText(d.reason)}` : "";
  return `${what} failed${step}${reason}. The edge keeps its previous software.`;
}

/** One entry of an edge's history as a sentence. `rest` is what the sentence did not use. */
export function eventWords(kind: string, detail: unknown, nameOf: NameOf): { title: string; text: string | null } {
  const d = detail !== null && typeof detail === "object" && !Array.isArray(detail) ? (detail as Record<string, unknown>) : {};
  const title = term(EDGE_EVENT, kind).label;
  switch (kind) {
    case "condition":
      return conditionEvent(d, nameOf);
    case "activated": {
      const part = d.part && d.part !== "head" ? ` (part ${detailText(d.part)})` : "";
      return { title, text: `Started using ${versionSubject(d, nameOf)}${part}, version ${short(d.head ?? d.config ?? d.bundle)}.` };
    }
    case "activation_failed":
      return { title, text: failedText(d, nameOf) };
    case "activation_reverted":
      return { title, text: revertedText(d, nameOf) };
    case "recovery_unavailable":
      return { title, text: recoveryText(d) };
    case "update_ok":
      return { title, text: d.version ? `Now running ${detailText(d.version)}.` : null };
    case "update_failed":
      return { title, text: updateFailedText(d) };
    default:
      return { title, text: detailText(detail === d ? withNames(d, nameOf) : detail) };
  }
}

/** The RAM, in MiB, of the lookup providers any profile checks before answering: every edge holds them. */
export function verdictTotal(profiles: ProfileDef[] | undefined, providers: LookupProviderDef[] | undefined): number | null {
  if (!profiles || !providers) return null;
  const ids = new Set<string>();
  for (const p of profiles) for (const a of p.lookup_providers ?? []) if ((a.timing ?? "before_answer") === "before_answer" && a.provider) ids.add(a.provider);
  let total = 0;
  for (const lp of providers) if (ids.has(lp.id ?? "")) total += lp.cache?.max_mib ?? 2;
  return total;
}

/** Shared integer parser/validator for gateway settings (rejects blank, whitespace, floats, scientific notation, and out-of-range values). */
export function validateEdgeIntField(
  raw: string,
  opts: Readonly<{ label: string; min: number; max: number; allowEmptyNull?: boolean; resetHint?: boolean }>,
): { ok: true; value: number | null } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed === "") {
    if (opts.allowEmptyNull) return { ok: true, value: null };
    const suffix = opts.resetHint ? ", or use Reset to inherit the default" : "";
    return {
      ok: false,
      error: `${opts.label} must be a whole number from ${opts.min} to ${opts.max}${suffix}.`,
    };
  }
  if (!/^-?\d+$/.test(trimmed)) {
    return {
      ok: false,
      error: `${opts.label} must be a whole number from ${opts.min} to ${opts.max}.`,
    };
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < opts.min || parsed > opts.max) {
    return {
      ok: false,
      error: `${opts.label} must be a whole number from ${opts.min} to ${opts.max}.`,
    };
  }
  return { ok: true, value: parsed };
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Reads a dotted path (`cache.size_mib`) from a nested settings object; returns `{ present, value }`. */
export function readEdgePath(obj: unknown, path: string): { present: boolean; value: unknown } {
  const value = at(obj, path);
  return { present: value !== undefined, value };
}

/** Removes a dotted path from a mutable settings object and prunes any parent objects left empty. */
export function deleteEdgePath(root: Record<string, unknown>, path: string): void {
  const parts = path.split(".");
  const leaf = parts.at(-1);
  if (!leaf) return;
  const trail: Array<{ obj: Record<string, unknown>; key: string }> = [];
  let cur: Record<string, unknown> = root;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const seg = parts[i];
    if (!seg) continue;
    const next = cur[seg];
    if (!isObjectRecord(next)) return;
    const cloned = { ...next };
    cur[seg] = cloned;
    trail.push({ obj: cur, key: seg });
    cur = cloned;
  }
  Reflect.deleteProperty(cur, leaf);
  for (let i = trail.length - 1; i >= 0; i -= 1) {
    const entry = trail[i];
    if (!entry) continue;
    const child = entry.obj[entry.key];
    if (isObjectRecord(child) && Object.keys(child).length === 0) {
      Reflect.deleteProperty(entry.obj, entry.key);
    }
  }
}

const PIN_HEX_RE = /^[0-9a-f]{64}$/;

/** Normalises a plain SHA-256 hex fingerprint (accepting optional `SHA256:` prefix and `:` separators). */
export function normalizeSha256Pin(raw: string): string | null {
  const stripped = raw
    .trim()
    .replace(/^sha-?256[:=]\s*/i, "")
    .replaceAll(":", "")
    .toLowerCase();
  return PIN_HEX_RE.test(stripped) ? stripped : null;
}

function controllerPemError(problem: string): string {
  if (problem.includes("not a certificate")) {
    return problem.replace("A trust store holds certificates only: never paste a key here.", "Paste a PEM certificate only: never paste a private key here.");
  }
  if (problem.includes("64 KiB")) {
    return "A pasted PEM certificate must be at most 64 KiB.";
  }
  return problem;
}

/**
 * Parses a UniFi controller certificate pin from either a 64-hex SHA-256 fingerprint or a single PEM certificate.
 * Never returns raw PEM text as a pin; rejects multi-certificate bundles, private keys, and undecodable certificates.
 */
export async function resolveControllerPin(
  raw: string,
): Promise<{ ok: true; pin: string | null; derivedFromPem: boolean } | { ok: false; error: string }> {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, pin: null, derivedFromPem: false };

  if (trimmed.includes("-----BEGIN")) {
    const problem = pemProblem(trimmed, false);
    if (problem) return { ok: false, error: controllerPemError(problem) };
    const cert = rootCertificate(trimmed);
    if ("why" in cert) {
      const reason = cert.why.replace(/^the answer /, "the pasted PEM ");
      return {
        ok: false,
        error: `Paste a single PEM certificate: ${reason}.`,
      };
    }
    if (cert.der[0] !== 0x30) {
      return { ok: false, error: "The pasted PEM block is not a valid DER-encoded X.509 certificate." };
    }
    const fp = await derFingerprint(cert.der);
    if (!fp) {
      return {
        ok: false,
        error: "Could not compute the certificate SHA-256 fingerprint in this browser context. Enter the 64-character hex pin directly.",
      };
    }
    const pin = fp.slice("SHA256:".length).toLowerCase();
    return { ok: true, pin, derivedFromPem: true };
  }

  const hex = normalizeSha256Pin(trimmed);
  if (!hex) {
    return {
      ok: false,
      error: "Enter a 64-character hexadecimal SHA-256 fingerprint or paste a single PEM certificate.",
    };
  }
  return { ok: true, pin: hex, derivedFromPem: false };
}

/**
 * Matches Core `apps/picket-core/src/unifi/store.rs::same_controller`: changing the console URL,
 * API key secret, trust store, or leaf certificate pin starts a new controller generation.
 */
export function isControllerGenerationChange(
  next: Readonly<{ url: string; api_key_secret: string; trust_store: string | null; pin_sha256: string | null }>,
  current: Readonly<Pick<ControllerView, "url" | "api_key_secret" | "trust_store" | "pin_sha256">>,
): boolean {
  return next.url.trim() !== current.url || isControllerTrustChange(next, current);
}

/** Another key or trust is always another controller; with only another address, Core first looks who answers there. */
export function isControllerTrustChange(
  next: Readonly<{ api_key_secret: string; trust_store?: string | null; pin_sha256?: string | null }>,
  current: Readonly<Pick<ControllerView, "api_key_secret" | "trust_store" | "pin_sha256">>,
): boolean {
  return (
    next.api_key_secret.trim() !== current.api_key_secret ||
    (next.trust_store || null) !== (current.trust_store ?? null) ||
    (next.pin_sha256?.toLowerCase() || null) !== (current.pin_sha256?.toLowerCase() ?? null)
  );
}

type UnifiCapabilities = NonNullable<UnifiEdgeStatus["last_complete_read"]>["capabilities"];

const CAPABILITY_LABELS: ReadonlyArray<readonly [keyof UnifiCapabilities, string]> = [
  ["adoption", "device adoption status"],
  ["groups", "client groups"],
  ["tags", "device tags"],
  ["nat", "NAT rules"],
  ["port_history", "port history"],
];

/** Lists only capabilities explicitly reported unavailable on the last complete read. */
export function unavailableCapabilities(caps: UnifiCapabilities | null | undefined): string[] {
  if (!caps) return [];
  const missing: string[] = [];
  for (const [key, labelText] of CAPABILITY_LABELS) {
    if (caps[key] === false) missing.push(labelText);
  }
  return missing;
}

export type AdoptionState = "adopted" | "pending" | "unknown";
export type ProtectionStatusTone = "green" | "amber" | "red" | "gray";

export interface DeviceProtectionSummary {
  adoptionState: AdoptionState;
  adoptionLabel: string;
  adoptionTone: "green" | "amber";
  statusLabel: string;
  statusTone: ProtectionStatusTone;
  isActiveOnGateway: boolean;
  ordinaryLabel: string;
  ordinarySource: string | null;
  namedLabels: string[];
  namedRefusal: string | null;
  warnings: Array<{ title: string; detail: string }>;
}

/** Resolves profile IDs into readable profile names when available. */
export function profileDisplayName(profileId: string, profiles: readonly ProfileDef[]): string {
  return profiles.find((p) => p.id === profileId)?.name || profileId;
}

export function summarizeAdoption(adoption: UnifiDeviceView["adoption"]): {
  adoptionState: AdoptionState;
  adoptionLabel: string;
  adoptionTone: "green" | "amber";
} {
  if (adoption === "adopted") {
    return { adoptionState: "adopted", adoptionLabel: "Adopted", adoptionTone: "green" };
  }
  if (adoption === "pending") {
    return { adoptionState: "pending", adoptionLabel: "Pending adoption", adoptionTone: "amber" };
  }
  return { adoptionState: "unknown", adoptionLabel: "Adoption unverified", adoptionTone: "amber" };
}

function formatHeldWarning(
  held: NonNullable<UnifiEdgeStatus["waiting"]>,
  profiles: readonly ProfileDef[],
): { title: string; detail: string } {
  const heldProfiles = held.profiles.map((id) => profileDisplayName(id, profiles));
  const profileSuffix = heldProfiles.length > 0 ? ` Affected profiles: ${heldProfiles.join(", ")}.` : "";
  const untilText = held.previous_until
    ? ` The gateway keeps its previous assignment until ${queryTime(held.previous_until)}.`
    : " Core is serving the current assignment; DNS for held profiles is refused until the gateway activates the new configuration.";
  return {
    title: "Assignment held back",
    detail: `${held.reason}.${profileSuffix}${untilText}`,
  };
}

function collectEdgeProtectionWarnings(opts: Readonly<{
  edgeUnifi: UnifiEdgeStatus;
  genMismatch: boolean;
  issuedId: string | null;
  appliedMismatch: boolean;
  edgeOnline: boolean | undefined;
  profiles: readonly ProfileDef[];
}>): Array<{ title: string; detail: string }> {
  const { edgeUnifi, genMismatch, issuedId, appliedMismatch, edgeOnline, profiles } = opts;
  const warnings: Array<{ title: string; detail: string }> = [];
  if (genMismatch) {
    warnings.push({
      title: "Controller replaced",
      detail: "This equipment record comes from a previous controller generation. Wait for a fresh complete read.",
    });
  }
  if (edgeUnifi.waiting) {
    warnings.push(formatHeldWarning(edgeUnifi.waiting, profiles));
  }
  const isExpired = edgeUnifi.state === "expired" || edgeUnifi.site.freshness === "expired";
  const isMissing = edgeUnifi.state === "missing" || edgeUnifi.site.freshness === "missing";
  if (isExpired) {
    warnings.push({
      title: "Assignment lease expired",
      detail: "The gateway’s UniFi assignment lease has expired and it refuses DNS until a fresh complete read is applied.",
    });
  } else if (isMissing) {
    warnings.push({
      title: "No active assignment",
      detail: "No verified controller assignment is active on the gateway yet.",
    });
  } else if (edgeUnifi.state === "pending" || appliedMismatch) {
    const offlinePart = edgeOnline === false ? " The gateway is currently offline and will apply it after reconnecting." : "";
    warnings.push({
      title: "Not yet active on gateway",
      detail: `Core issued assignment ${issuedId ?? "pending"}, but the gateway last applied ${edgeUnifi.applied ?? "none"}.${offlinePart}`,
    });
  }
  if (edgeUnifi.site.freshness === "stale") {
    warnings.push({
      title: "Site inventory is stale",
      detail: "The controller has not completed a fresh read within its expected refresh window.",
    });
  }
  if (edgeOnline === false) {
    warnings.push({
      title: "Gateway offline",
      detail: "Showing the last reported assignment status; new assignments and writes will apply after the gateway reconnects.",
    });
  }
  return warnings;
}

function resolveEdgeProtectionStatus(opts: Readonly<{
  edgeUnifi: UnifiEdgeStatus;
  genMismatch: boolean;
  adoptionState: AdoptionState;
  adoptionLabel: string;
  appliedMismatch: boolean;
  edgeOnline: boolean | undefined;
}>): { statusLabel: string; statusTone: ProtectionStatusTone; isActiveOnGateway: boolean } {
  const { edgeUnifi, genMismatch, adoptionState, adoptionLabel, appliedMismatch, edgeOnline } = opts;
  if (edgeUnifi.state === "expired" || edgeUnifi.site.freshness === "expired") {
    return { statusLabel: "Expired", statusTone: "red", isActiveOnGateway: false };
  }
  if (genMismatch) return { statusLabel: "Inventory outdated", statusTone: "amber", isActiveOnGateway: false };
  if (adoptionState !== "adopted") return { statusLabel: adoptionLabel, statusTone: "amber", isActiveOnGateway: false };
  if (edgeUnifi.waiting) return { statusLabel: "Held", statusTone: "amber", isActiveOnGateway: false };
  if (edgeUnifi.state === "missing" || edgeUnifi.site.freshness === "missing") {
    return { statusLabel: "No assignment", statusTone: "amber", isActiveOnGateway: false };
  }
  if (edgeUnifi.state === "pending" || appliedMismatch) {
    return { statusLabel: "Pending activation", statusTone: "amber", isActiveOnGateway: false };
  }
  if (edgeOnline === false) {
    return { statusLabel: "Offline (last active)", statusTone: "gray", isActiveOnGateway: false };
  }
  if (edgeUnifi.site.freshness === "stale") {
    return { statusLabel: "Stale", statusTone: "amber", isActiveOnGateway: true };
  }
  return { statusLabel: "Active on gateway", statusTone: "green", isActiveOnGateway: true };
}

/**
 * Separates equipment adoption and connectivity from issued assignment and active gateway enforcement,
 * using Core's `UnifiEdgeStatus` to explain held, pending, stale, expired, mismatched, offline, or
 * unavailable protection states.
 */
export function summarizeDeviceProtection(opts: Readonly<{
  device: UnifiDeviceView;
  edgeUnifi?: UnifiEdgeStatus;
  edgeOnline?: boolean;
  statusLoading?: boolean;
  statusError?: unknown;
  profiles: readonly ProfileDef[];
}>): DeviceProtectionSummary {
  const { device, edgeUnifi, edgeOnline, statusLoading, statusError, profiles } = opts;
  const { adoptionState, adoptionLabel, adoptionTone } = summarizeAdoption(device.adoption);

  const eff = device.effective.find((e) => e.edge === device.edge) ?? device.effective[0];
  let ordinaryLabel = "Unassigned";
  let ordinarySource: string | null = null;
  if (eff?.ordinary.profile) {
    ordinaryLabel = profileDisplayName(eff.ordinary.profile, profiles);
    ordinarySource = eff.ordinary.selected ? assignmentReason(eff.ordinary.selected) : null;
  } else if (eff?.ordinary.refusal) {
    ordinaryLabel = assignmentReason(eff.ordinary.refusal);
  }

  const namedLabels = (eff?.named.profiles ?? []).map((id) => profileDisplayName(id, profiles));
  const namedRefusal = eff?.named.refusal ? assignmentReason(eff.named.refusal) : null;
  const warnings: Array<{ title: string; detail: string }> = [];

  if (adoptionState === "pending") {
    warnings.push({
      title: "Pending adoption",
      detail: "Picket refuses DNS for this equipment until UniFi confirms adoption, even if the device appears online.",
    });
  } else if (adoptionState === "unknown") {
    warnings.push({
      title: "Adoption unverified",
      detail: "UniFi did not confirm this equipment’s adoption state, so Picket refuses DNS until adoption is verified.",
    });
  }

  let statusLabel: string;
  let statusTone: ProtectionStatusTone;
  let isActiveOnGateway = false;

  if (edgeUnifi) {
    const genMismatch = edgeUnifi.controller.generation !== device.generation;
    const issuedId = eff?.assignment || edgeUnifi.assignment || null;
    const appliedMismatch = Boolean(issuedId && edgeUnifi.applied !== issuedId);
    warnings.push(
      ...collectEdgeProtectionWarnings({ edgeUnifi, genMismatch, issuedId, appliedMismatch, edgeOnline, profiles }),
    );
    ({ statusLabel, statusTone, isActiveOnGateway } = resolveEdgeProtectionStatus({
      edgeUnifi,
      genMismatch,
      adoptionState,
      adoptionLabel,
      appliedMismatch,
      edgeOnline,
    }));
  } else if (statusLoading) {
    statusLabel = "Checking assignment";
    statusTone = "gray";
  } else if (statusError) {
    statusLabel = "Status unavailable";
    statusTone = "amber";
    warnings.push({
      title: "Assignment status unavailable",
      detail: "Could not load gateway assignment status; showing issued controller inventory only.",
    });
  } else {
    statusLabel = "Unverified";
    statusTone = "amber";
    warnings.push({
      title: "No controller status",
      detail: "Gateway controller status is unavailable; cannot confirm whether this assignment is active.",
    });
  }

  return {
    adoptionState,
    adoptionLabel,
    adoptionTone,
    statusLabel,
    statusTone,
    isActiveOnGateway,
    ordinaryLabel,
    ordinarySource,
    namedLabels,
    namedRefusal,
    warnings,
  };
}
