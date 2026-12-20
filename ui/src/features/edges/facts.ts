import type { EdgeStatusView, LookupProviderDef, PolicyRow, ProfileDef } from "@/api/types";
import { DIAG_LOG_REASON, EDGE_CONDITION, EDGE_EVENT, SECRETS_UNAVAILABLE_REASON, label, term } from "@/lib/terms";

// What an edge's status says, as the pages word it. Pure, so the wording is tested by itself.

/** A key fingerprint as `picket-edge key` prints it. */
export const KEY_RE = /^SHA256:[A-Za-z0-9+/]{43}=?$/;

/** Canonicalises a `SHA256:…` fingerprint for equality comparisons, matching Core's `normalize_key`. */
export function normalizeEdgeKey(key: string): string {
  return key.trim().replace(/=+$/, "");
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

function describePolicyFamilies(policy: PolicyRow): string {
  const parts: string[] = [];
  const reported = new Map<string, NonNullable<NonNullable<PolicyRow["status"]>["families"]>[number]>();
  for (const f of policy.status?.families ?? []) {
    if (f.family) reported.set(f.family, f);
  }
  const natByFamily = new Map<string, PolicyNatEntry[]>();
  for (const n of policy.nat) {
    if (n.state === "cleanup_pending") continue;
    const fam = n.family ?? "ipv4";
    const list = natByFamily.get(fam) ?? [];
    list.push(n);
    natByFamily.set(fam, list);
  }
  const families = new Set<string>([...reported.keys(), ...natByFamily.keys()]);
  if (families.size === 0) {
    if (policy.suspended) return "suspended";
    return policy.status ? "reported" : "unconfirmed";
  }
  for (const fam of [...families].sort((a, b) => a.localeCompare(b))) {
    const natList = natByFamily.get(fam) ?? [];
    const natStates = natList.map((n) => n.state);
    const rep = reported.get(fam);
    let stateText: string;
    if (natStates.includes("conflict")) stateText = "conflict";
    else if (natStates.includes("failed")) stateText = "failed";
    else if (natStates.includes("unsupported")) stateText = "unsupported";
    else if (natStates.includes("no_target")) stateText = "waiting for listener target";
    else if (natStates.includes("missing")) stateText = "redirect missing";
    else if (natStates.includes("accepted")) stateText = "NAT accepted, unverified";
    else if (natStates.includes("verified") && rep?.dns === "redirect") stateText = "verified";
    else if (natStates.includes("verified") && rep?.dns) stateText = `NAT verified, gateway ${rep.dns}`;
    else if (natStates.includes("verified")) stateText = "NAT verified, gateway unconfirmed";
    else if (rep?.dns) stateText = rep.dns;
    else stateText = "unconfirmed";
    parts.push(`${familyLabel(fam)} ${stateText}`);
  }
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
      (p.policy.ipv6 !== undefined && p.policy.ipv6 !== "reject") ||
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
      return kind ? { kind, key: text(r.key), since: text(r.since), detail } : null;
    })
    .filter((c): c is Condition => c !== null);
}

/** A condition as a title and its effect: what it is, on what, and what it means for devices. */
export function conditionWords(c: Condition): { title: string; effect: string } {
  const t = term(EDGE_CONDITION, c.kind);
  const title = c.key ? `${t.label}: ${c.key}` : t.label;
  const effect = [t.help, c.detail ? `The edge says: ${c.detail}` : null].filter(Boolean).join(" ");
  return { title, effect: effect || "The edge reports this condition without saying more." };
}

/** Conditions that stop part of the edge's work rather than degrade it. */
const CRITICAL = new Set(["upstream_down", "listener_failed", "redirect_missing", "helper_disabled", "fw_catch_all", "fw_layout_unknown"]);
export const conditionTone = (kind: string): "critical" | "attention" => (CRITICAL.has(kind) ? "critical" : "attention");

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

/** The release an edge runs against the one core offers it, as the page reads it. */
export interface Release {
  running: string | null;
  offered: string | null;
  /** What brings the edge and core back to one release (#184); core decides it, the page does not compare versions. */
  next: ReleaseNext;
}

const NEXT: readonly ReleaseNext[] = ["none", "automatic", "update", "downgrade", "updates_disabled"];

/**
 * An edge's release state as core reports it (`release_state`). Read defensively: a status
 * without it offers no action, since which of two versions is the newer one is core's to say.
 */
export function releaseOf(s: EdgeStatusView | undefined): Release {
  const r = (s as { release_state?: unknown } | undefined)?.release_state as { running?: unknown; offered?: unknown; next?: unknown } | null | undefined;
  const next = NEXT.find((n) => n === r?.next) ?? "none";
  return { running: text(r?.running) ?? text(s?.hello?.edge_version), offered: text(r?.offered) ?? offeredRelease(s), next };
}

/** What happens to the offered release next, beside its version; null when there is nothing to say. */
export function releaseNextWords(r: Release): string | null {
  switch (r.next) {
    case "automatic":
      return "the edge installs it by itself";
    case "update":
      return "waits for Install update";
    case "downgrade":
      return "older than the release the edge runs; core never downgrades an edge by itself";
    case "updates_disabled":
      return "not installed: updates are turned off in the edge's own configuration file (updates_enabled), so a release changes only on the device";
    default:
      return null;
  }
}

/** A request of this kind the edge has not confirmed yet. */
export function pendingRequest(s: EdgeStatusView | undefined, kind: string) {
  return s?.requests.find((r) => r.kind === kind && r.pending);
}

const short = (id: unknown) => (typeof id === "string" ? id.slice(0, 16) : "");

/** What a version event is about: the configuration, a bundle, or a lookup provider's verdicts. */
function versionSubject(d: Record<string, unknown>): string {
  if (typeof d.bundle === "string") return `bundle ${d.bundle}`;
  if (typeof d.verdict_set === "string") return `the lookup verdicts of ${d.verdict_set}`;
  return "the configuration";
}

/** One entry of an edge's history as a sentence. `rest` is what the sentence did not use. */
export function eventWords(kind: string, detail: unknown): { title: string; text: string | null } {
  const d = detail !== null && typeof detail === "object" && !Array.isArray(detail) ? (detail as Record<string, unknown>) : {};
  const title = term(EDGE_EVENT, kind).label;
  switch (kind) {
    case "condition": {
      const c = term(EDGE_CONDITION, text(d.kind) ?? "");
      const on = text(d.key) ? ` (${d.key as string})` : "";
      const said = detailText(d.detail);
      const saidText = said ? `. The edge said: ${said}` : "";
      return { title: d.change === "cleared" ? "Condition cleared" : "Condition opened", text: `${c.label}${on}${saidText}` };
    }
    case "activated": {
      const part = d.part && d.part !== "head" ? ` (part ${detailText(d.part)})` : "";
      return { title, text: `Started using ${versionSubject(d)}${part}, version ${short(d.head ?? d.config ?? d.bundle)}.` };
    }
    case "activation_failed": {
      const step = d.stage ? `, at the step "${detailText(d.stage)}"` : "";
      return { title, text: `Could not apply ${versionSubject(d)}, version ${short(d.head)}${step}: ${detailText(d.reason) ?? "the edge gave no reason"}. Its rollout status shows what it serves now.` };
    }
    case "update_ok":
      return { title, text: d.version ? `Now running ${detailText(d.version)}.` : null };
    case "update_failed": {
      const what = d.version ? `Version ${detailText(d.version)}` : "The update";
      const step = d.stage ? ` at the step "${detailText(d.stage)}"` : "";
      const reason = d.reason ? `: ${detailText(d.reason)}` : "";
      return { title, text: `${what} failed${step}${reason}. The edge keeps its previous software.` };
    }
    default:
      return { title, text: detailText(detail) };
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
