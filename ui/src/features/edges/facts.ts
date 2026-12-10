import type { EdgeStatusView, EdgeView, LookupProviderDef, ProfileDef } from "@/api/types";
import { DIAG_LOG_REASON, EDGE_CONDITION, EDGE_EVENT, SECRETS_UNAVAILABLE_REASON, label, term } from "@/lib/terms";

// What an edge's status says, as the pages word it. Pure, so the wording is tested by itself.

/** A key fingerprint as `picket-edge key` prints it. */
export const KEY_RE = /^SHA256:[A-Za-z0-9+/]{43}=?$/;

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
  return pairs.length > 0 ? pairs.map(([k, x]) => `${k.replace(/_/g, " ")}: ${x}`).join("; ") : null;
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
      return { title: d.change === "cleared" ? "Condition cleared" : "Condition opened", text: `${c.label}${on}${said ? `. The edge said: ${said}` : ""}` };
    }
    case "activated":
      return { title, text: `Started using ${versionSubject(d)}${d.part && d.part !== "head" ? ` (part ${detailText(d.part)})` : ""}, version ${short(d.head ?? d.config ?? d.bundle)}.` };
    case "activation_failed":
      return { title, text: `Could not apply ${versionSubject(d)}, version ${short(d.head)}${d.stage ? `, at the step "${detailText(d.stage)}"` : ""}: ${detailText(d.reason) ?? "the edge gave no reason"}. Its rollout status shows what it serves now.` };
    case "listener_rejected":
      return { title, text: `The listener ${detailText(d.listener) ?? "?"} on ${detailText(d.bind) ?? "?"}: the edge's own configuration does not permit that address.` };
    case "update_ok":
      return { title, text: d.version ? `Now running ${detailText(d.version)}.` : null };
    case "update_failed":
      return { title, text: `${d.version ? `Version ${detailText(d.version)}` : "The update"} failed${d.stage ? ` at the step "${detailText(d.stage)}"` : ""}${d.reason ? `: ${detailText(d.reason)}` : ""}. The edge keeps its previous software.` };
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

/** The overlay budget an edge uses when none is set: the platform's own (16 MiB on UniFi, 4 on Debian). */
export const overlayDefault = (platform: EdgeView["platform"]): number => (platform === "debian" ? 4 : 16);
