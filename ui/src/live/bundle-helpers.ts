import type { BundlePurpose, Tier } from "@/api/schema";
import type { BundleDef, BundleDetail, BundleFeed, DryRun, Issue } from "@/api/types";
import { answersWithRecords, outcomeName } from "@/features/check/preview";
import { formatBytes, formatSeconds } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { fmt } from "../../console/routes";

export type BundleTier = Tier;

export const BUNDLE_TIER_OPTIONS: { value: BundleTier; label: string }[] = [
  { value: "hot", label: "Hot (memory)" },
  { value: "auto", label: "Auto (under cap)" },
  { value: "cold", label: "Cold (disk)" },
];

export const BUNDLE_TIER_LABEL: Record<BundleTier, string> = {
  hot: "Hot",
  auto: "Auto",
  cold: "Cold",
};

export function memberTier(member: Pick<BundleFeed, "tier">): BundleTier {
  if (member.tier === "cold" || member.tier === "auto" || member.tier === "hot") return member.tier;
  return "hot";
}

export function sameBundleFeeds(a: readonly BundleFeed[], b: readonly BundleFeed[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((m, idx) => {
    const o = b[idx];
    if (o?.feed !== m.feed) return false;
    if (memberTier(m) !== memberTier(o)) return false;
    const ra = m.rule_types ? [...m.rule_types].toSorted((x, y) => x.localeCompare(y)).join(",") : "";
    const rb = o.rule_types ? [...o.rule_types].toSorted((x, y) => x.localeCompare(y)).join(",") : "";
    return ra === rb;
  });
}

export function bundleChangedFields(base: BundleDef, mine: BundleDef, supportsMemoryCap: boolean, supportsSuricata: boolean): string[] {
  const changed: string[] = [];
  if ((mine.name ?? "").trim() !== (base.name ?? "").trim()) changed.push("name");
  if (supportsMemoryCap && (mine.hot_max_mib ?? null) !== (base.hot_max_mib ?? null)) changed.push("hot_max_mib");
  if (mine.pattern_budget_mib !== base.pattern_budget_mib) changed.push("pattern_budget_mib");
  if (supportsSuricata && Boolean(mine.suricata_rules) !== Boolean(base.suricata_rules)) changed.push("suricata_rules");
  if (!sameBundleFeeds(mine.feeds ?? [], base.feeds ?? [])) changed.push("feeds");
  return changed;
}

/**
 * Merges only the fields the operator changed from `base` onto `current`, preserving unrelated
 * changes made elsewhere when the operator chooses "Save mine over it" (`#1323`).
 */
export function mergeBundleEdits(
  base: BundleDef,
  mine: BundleDef,
  current: BundleDef,
  supportsMemoryCap: boolean,
  supportsSuricata: boolean,
): BundleDef {
  const next: BundleDef = { ...current };
  if (mine.pattern_budget_mib !== base.pattern_budget_mib) next.pattern_budget_mib = mine.pattern_budget_mib;
  if ((mine.name ?? "").trim() !== (base.name ?? "").trim()) {
    next.name = mine.name;
  }
  if (supportsMemoryCap && (mine.hot_max_mib ?? null) !== (base.hot_max_mib ?? null)) {
    next.hot_max_mib = mine.hot_max_mib;
  }
  if (supportsSuricata && Boolean(mine.suricata_rules) !== Boolean(base.suricata_rules)) {
    next.suricata_rules = mine.suricata_rules;
  }
  if (!sameBundleFeeds(mine.feeds ?? [], base.feeds ?? [])) {
    next.feeds = mine.feeds;
  }
  return next;
}

export function findBundleConflictFields(
  base: BundleDef,
  mine: BundleDef,
  current: BundleDef,
  supportsMemoryCap: boolean,
  supportsSuricata: boolean,
): string[] {
  const mineChanged = new Set(bundleChangedFields(base, mine, supportsMemoryCap, supportsSuricata));
  const theirsChanged = new Set(bundleChangedFields(base, current, supportsMemoryCap, supportsSuricata));
  return [...mineChanged].filter((field) => theirsChanged.has(field));
}

export interface BundleStorageMetrics {
  hasShards: boolean;
  /** What an edge holds for the published version, as Core counts it; null when there is none. */
  totalMemBytes: number | null;
  hotMemBytes: number;
  coldDiskBytes: number;
  hotKeys: number;
  coldKeys: number;
}

export function computeBundleStorage(detail: BundleDetail | undefined): BundleStorageMetrics | null {
  if (!detail) return null;
  const shards = Array.isArray(detail.shards) ? detail.shards : [];
  const ipShards = Array.isArray(detail.ip_shards) ? detail.ip_shards : [];
  const hasShards = shards.length > 0 || ipShards.length > 0;
  let hotMemBytes = 0;
  let coldDiskBytes = 0;
  for (const s of shards) {
    if (s.part === "cold") {
      coldDiskBytes += s.disk_bytes;
    } else {
      hotMemBytes += s.mem_bytes;
    }
  }
  for (const ip of ipShards) {
    hotMemBytes += ip.mem_bytes;
  }
  const { edge_mem_bytes } = (detail.stats ?? {}) as { edge_mem_bytes?: number };
  return {
    hasShards,
    totalMemBytes: detail.head ? (edge_mem_bytes ?? null) : null,
    hotMemBytes,
    coldDiskBytes,
    hotKeys: detail.compiled_totals.hot_keys,
    coldKeys: detail.compiled_totals.cold_keys,
  };
}

export function formatDryRunSummary(dryRun: DryRun): { tone: "blue" | "green" | "red"; title: string; body: string } {
  if (dryRun.status === "running") {
    return {
      tone: "blue",
      title: "Tiering dry run in progress",
      body: "Replaying recent query logs to estimate how many blocks would come from cold storage under the proposed split.",
    };
  }
  if (dryRun.status === "failed") {
    return {
      tone: "red",
      title: "Tiering dry run failed",
      body: dryRun.error ? escapeControl(dryRun.error) : "Core could not finish the proposed tiering dry run.",
    };
  }
  const blocks = dryRun.blocks ?? 0;
  const cold = dryRun.cold_blocks ?? 0;
  const share = blocks > 0 ? ` (${Math.round((cold / blocks) * 100)}%)` : "";
  return {
    tone: "green",
    title: "Tiering dry run complete",
    body: `${fmt(cold)} of ${fmt(blocks)} recent blocked queries${share} would have been served from cold storage under the proposed split.`,
  };
}

export interface BundleCheckDisplay {
  label: string;
  tone: string;
  detail?: string;
}

const DNS_RCODE_NAMES: Record<number, string> = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
};

const DNS_RRTYPE_NAMES: Record<number, string> = {
  1: "A",
  5: "CNAME",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  64: "SVCB",
  65: "HTTPS",
};

function formatDnsRcode(raw: unknown): string {
  if (typeof raw === "number" && Number.isInteger(raw)) {
    return DNS_RCODE_NAMES[raw] ?? `RCODE ${raw}`;
  }
  if (typeof raw === "string" && raw) return escapeControl(raw);
  return "";
}

function scalarText(raw: unknown): string {
  if (typeof raw === "number" && Number.isFinite(raw)) return String(raw);
  if (typeof raw === "string") return escapeControl(raw);
  return "";
}

function formatRewriteValue(val: unknown): string {
  if (typeof val === "string") return escapeControl(val);
  if (!val || typeof val !== "object" || Array.isArray(val)) return "";
  const v = val as Record<string, unknown>;
  if (typeof v.ip === "string") return escapeControl(v.ip);
  if (typeof v.text === "string") return escapeControl(v.text);
  if (typeof v.ptr === "string") return escapeControl(v.ptr);
  if (v.mx && typeof v.mx === "object") {
    const mx = v.mx as { preference?: unknown; exchange?: unknown };
    return [scalarText(mx.preference), scalarText(mx.exchange)].filter(Boolean).join(" ");
  }
  if (v.srv && typeof v.srv === "object") {
    const srv = v.srv as { priority?: unknown; weight?: unknown; port?: unknown; target?: unknown };
    return [
      scalarText(srv.priority),
      scalarText(srv.weight),
      scalarText(srv.port),
      scalarText(srv.target),
    ]
      .filter(Boolean)
      .join(" ");
  }
  if (v.svcb && typeof v.svcb === "object") {
    const svcb = v.svcb as { priority?: unknown; target?: unknown; params?: unknown };
    const params = Array.isArray(svcb.params)
      ? svcb.params
          .filter((p): p is [string, string] => Array.isArray(p) && typeof p[0] === "string" && typeof p[1] === "string")
          .map(([k, pv]) => `${escapeControl(k)}=${escapeControl(pv)}`)
          .join(" ")
      : "";
    return [scalarText(svcb.priority), scalarText(svcb.target), params].filter(Boolean).join(" ");
  }
  return "";
}

function formatRewriteRecord(rec: unknown): string {
  // Core serializes RewriteAnswer::Records(Vec<(u16, RewriteValue)>) as [rrtype, RewriteValue].
  if (Array.isArray(rec) && rec.length >= 2) {
    const rrtypeNum = typeof rec[0] === "number" ? rec[0] : undefined;
    const typeName = rrtypeNum !== undefined ? (DNS_RRTYPE_NAMES[rrtypeNum] ?? `TYPE${rrtypeNum}`) : "";
    const text = formatRewriteValue(rec[1]);
    if (typeName && text) return `${typeName} ${text}`;
    return text || typeName;
  }
  if (typeof rec === "string") return escapeControl(rec);
  return "";
}

function formatRewriteParts(rewrite: Record<string, unknown>): string {
  const parts: string[] = [];
  const rcode = formatDnsRcode(rewrite.rcode);
  if (rcode) parts.push(rcode);
  if (typeof rewrite.cname === "string" && rewrite.cname) {
    parts.push(`CNAME ${escapeControl(rewrite.cname)}`);
  }
  if (Array.isArray(rewrite.records)) {
    if (rewrite.records.length > 0) {
      const rendered = rewrite.records.map(formatRewriteRecord).filter(Boolean);
      if (rendered.length > 0) parts.push(rendered.join(", "));
    } else if (parts.length === 0) {
      parts.push("NOERROR (NODATA)");
    }
  }
  return parts.join(" · ");
}

function formatHostMapping(hostMapping: unknown): string {
  if (!Array.isArray(hostMapping)) return "";
  return hostMapping
    .filter((v): v is string => typeof v === "string" && v.length > 0)
    .map(escapeControl)
    .join(", ");
}

/**
 * Classifies `GET /bundles/{id}/explain` outcomes (`#1324`), distinguishing neutral reference
 * membership from enforcement and reusing `answersWithRecords` so refusals/empty rewrites are
 * labeled "Refused" rather than "Rewritten".
 */
export function classifyBundleCheck(outcome: unknown, purpose: BundlePurpose = "block"): BundleCheckDisplay {
  const kind = outcomeName(outcome);
  if (purpose === "reference") {
    if (kind === "block" || kind === "rewrite" || kind === "host_mapping") {
      return { label: "Match", tone: "blue" };
    }
    if (kind === "exception") {
      return { label: "Exception (excluded)", tone: "gray" };
    }
    return { label: "No match", tone: "gray" };
  }

  if (kind === "rewrite" && outcome && typeof outcome === "object" && "rewrite" in outcome) {
    const rewrite = (outcome as { rewrite?: Record<string, unknown> }).rewrite ?? {};
    const detail = formatRewriteParts(rewrite);
    if (answersWithRecords(outcome)) {
      return { label: "Rewritten", tone: "amber", detail: detail || undefined };
    }
    return { label: "Refused", tone: "red", detail: detail || "Empty DNS answer" };
  }

  if (kind === "host_mapping" && outcome && typeof outcome === "object" && "host_mapping" in outcome) {
    const addrs = formatHostMapping((outcome as { host_mapping?: unknown }).host_mapping);
    return { label: "Host mapping", tone: "amber", detail: addrs || undefined };
  }

  switch (kind) {
    case "block":
      return { label: "Blocked", tone: "red" };
    case "allow":
      return { label: "Allowed", tone: "green" };
    case "exception":
      return { label: "Exception (passed over)", tone: "blue" };
    case "in_scope":
      return { label: "In scope", tone: "green" };
    default:
      return { label: "No match", tone: "gray" };
  }
}

export function purposeHasEdgeVersions(purpose: BundlePurpose | undefined): boolean {
  return purpose !== "reference" && purpose !== "ids";
}

export function formatBundleVersionLabel(
  purpose: BundlePurpose | undefined,
  head: string | null | undefined,
): string {
  if (!purposeHasEdgeVersions(purpose)) {
    return purpose === "reference" ? "Not published (reference bundle)" : "Not published (IDS bundle)";
  }
  return head ? escapeControl(head.slice(0, 16)) : "Not published yet";
}

export function formatVersionStats(stats: unknown): string | null {
  if (!stats || typeof stats !== "object" || Array.isArray(stats)) return null;
  const obj = stats as Record<string, unknown>;
  const parts: string[] = [];
  const added = typeof obj.keys_added === "number" && Number.isFinite(obj.keys_added) ? obj.keys_added : null;
  const deleted = typeof obj.keys_deleted === "number" && Number.isFinite(obj.keys_deleted) ? obj.keys_deleted : null;
  const durationMs = typeof obj.duration_ms === "number" && Number.isFinite(obj.duration_ms) ? obj.duration_ms : null;
  if (added !== null || deleted !== null) {
    parts.push(`+${fmt(added ?? 0)} / −${fmt(deleted ?? 0)} keys`);
  }
  if (durationMs !== null) {
    parts.push(formatSeconds(durationMs / 1000));
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function formatStorageLine(metrics: BundleStorageMetrics): string {
  const parts: string[] = [];
  parts.push(`${fmt(metrics.hotKeys)} hot`);
  if (metrics.hasShards) {
    parts[0] = `${fmt(metrics.hotKeys)} hot (${formatBytes(metrics.hotMemBytes)} RAM)`;
  }
  if (metrics.coldKeys > 0 || metrics.coldDiskBytes > 0) {
    parts.push(
      metrics.coldDiskBytes > 0
        ? `${fmt(metrics.coldKeys)} cold (${formatBytes(metrics.coldDiskBytes)} disk)`
        : `${fmt(metrics.coldKeys)} cold`,
    );
  } else {
    parts.push("0 cold");
  }
  // Cold shards' filters, overlays of recent changes, patterns and conditions.
  const otherMemBytes = (metrics.totalMemBytes ?? 0) - metrics.hotMemBytes;
  if (otherMemBytes > 0) parts.push(`${formatBytes(otherMemBytes)} other RAM`);
  return parts.join(" · ");
}

/**
 * Ephemeral in-memory carrier for Core `Outcome.warnings` returned on bundle creation so warnings
 * remain visible right after navigating from the Create panel to the newly created bundle inspector.
 */
const createdWarnings = new Map<string, Issue[]>();

export function storeCreatedBundleWarnings(bundleId: string, warnings: readonly Issue[]) {
  if (warnings.length > 0) {
    createdWarnings.set(bundleId, [...warnings]);
  } else {
    createdWarnings.delete(bundleId);
  }
}

export function peekCreatedBundleWarnings(bundleId: string): Issue[] {
  return createdWarnings.get(bundleId) ?? [];
}

export function clearCreatedBundleWarnings(bundleId: string) {
  createdWarnings.delete(bundleId);
}
