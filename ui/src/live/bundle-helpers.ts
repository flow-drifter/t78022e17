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
    if (!o || m.feed !== o.feed) return false;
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
  totalMemBytes: number;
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
  let totalMemBytes = 0;
  let coldDiskBytes = 0;
  for (const s of shards) {
    totalMemBytes += s.mem_bytes;
    if (s.part === "cold") {
      coldDiskBytes += s.disk_bytes;
    } else {
      hotMemBytes += s.mem_bytes;
    }
  }
  for (const ip of ipShards) {
    totalMemBytes += ip.mem_bytes;
    hotMemBytes += ip.mem_bytes;
  }
  return {
    hasShards,
    totalMemBytes,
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

function formatRewriteParts(rewrite: Record<string, unknown>): string {
  const parts: string[] = [];
  if (typeof rewrite.rcode === "string" && rewrite.rcode) {
    parts.push(escapeControl(rewrite.rcode));
  }
  if (typeof rewrite.cname === "string" && rewrite.cname) {
    parts.push(`CNAME ${escapeControl(rewrite.cname)}`);
  }
  if (Array.isArray(rewrite.records) && rewrite.records.length > 0) {
    const rendered = rewrite.records
      .map((rec) => {
        if (typeof rec === "string") return escapeControl(rec);
        if (rec && typeof rec === "object") {
          const r = rec as Record<string, unknown>;
          const type = typeof r.type === "string" ? r.type : typeof r.rrtype === "string" ? r.rrtype : "";
          const value = typeof r.value === "string" ? r.value : typeof r.rdata === "string" ? r.rdata : "";
          if (type && value) return `${escapeControl(type)} ${escapeControl(value)}`;
          if (value) return escapeControl(value);
        }
        return "";
      })
      .filter(Boolean);
    if (rendered.length > 0) parts.push(rendered.join(", "));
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
