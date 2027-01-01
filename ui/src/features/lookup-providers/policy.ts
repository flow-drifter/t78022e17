import type { BundleDef } from "@/api/types";

/** A verdict is kept at most this long (core refuses more). */
export const MAX_TTL_S = 30 * 86400;

/** Why core refuses a bundle in a lookup scope (config/validate.rs `scope_bundles`), or null. */
export function scopeRefusal(b: BundleDef): string | null {
  if (b.purpose === "reference") return "a safety-check bundle cannot limit a lookup";
  if (b.purpose === "ignore") return "an ignore bundle cannot limit a lookup";
  if (b.purpose === "ids") return "an IDS bundle cannot limit a lookup";
  const cold = (b.purpose ?? "block") === "block" && (b.feeds ?? []).some((f) => f.tier === "cold" || (f.tier === "auto" && b.hot_max_mib !== null && b.hot_max_mib !== undefined));
  return cold ? "can have a part on disk, which a lookup scope cannot use" : null;
}
