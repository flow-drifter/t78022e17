/** The filters of the open Queries page: those in the address, and the exact times its history entry keeps. */
export function shownFilters(): URLSearchParams {
  const params = new URLSearchParams(window.location.search);
  const pinned = (window.history.state as { picketWindow?: Record<string, string> } | null)?.picketWindow ?? {};
  for (const [key, value] of Object.entries(pinned)) if (!params.has(key)) params.set(key, value);
  return params;
}
