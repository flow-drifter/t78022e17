/** `?step=` (`components/patterns/steps.tsx`) as the pages' `validateSearch` reads it; a page takes its first part for one it does not have. */
export function parseStep(v: unknown): string | undefined {
  return typeof v === "string" && /^[a-z-]{1,32}$/.test(v) ? v : undefined;
}
