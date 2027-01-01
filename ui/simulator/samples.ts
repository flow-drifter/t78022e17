// What sample data the demo shows, and what goes wrong in it. Both are chosen under Account (menu.tsx) or in the
// address: `?sample=full&faults=reads`. The choice is kept in the browser.

export const SAMPLES = {
  basic: "Basic",
  full: "Full",
  new: "New installation",
  outage: "Outage",
} as const;
export type Sample = keyof typeof SAMPLES;

export const FAULTS = {
  reads: "Reads fail",
  conflicts: "Saves conflict",
  unreachable: "Core unreachable",
  slow: "Slow answers",
} as const;
export type Fault = keyof typeof FAULTS;

export interface Choice {
  sample: Sample;
  faults: ReadonlySet<Fault>;
  /** When this browser first showed the sample data. What doesn't follow the clock is told from then. */
  startedAt: number;
}

const KEY = "picket.demo";
/** After this long the sample data starts anew, so that what happened "20 minutes ago" isn't days old. */
const KEPT_MS = 6 * 3_600_000;

const isSample = (v: unknown): v is Sample => typeof v === "string" && Object.hasOwn(SAMPLES, v);
const isFault = (v: unknown): v is Fault => typeof v === "string" && Object.hasOwn(FAULTS, v);

function readStored(storage: Storage | undefined): { sample?: unknown; faults?: unknown; startedAt?: unknown } {
  try {
    const stored: unknown = JSON.parse(storage?.getItem(KEY) ?? "null");
    return stored && typeof stored === "object" ? stored : {};
  } catch {
    return {};
  }
}

/** Takes the choice out of the address, so that it isn't made again at each reload. */
export function withoutChoice({ pathname, search, hash }: Pick<Location, "pathname" | "search" | "hash">): string {
  const params = new URLSearchParams(search);
  params.delete("sample");
  params.delete("faults");
  const rest = params.toString();
  return pathname + (rest && `?${rest}`) + hash;
}

/** The choice of the address, else the one kept in the browser. */
export function readChoice(search: string, storage: Storage | undefined, now: number): Choice {
  const stored = readStored(storage);
  const asked = new URLSearchParams(search);
  const sample = [asked.get("sample"), stored.sample].find(isSample) ?? "basic";
  const kept: unknown[] = Array.isArray(stored.faults) ? stored.faults : [];
  const named = asked.get("faults")?.split(",") ?? kept;
  const { startedAt } = stored;
  const recent = typeof startedAt === "number" && startedAt <= now && now - startedAt < KEPT_MS && stored.sample === sample;
  return { sample, faults: new Set(named.filter(isFault)), startedAt: recent ? startedAt : now };
}

export function keepChoice(choice: Choice, storage: Storage | undefined) {
  try {
    storage?.setItem(KEY, JSON.stringify({ ...choice, faults: [...choice.faults] }));
  } catch {
    // Without storage the choice lasts until the page is reloaded.
  }
}
