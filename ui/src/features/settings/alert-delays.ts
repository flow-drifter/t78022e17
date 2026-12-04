// How long a condition must hold before its alert opens (terminology §5.6: a "delay before
// alerting", never a threshold). Core stores a map of alert kind → duration
// (`alerts.delays`) and takes a delay for any kind, but only some kinds read theirs. Which
// ones, and their defaults, are not served yet (API-NEEDS A-9): until then the page offers a
// delay for exactly the kinds whose default core's OpenAPI document states in words, and reads
// the defaults from that sentence. A kind the sentence does not name fires at once and gets no
// control; a delay stored for such a kind is shown, with Remove.
import { componentSchema } from "@/lib/openapi";
import { alertKindLabel } from "@/lib/terms";

const isDigit = (c: string | undefined) => c !== undefined && c >= "0" && c <= "9";
const isWordChar = (c: string | undefined) => c !== undefined && /\w/.test(c);

/**
 * The minutes a clause states: the first number followed by optional white space and the word
 * `min` (`2 min`, `10min`). A scan of each run of digits once, so a clause of many digits costs
 * one pass (a backtracking regex would retry the run from each of its digits).
 */
export function statedMinutes(clause: string): number | null {
  let i = 0;
  while (i < clause.length) {
    if (!isDigit(clause[i])) {
      i += 1;
      continue;
    }
    const start = i;
    while (isDigit(clause[i])) i += 1;
    let j = i;
    while (/\s/.test(clause.charAt(j))) j += 1;
    if (clause.startsWith("min", j) && !isWordChar(clause[j + 3])) return Number(clause.slice(start, i));
  }
  return null;
}

/** The kinds core's document states a default delay for, in its order, with that default in seconds. */
export function statedDelays(description = (componentSchema("AlertsSettings").properties?.delays as { description?: string } | undefined)?.description ?? ""): Map<string, number> {
  const out = new Map<string, number>();
  // "`edge_upstream_down`, `edge_redirect_missing` … 2 min; `edge_helper_unreachable` 1 min; …":
  // each clause, up to its ";", names kinds in backticks and ends in their minutes.
  for (const clause of description.split(";")) {
    const minutes = statedMinutes(clause);
    if (minutes === null) continue;
    for (const m of clause.matchAll(/`([a-z0-9_]+)`/g)) if (m[1]) out.set(m[1], minutes * 60);
  }
  return out;
}

/** What a kind watches, in the words every page uses for the kind (`lib/terms.ts`). */
export function delayLabel(kind: string): string {
  return alertKindLabel(kind);
}

export interface DelayRow {
  kind: string;
  label: string;
  /** Core's default in seconds. */
  defaultS: number;
  /** The delay stored for the kind, as core reads it (`10m`), or undefined when it follows the default. */
  stored: string | undefined;
}

/** The delays the page offers, and the stored ones for kinds it cannot say honour a delay. */
export function delayRows(delays: Record<string, string>): { rows: DelayRow[]; others: { kind: string; stored: string }[] } {
  const stated = statedDelays();
  return {
    rows: [...stated].map(([kind, defaultS]) => ({ kind, label: delayLabel(kind), defaultS, stored: delays[kind] })),
    others: Object.entries(delays)
      .filter(([kind]) => !stated.has(kind))
      .map(([kind, stored]) => ({ kind, stored })),
  };
}
