// Resolver race waterfall outcomes.
import { describe, expect, it } from "vitest";
import { resolverRaces, rowOutcome, words, type Span } from "./waterfall-outcomes";
import type { LogDetail } from "@/api/types";

type Trace = NonNullable<LogDetail["trace"]>;

const span = (overrides: Partial<Span> & Pick<Span, "id" | "operation" | "outcome">): Span => ({
  parent: null,
  start_us: 0,
  duration_us: 100,
  source: null,
  role: null,
  cached: null,
  ...overrides,
});

describe("waterfall resolver races and span outcome labels", () => {
  it("detects a primary/hedge race and labels winner and stopped attempts", () => {
    const parent = span({ id: 1, operation: "resolution", outcome: "answer", start_us: 0, duration_us: 500 });
    const primary = span({ id: 2, parent: 1, operation: "upstream_attempt", role: "primary", outcome: "cancelled", start_us: 0, duration_us: 400 });
    const hedge = span({ id: 3, parent: 1, operation: "upstream_attempt", role: "hedge", outcome: "answer", start_us: 100, duration_us: 200 });
    const trace: Trace = { spans: [parent, primary, hedge], truncated: false };
    const children = new Map<number | null, Span[]>([[1, [primary, hedge]]]);

    const races = resolverRaces(trace, children);
    expect(races.size).toBe(2);
    expect(rowOutcome(hedge, races.get(hedge.id))).toBe("Answered first");
    expect(rowOutcome(primary, races.get(primary.id))).toBe("Stopped");

    // Truncated traces suppress race pairing so partial spans are never misattributed.
    expect(resolverRaces({ ...trace, truncated: true }, children).size).toBe(0);
  });

  it("ignores open zero-duration cancelled spans and formats provider and generic span outcomes", () => {
    const parent = span({ id: 1, operation: "resolution", outcome: "answer" });
    const primary = span({ id: 2, parent: 1, operation: "upstream_attempt", role: "primary", outcome: "cancelled", start_us: 0, duration_us: 0 });
    const hedge = span({ id: 3, parent: 1, operation: "upstream_attempt", role: "hedge", outcome: "answer", start_us: 10, duration_us: 20 });
    expect(resolverRaces({ spans: [parent, primary, hedge], truncated: false }, new Map([[1, [primary, hedge]]])).size).toBe(0);

    expect(words("timed_out\u0007")).toBe("timed out\\x07");
    expect(rowOutcome(span({ id: 4, operation: "provider", outcome: "timeout", role: "blocking" }))).toBe("Timed out · Blocking");
    expect(rowOutcome(span({ id: 5, operation: "provider", outcome: "timeout", role: "background" }))).toBe("Timed out");
    expect(rowOutcome(span({ id: 6, operation: "provider", outcome: "clean", cached: true }))).toBe("Cached · Clean");
    expect(rowOutcome(span({ id: 7, operation: "provider", outcome: "clean", cached: false }))).toBe("Clean");
    expect(rowOutcome(span({ id: 8, operation: "provider", outcome: "block", cached: false, role: "inline" }))).toBe("Live · inline · block");
  });
});
