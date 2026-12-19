import { describe, expect, it } from "vitest";
import type { Alert } from "@/api/types";
import { displayText, flaggedDomainsOf, unfangDomain } from "./defang";

function makeAlert(partial: Partial<Alert>): Alert {
  return {
    id: 1,
    kind: "category_blocked",
    dedupe_key: "k",
    title: "Alert",
    type: "security",
    area: "traffic",
    severity: "critical",
    edge: null,
    bundle: null,
    feed: null,
    feed_provider: null,
    first_seen: "2026-11-24T01:00:00Z",
    last_seen: "2026-11-24T01:00:00Z",
    count: 1,
    state: "open",
    resolved_by_hand: false,
    details: {},
    ...partial,
  };
}

describe("defang utilities", () => {
  it("collects flagged domains only from security category_blocked and category_answered alerts", () => {
    const flagged = flaggedDomainsOf([
      makeAlert({ kind: "category_blocked", details: { name: "Evil.Example." } }),
      makeAlert({ kind: "category_answered", details: { qname: "phish.test" } }),
      makeAlert({ kind: "edge_offline", type: "operational", details: { name: "safe.example" } }),
      makeAlert({ kind: "category_blocked", type: "operational", details: { name: "ignored.example" } }),
    ]);
    expect([...flagged].sort()).toEqual(["evil.example", "phish.test"]);
  });

  it("defangs flagged domains and subdomains for display while escaping control characters", () => {
    const flagged = new Set(["evil.example"]);
    expect(displayText("Blocked sub.evil.example\u202e\nnext", flagged)).toBe(
      "Blocked sub[.]evil[.]example\\u{202e}\\nnext",
    );
    expect(displayText("line1\nevil.example\t\rsub.evil.example", flagged)).toBe(
      "line1\\nevil[.]example\\t\\rsub[.]evil[.]example",
    );
    expect(displayText("Allowed benign.example", flagged)).toBe("Allowed benign.example");
  });

  it("restores defanged domains for search filters sent to Core", () => {
    expect(unfangDomain("sub[.]evil[.]example")).toBe("sub.evil.example");
  });
});
