import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { PslSection } from "@/api/schema";
import type { Alert } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { PublicSuffixGuardrail } from "./alert-public-suffixes";

const T0 = "2026-12-19T10:00:00Z";

function pslAlert(section: PslSection): Alert {
  return {
    id: section === "icann" ? 51 : 52,
    type: "operational",
    severity: section === "icann" ? "warning" : "info",
    kind: "bundle_guardrail",
    area: "lists",
    dedupe_key: `bundle_guardrail:b1:${section === "icann" ? "public_suffix" : "public_suffix_private"}:f1`,
    title: "Bundle b1 blocks 1 public suffix (feed f1)",
    details: {
      warning: "public_suffix",
      section,
      bundle: "b1",
      feed: "f1",
      suffixes: 1,
      rules: 1,
      preview: [section === "icann" ? "co.uk" : "duckdns.org"],
      more: 0,
    },
    edge: null,
    feed_provider: null,
    feed: "f1",
    bundle: "b1",
    first_seen: T0,
    last_seen: T0,
    count: 1,
    state: "resolved",
    resolved_by_hand: false,
  };
}

function renderGuardrail(alert: Alert) {
  const qc = makeQueryClient({ retry: false });
  return render(
    <QueryClientProvider client={qc}>
      <PublicSuffixGuardrail alert={alert} flagged={new Set()} />
    </QueryClientProvider>,
  );
}

describe("public-suffix alerts of a bundle with no completed build (#1385)", () => {
  for (const section of ["icann", "private"] as const) {
    it(`says the ${section} section's current suffixes are not known yet, keeping the recorded snapshot`, async () => {
      const reads: Call[] = [];
      let scanned = false;
      mockApi([
        { method: "GET", path: "/bundles", body: { items: [{ id: "b1", name: "b1", feeds: [] }], next_cursor: null } },
        { method: "GET", path: "/feeds", body: { items: [{ id: "f1", name: "f1" }], next_cursor: null } },
        {
          method: "GET",
          path: "/bundles/b1/public-suffixes",
          body: (c: Call) => {
            reads.push(c);
            return { total: 0, items: [], next_cursor: null, scanned };
          },
        },
      ]);
      const alert = pslAlert(section);
      const view = renderGuardrail(alert);
      expect(await screen.findByText(/has completed since it was created/)).toBeInTheDocument();
      expect(reads[0]?.query.get("section")).toBe(section);
      expect(reads[0]?.query.get("feed")).toBe("f1");
      expect(screen.getByText("Current blocked public suffixes")).toBeInTheDocument();
      expect(screen.queryByText("Current blocked public suffixes (0)")).not.toBeInTheDocument();
      expect(screen.queryByText(/No public suffixes in this group/)).not.toBeInTheDocument();
      // The recorded snapshot stays.
      expect(screen.getByText("Recorded alert snapshot")).toBeInTheDocument();
      expect(screen.getByText(section === "icann" ? "co.uk" : "duckdns.org")).toBeInTheDocument();

      // Once a build of it has scanned it, an empty section is a clean scan.
      view.unmount();
      scanned = true;
      renderGuardrail(alert);
      expect(await screen.findByText(/No public suffixes in this group/)).toBeInTheDocument();
      expect(screen.getByText("Current blocked public suffixes (0)")).toBeInTheDocument();
      expect(screen.queryByText(/has completed since it was created/)).not.toBeInTheDocument();
    });
  }
});
