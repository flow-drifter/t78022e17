// Every alert kind core can raise has its words in one place (lib/terms.ts): what it is called
// and what it means (features/attention). Where it belongs, what it is raised from and whether it
// keeps evidence come from core's catalogue (`GET alert-kinds`, API-NEEDS A-9; captured in
// test/fixtures/alert-kinds.json). This fails when core's API document names a kind without words.
import { describe, expect, it } from "vitest";
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";
import type { AlertKindView } from "@/api/types";
import { alertEffect } from "@/features/attention/attention";
import { delayLabel, statedDelays } from "@/features/settings/alert-delays";
import { queryEnum } from "@/lib/openapi";
import { ALERT_AREA, ALERT_KIND, alertKindLabel } from "@/lib/terms";
import { mockApi, reply } from "@/test/mock-api";
import catalogue from "@/test/fixtures/alert-kinds.json";
import { areaOfAlert, keepsEvidence, kindLabel, ORIGIN, originOf, useKindCatalogue } from "./kinds";

const kinds = queryEnum("/api/ui/v1/alerts", "kind");
const CATALOGUE = catalogue as AlertKindView[];
const entry = (kind: string) => CATALOGUE.find((k) => k.kind === kind);

/** The catalogue hook under a query client of its own. */
function readCatalogue() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return renderHook(useKindCatalogue, { wrapper: ({ children }: { children: React.ReactNode }) => React.createElement(QueryClientProvider, { client: qc }, children) });
}

describe("alert kinds", () => {
  it("all 72 kinds of core's API document have a label, and none is left over", () => {
    expect(kinds).toHaveLength(72);
    expect(kinds.filter((k) => !Object.hasOwn(ALERT_KIND, k))).toEqual([]);
    expect(Object.keys(ALERT_KIND).filter((k) => !kinds.includes(k))).toEqual([]);
  });

  it("the captured catalogue lists the kinds of core's API document, each in an area this version has a tab for", () => {
    expect(CATALOGUE.map((k) => k.kind).sort()).toEqual([...kinds].sort());
    for (const k of CATALOGUE) expect(Object.keys(ALERT_AREA), k.kind).toContain(k.area);
  });

  it("a label is words, not the kind's identifier, and no two kinds share one", () => {
    for (const k of kinds) {
      expect(alertKindLabel(k), k).not.toContain("_");
      expect(alertKindLabel(k), k).toMatch(/^[A-Z]/);
    }
    expect(new Set(kinds.map(alertKindLabel)).size).toBe(kinds.length);
  });

  it("each area has kinds, and an alert's origin says whether a device asked for anything", () => {
    for (const area of Object.keys(ALERT_AREA)) expect(CATALOGUE.filter((k) => k.area === area).length, area).toBeGreaterThan(0);
    expect(originOf({ area: "traffic" })).toBe(ORIGIN.traffic);
    expect(originOf({ area: "lists" }).label).toBe("List check");
    expect(originOf({ area: "health" }).request).toMatch(/not about what a device asked for/);
    // A decoder disagreement is about Picket, not about a device's request (the answer was already sent).
    expect(entry("wire_mismatch")?.area).toBe("health");
    // An area a later core adds has no tab here: its alerts show under System health.
    expect(areaOfAlert({ area: "billing" as never })).toBe("health");
  });

  it("every kind says what it means in its own words, not only its area's", () => {
    // What a kind without words of its own falls back to: one sentence per area, the alert's own area.
    const generic = { traffic: "A device made a request that your traffic alert rules cover.", lists: "Something about your lists needs review. Filtering continues.", health: "Part of Picket needs attention." };
    expect(alertEffect("some_new_kind").effect).toBe(generic.health);
    expect(alertEffect("some_new_kind", "lists").effect).toBe(generic.lists);
    expect(alertEffect("some_new_kind", "traffic").effect).toBe(generic.traffic);
    expect(kinds.filter((k) => Object.values(generic).includes(alertEffect(k, "lists").effect))).toEqual([]);
    expect(alertEffect("wire_mismatch").effect).toMatch(/two DNS decoders disagree/);
  });

  it("a failed build says what core knows it left, not that edges keep a version (#261)", () => {
    expect(alertEffect("bundle_build_failed", "lists", { previous: "version" }).effect).toBe("The previous build is retained. Newer feed content is not delivered.");
    expect(alertEffect("bundle_build_failed", "lists", { previous: "none" }).effect).toBe("No build has succeeded yet. Newer feed content is not delivered.");
  });

  it("a kind core adds later is still shown: the catalogue's title and area, and without the catalogue its identifier as words", async () => {
    expect(alertKindLabel("some_new_kind")).toBe("some new kind");
    expect(kindLabel("some_new_kind")).toBe("some new kind");
    const added = { ...entry("feed_down")!, kind: "some_new_kind", title: "Something new happened", area: "lists" as const };
    mockApi([{ method: "GET", path: "/alert-kinds", body: [...CATALOGUE, added] }]);
    const { result } = readCatalogue();
    expect(result.current.pending).toBe(true);
    expect(result.current.label("some_new_kind")).toBe("some new kind");
    expect(result.current.area("some_new_kind")).toBeUndefined();
    await waitFor(() => expect(result.current.pending).toBe(false));
    expect(result.current.label("some_new_kind")).toBe("Something new happened");
    expect(result.current.area("some_new_kind")).toBe("lists");
    // A kind this version has words for keeps them, whatever the catalogue's title.
    expect(result.current.label("edge_offline")).toBe("An edge is offline");
    expect(result.current.area("edge_offline")).toBe("health");
    expect(result.current.of("never_heard_of")).toBeUndefined();
  });

  it("a catalogue that cannot be read leaves the labels of this version and no area", async () => {
    mockApi([{ method: "GET", path: "/alert-kinds", body: () => reply(500, { error: { code: "internal", message: "store unavailable" } }) }]);
    const { result } = readCatalogue();
    await waitFor(() => expect(result.current.pending).toBe(false));
    expect(result.current.list).toBeUndefined();
    expect(result.current.label("edge_offline")).toBe("An edge is offline");
    expect(result.current.area("edge_offline")).toBeUndefined();
  });

  it("Settings' alert delays use the same labels", () => {
    for (const [kind] of statedDelays()) expect(delayLabel(kind)).toBe(alertKindLabel(kind));
    expect(delayLabel("edge_offline")).toBe("An edge is offline");
  });

  it("knows from the catalogue which alerts keep copies of records; a kind it does not list is asked all the same", () => {
    expect(CATALOGUE.filter((k) => keepsEvidence(k)).map((k) => k.kind).sort()).toEqual(["category_answered", "category_blocked", "dnssec_bogus", "transition_false_allow", "transition_false_block", "upstream_disagrees", "wire_mismatch"]);
    expect(keepsEvidence(entry("feed_down"))).toBe(false);
    expect(keepsEvidence(undefined)).toBe(true);
  });
});
