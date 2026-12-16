import { describe, expect, it } from "vitest";
import doc from "@/api/openapi.json";
import * as T from "./terms";

// Every enum value core's API document defines for a vocabulary the UI shows has a label
// (terminology record §5.1): a value core adds fails here until it gets one.

type Schema = { enum?: unknown[]; required?: string[]; properties?: Record<string, unknown>; const?: unknown; oneOf?: Schema[]; anyOf?: Schema[] };

function values(s: Schema | undefined): string[] {
  if (!s) return [];
  const out: string[] = [];
  // Externally tagged Rust enums use a single required property for payload variants.
  if (s.required?.length === 1 && Object.keys(s.properties ?? {}).length === 1) out.push(s.required[0]!);
  if (s.enum) out.push(...s.enum.filter((v): v is string => typeof v === "string"));
  if (typeof s.const === "string") out.push(s.const);
  for (const v of [...(s.oneOf ?? []), ...(s.anyOf ?? [])]) out.push(...values(v));
  return out;
}

const schemas = (doc as unknown as { components: { schemas: Record<string, Schema> } }).components.schemas;

const VOCABULARIES: [string, Record<string, T.Term>][] = [
  ["BundlePurpose", T.BUNDLE_PURPOSE],
  ["Category", T.CATEGORY],
  ["FeedFormat", T.FEED_FORMAT],
  ["Tier", T.TIER],
  ["LookupTiming", T.LOOKUP_TIMING],
  ["QueryLog", T.QUERY_LOG],
  ["RunStatus", T.UPDATE_STATUS],
  ["RunKind", T.UPDATE_KIND],
  ["Severity", T.SEVERITY],
  ["AlertState", T.ALERT_STATE],
  ["AlertType", T.ALERT_TYPE],
  ["AllowState", T.ALLOW_STATE],
  ["FwGranularity", T.FW_GRANULARITY],
  ["FwMode", T.FW_MODE],
  ["OnFull", T.FW_ON_FULL],
  ["BlockResponseType", T.BLOCK_RESPONSE],
  ["PolicyOption", T.POLICY_OPTION],
  ["PrivateReverse", T.PRIVATE_REVERSE],
  ["ResponseChecks", T.RESPONSE_CHECKS],
  ["ListenerProto", T.LISTENER_PROTO],
  ["UpstreamProtocol", T.UPSTREAM_PROTOCOL],
  ["GroupStrategy", T.GROUP_STRATEGY],
  ["ZoneFallback", T.ZONE_FALLBACK],
  ["Mode", T.FEED_MODE],
  ["DomainsAs", T.DOMAINS_AS],
  ["FailMode", T.LOOKUP_FAIL_MODE],
  ["MatcherOutcome", T.QUERY_PREVIEW_MATCH],
  ["Role", T.MATCH_ROLE],
  ["PreviewKind", T.QUERY_PREVIEW_POLICY],
  ["PreviewPolicyName", T.QUERY_PREVIEW_POLICY],
  ["PreviewOutcome", T.QUERY_PREVIEW_OUTCOME],
  ["PreviewStage", T.QUERY_PREVIEW_STAGE],
  ["PreviewConfirmation", T.QUERY_PREVIEW_CONFIRMATION],
  ["AddressFrom", T.QUERY_PREVIEW_ADDRESS_FROM],
  ["MacFrom", T.QUERY_PREVIEW_MAC_FROM],
  ["ArchiveRefusal", T.ARCHIVE_REFUSAL],
  ["DeliveryState", T.SECRET_DELIVERY],
  ["RequestState", T.REQUEST_STATE],
];

describe("the vocabulary covers core's enums", () => {
  it.each(VOCABULARIES)("%s", (name, terms) => {
    const vs = values(schemas[name]);
    expect(vs.length, `${name} has no enum values in the API document`).toBeGreaterThan(0);
    expect(vs.filter((v) => !terms[v])).toEqual([]);
  });

  it("every decision the log search filters by", () => {
    const params = (doc as unknown as { paths: Record<string, { get: { parameters: { name: string; schema: Schema }[] } }> }).paths["/api/ui/v1/logs"]!.get.parameters;
    const decisions = values(params.find((p) => p.name === "decision")?.schema);
    expect(decisions.length).toBeGreaterThan(0);
    expect(decisions.filter((d) => !T.DECISION[d])).toEqual([]);
  });

  it("every area core files an alert under has a tab's words", () => {
    // Which kind belongs to which area is core's to say (`Alert.area`, `GET alert-kinds`): the
    // terms hold the areas, not a kind's area (features/alerts/kinds.test.ts checks the catalogue).
    const areas = values((doc as unknown as { components: { schemas: Record<string, Schema> } }).components.schemas.Area);
    expect(areas.sort()).toEqual(Object.keys(T.ALERT_AREA).sort());
  });

  it("every alert kind has a name in words, the same wherever a kind is named", () => {
    const params = (doc as unknown as { paths: Record<string, { get: { parameters: { name: string; schema: Schema }[] } }> }).paths["/api/ui/v1/alerts"]!.get.parameters;
    const kinds = values(params.find((p) => p.name === "kind")?.schema);
    expect(kinds.filter((k) => !T.ALERT_KIND[k])).toEqual([]);
    expect(Object.keys(T.ALERT_KIND).filter((k) => !kinds.includes(k))).toEqual([]);
    expect(T.alertKindLabel("edge_offline")).toBe("An edge is offline");
    // A kind core adds later still reads as words.
    expect(T.alertKindLabel("some_new_kind")).toBe("some new kind");
  });
});

describe("wording rules", () => {
  it("never shows the retired words", () => {
    const all = (Object.values(T) as unknown[])
      .filter((v): v is Record<string, unknown> => typeof v === "object" && v !== null)
      .flatMap((terms) => Object.values(terms))
      .filter((t): t is T.Term => typeof t === "object" && t !== null && "label" in t)
      .map((t) => t.label);
    for (const l of all) expect(l).not.toMatch(/\b(sync|async|bypass|warninglist hit|update_gates|auto)\b/i);
  });

  it("a feed update that passed its gates is Accepted, not Applied: no edge is implied", () => {
    expect(T.label(T.UPDATE_STATUS, "accepted")).toBe("Accepted");
    expect(T.ROLLOUT_STAGE.applied!.help).toMatch(/edge/);
  });

  it("says whether a lookup can change the reply", () => {
    expect(T.term(T.LOOKUP_TIMING, "before_answer")).toMatchObject({ label: "Before answering", mode: "enforcing" });
    expect(T.term(T.LOOKUP_TIMING, "after_answer")).toMatchObject({ label: "After answering", mode: "observing" });
  });

  it("query log says in a line that checks go on, and in its details what core still gets and keeps", () => {
    expect(T.QUERY_LOG.blocked_and_problems!.label).toBe("Blocked and problem queries");
    expect(T.QUERY_LOG.none!.details!.join(" ")).toMatch(/Temporary allows are still recorded on core/);
    for (const v of ["blocked_and_problems", "none"]) {
      expect(T.QUERY_LOG[v]!.help).toMatch(/Lookups and rule updates still check .* on core\.$/);
      const details = T.QUERY_LOG[v]!.details!.join(" ");
      expect(details).toMatch(/never the device/);
      expect(details).toMatch(/only what the checks need/);
      // Decision record 0043: a rule update's check takes every query, the device's address included.
      expect(details).toMatch(/During a rule update the edge sends core every query, with the device's address/);
      expect(details).toMatch(/only until the update is checked/);
    }
  });

  it("what is read beside a control each time is short", () => {
    for (const t of Object.values(T.QUERY_LOG)) expect(t.help!.length).toBeLessThan(120);
  });

  it("shows a value without an entry as readable text", () => {
    expect(T.label(T.CATEGORY, "brand_new-kind")).toBe("brand new kind");
    expect(T.label(T.CATEGORY, null)).toBe("—");
  });
});
