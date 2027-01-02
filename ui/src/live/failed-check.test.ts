import { describe, expect, it } from "vitest";
import type { Alert, ProviderCheckView } from "@/api/types";
import { failedCheckAlert, lastFailure } from "./failed-check";

const alert = (id: number, kind: string, feed: string | null, provider: string) =>
  ({ id, kind, feed, feed_provider: provider }) as unknown as Alert;

describe("the alert about failing checks", () => {
  const own = alert(1, "feed_down", "ads", "lists");
  const sibling = alert(2, "feed_down", "trackers", "lists");
  const provider = alert(3, "feed_provider_down", null, "lists");
  const others = [
    alert(4, "feed_down", "other", "elsewhere"),
    alert(5, "feed_provider_down", null, "elsewhere"),
    alert(6, "feed_stale", "ads", "lists"),
  ];

  it("is a feed's own, else its provider's, and never another's", () => {
    expect(failedCheckAlert([...others, provider, sibling, own], "lists", "ads")).toBe(own);
    expect(failedCheckAlert([...others, sibling, provider], "lists", "ads")).toBe(provider);
    expect(failedCheckAlert([...others, sibling], "lists", "ads")).toBeUndefined();
    expect(failedCheckAlert(undefined, "lists", "ads")).toBeUndefined();
  });

  it("is a provider's own, else that of one of its feeds", () => {
    expect(failedCheckAlert([...others, sibling, provider], "lists")).toBe(provider);
    expect(failedCheckAlert([...others, sibling], "lists")).toBe(sibling);
    expect(failedCheckAlert(others, "lists")).toBeUndefined();
  });
});

describe("why the last check failed", () => {
  const check = { ok: false, t: "2027-01-01T10:00:00Z", error: "no route", archive_refusal: null } as unknown as ProviderCheckView;

  it("is said only for a failed check that is as new as the status", () => {
    expect(lastFailure(check, null)).toBe("no route");
    expect(lastFailure(check, "2027-01-01T10:00:00.000Z")).toBe("no route");
    expect(lastFailure(check, "2027-01-01T10:05:00Z")).toBeNull();
    expect(lastFailure({ ...check, ok: true }, null)).toBeNull();
    expect(lastFailure(undefined, null)).toBeNull();
  });
});
