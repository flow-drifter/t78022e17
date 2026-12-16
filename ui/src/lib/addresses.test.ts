import { describe, expect, it } from "vitest";
import { createMemoryHistory } from "@tanstack/react-router";
import { QueryClient } from "@tanstack/react-query";
import { createAppRouter } from "@/router";
import { addressIn, addressOut } from "./addresses";

const through = (f: typeof addressIn, address: string) => {
  const url = f({ url: new URL(address, "http://picket") });
  return url && url.pathname + url.search + url.hash;
};

/** The address shown, and the one the routes read. */
const PAIRS = [
  ["/profiles/guests/settings", "/profiles/guests?tab=settings"],
  ["/profiles/guests/settings/firewall", "/profiles/guests?tab=settings&step=firewall"],
  ["/profiles/settings/history", "/profiles/settings?tab=history"],
  ["/feeds/f1/updates?update=7", "/feeds/f1?tab=updates&update=7"],
  ["/feeds/f1/settings/gates#update-gates", "/feeds/f1?tab=settings&step=gates#update-gates"],
  ["/feed-providers/p1/files?show=all&prefix=a%2Fb%20c%2F", "/feed-providers/p1?tab=files&show=all&prefix=a%2Fb%20c%2F"],
  ["/lookup-providers/q9/activity?window=24h", "/lookup-providers/q9?tab=activity&window=24h"],
  ["/bundles/b1/findings", "/bundles/b1?tab=findings"],
  ["/edges/e1/unifi", "/edges/e1?tab=unifi"],
  ["/client-devices/e1/d1/activity", "/client-devices/e1/d1?tab=activity"],
  ["/unifi-devices/e1/d1/settings/memory", "/unifi-devices/e1/d1?tab=settings&step=memory"],
  ["/alerts/lists?state=all", "/alerts?tab=lists&state=all"],
  ["/settings/retention", "/settings?tab=retention"],
  ["/waiting-edges", "/edges?tab=waiting"],
] as const;

describe("addresses", () => {
  it.each(PAIRS)("%s", (shown, read) => {
    expect(through(addressIn, shown)).toBe(read);
    expect(through(addressOut, read)).toBe(shown);
  });

  it("leaves every other address as it is", () => {
    for (const a of ["/", "/profiles", "/profiles/guests", "/profiles/guests/trials/b1", "/profiles/guests/nowhere", "/profiles/guests/history/x", "/profiles/guests/settings/a/b", "/alerts/12", "/edges/waiting", "/queries?edge=e1", "/new/profile"]) {
      expect(through(addressIn, a), a).toBeUndefined();
      expect(through(addressOut, a), a).toBeUndefined();
    }
  });

  it("every tab a page has is a place: a link to it shows no ?tab=", () => {
    const router = createAppRouter(new QueryClient(), createMemoryHistory({ initialEntries: ["/"] }));
    const at = (to: string, params: Record<string, string>, search: Record<string, string>) => router.buildLocation({ to, params, search } as never).publicHref;
    expect(at("/profiles/$profileId", { profileId: "guests" }, { tab: "settings", step: "firewall" })).toBe("/profiles/guests/settings/firewall");
    expect(at("/settings", {}, { tab: "web" })).toBe("/settings/web");
  });
});
