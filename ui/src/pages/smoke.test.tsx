import { describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

// Every page, rendered against responses captured from a real picket-core (src/test/fixtures),
// with core's 404 for the endpoints a later wave adds.
const PAGES: [string, string | RegExp][] = [
  ["/", "Overview"],
  ["/queries", "Queries"],
  ["/query-log", "Queries"],
  ["/alerts", "Alerts"],
  ["/edges", "Edges"],
  ["/edges/e-cacc845b", /gw <img/],
  ["/listeners", "Listeners"],
  ["/new/listener", "New listener"],
  ["/devices", "Devices"],
  ["/profiles/default/devices", /Devices of profile/],
  ["/devices/c-02", "02:aa:bb:cc:dd:02"],
  ["/profiles", "Profiles"],
  ["/new/profile", "New profile"],
  ["/profiles/default", "Default"],
  ["/profiles/default/trials/block-common", /Trial of/],
  ["/profiles/default/trial/block-common", /Trial of/],
  ["/upstreams", "Upstreams"],
  ["/new/upstream", "New upstream"],
  ["/new/upstream-group", "New upstream group"],
  ["/new/forward-zone", "New forward zone"],
  ["/feed-providers", "Feed providers"],
  ["/feed-providers/hagezi", "HaGeZi"],
  ["/feeds", "Feeds"],
  ["/feeds/manual-block", /manual-block|Manual block/i],
  ["/bundles", "Bundles"],
  ["/bundles/block-common", "block-common"],
  ["/safety-checks", "Safety checks"],
  ["/lookup-providers", "Lookup providers"],
  ["/dnssec", "DNSSEC audit"],
  ["/lan-ca", "LAN CA"],
  // Its old address, a tab of Settings.
  ["/settings?tab=lanca", "LAN CA"],
  ["/system", "Status"],
  ["/secrets", "Secrets"],
  ["/proxies", "Proxies"],
  ["/history", "History"],
  ["/browser-extension", "Browser extension"],
  ["/settings", "Settings"],
  ["/feeds/manual-block/overview", /manual-block|Manual block/i],
  ["/feeds/manual-block/entries", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=runs", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=metrics", /manual-block|Manual block/i],
  ["/feeds/manual-block/settings", /manual-block|Manual block/i],
  ["/waiting-edges", "Edges"],
  ["/new/edge", "New edge"],
  ["/edges/e-cacc845b", /gw <img/],
  ["/edges/e-cacc845b/traffic", /gw <img/],
  ["/edges/e-cacc845b/settings", /gw <img/],
  ["/edges/e-cacc845b/history", /gw <img/],
  ["/edges/e-cacc845b/advanced", /gw <img/],
  // The old page's tab addresses.
  ["/edges/e-cacc845b?tab=system", /gw <img/],
  ["/edges/e-cacc845b?tab=listeners", /gw <img/],
  ["/edges/e-cacc845b?tab=events", /gw <img/],
  ["/edges/e-cacc845b?tab=config", /gw <img/],
  ["/bundles/block-common?tab=feeds", "block-common"],
  ["/bundles/block-common?tab=overview", "block-common"],
  ["/bundles/block-common?tab=shards", "block-common"],
  ["/bundles/block-common?tab=versions", "block-common"],
  ["/bundles/block-common?tab=warnings", "block-common"],
  ["/bundles/block-common?tab=explain", "block-common"],
  ["/bundles/block-common?tab=cold", "block-common"],
  ["/bundles/block-common/settings", "block-common"],
  ["/feed-providers/hagezi/files", "HaGeZi"],
  ["/feed-providers/hagezi?tab=feeds", "HaGeZi"],
  ["/feed-providers/hagezi?tab=checks", "HaGeZi"],
  ["/feed-providers/hagezi/settings", "HaGeZi"],
  ["/feed-providers/hagezi?tab=backtest", "HaGeZi"],
  ["/settings/password", "Settings"],
  ["/settings/web", "Settings"],
  ["/settings/retention", "Settings"],
  ["/settings?tab=resolver", "Settings"],
  ["/settings?tab=crosscheck", "Settings"],
  ["/settings/dnssec", "Settings"],
  ["/settings/feeds", "Settings"],
  ["/settings/alerts", "Settings"],
  // Their old addresses, tabs of Settings.
  ["/settings?tab=secrets", "Secrets"],
  ["/settings/export", "Settings"],
  ["/settings?tab=changes", "History"],
  ["/upstreams?tab=groups", "Upstreams"],
  ["/upstream-groups", "Upstreams"],
  ["/forward-zones", "Upstreams"],
];

describe("every page renders against a real core's responses", () => {
  it.each(PAGES)("%s", async (path, heading) => {
    mockApi();
    const { queryClient } = renderApp(path);
    expect(await screen.findByRole("heading", { level: 1, name: heading }, { timeout: 8000 })).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), { timeout: 8000 });
    expect(screen.queryByText(/Something went wrong/i)).toBeNull();
    // No unexpected failures: endpoints core lacks show "not available yet", not an error.
    expect(screen.queryAllByTestId("error-state").map((e) => e.textContent)).toEqual([]);
  });

  it("shows an unknown path as not found", async () => {
    mockApi();
    renderApp("/no/such/page");
    expect(await screen.findByText("Page not found", undefined, { timeout: 8000 })).toBeInTheDocument();
  });
});
