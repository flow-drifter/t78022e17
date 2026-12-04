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
  ["/devices?tab=clients", "Devices"],
  ["/clients", "Devices"],
  ["/new/client", "New client"],
  ["/profiles/default/devices", /Devices of profile/],
  ["/devices/da:a1:19:00:00:01", "da:a1:19:00:00:01"],
  ["/profiles", "Profiles"],
  ["/new/profile", "New profile"],
  ["/profiles/default", "Default"],
  ["/profiles/default/trials/block-common", /Trial of/],
  ["/profiles/default/trial/block-common", /Trial of/],
  ["/upstreams", "Upstreams"],
  ["/new/upstream", "New upstream"],
  ["/new/upstream-group", "New upstream group"],
  ["/new/forward-zone", "New forward zone"],
  ["/temporary-allows", "Temporary allows"],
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
  ["/feeds/manual-block?tab=overview", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=entries", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=runs", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=metrics", /manual-block|Manual block/i],
  ["/feeds/manual-block?tab=settings", /manual-block|Manual block/i],
  ["/edges?tab=waiting", "Edges"],
  ["/new/edge", "New edge"],
  ["/edges/e-cacc845b", /gw <img/],
  ["/edges/e-cacc845b?tab=traffic", /gw <img/],
  ["/edges/e-cacc845b?tab=settings", /gw <img/],
  ["/edges/e-cacc845b?tab=history", /gw <img/],
  ["/edges/e-cacc845b?tab=advanced", /gw <img/],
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
  ["/bundles/block-common?tab=settings", "block-common"],
  ["/feed-providers/hagezi?tab=files", "HaGeZi"],
  ["/feed-providers/hagezi?tab=feeds", "HaGeZi"],
  ["/feed-providers/hagezi?tab=checks", "HaGeZi"],
  ["/feed-providers/hagezi?tab=settings", "HaGeZi"],
  ["/feed-providers/hagezi?tab=backtest", "HaGeZi"],
  ["/settings?tab=password", "Settings"],
  ["/settings?tab=web", "Settings"],
  ["/settings?tab=retention", "Settings"],
  ["/settings?tab=resolver", "Settings"],
  ["/settings?tab=crosscheck", "Settings"],
  ["/settings?tab=dnssec", "Settings"],
  ["/settings?tab=feeds", "Settings"],
  ["/settings?tab=alerts", "Settings"],
  ["/settings?tab=edges", "Settings"],
  // Their old addresses, tabs of Settings.
  ["/settings?tab=secrets", "Secrets"],
  ["/settings?tab=export", "Settings"],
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
