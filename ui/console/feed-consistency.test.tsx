import { COMMUNITY_IDS, PARTNER_THREATS } from "../demo/ids";
// Regression tests for issue #1016:
// - Provider Suricata and MISP imports increment totals once without double counting, including on identical reimports.
// - Bundle rebuilds after provider rule imports keep feed status, accepted revisions, and compiled DNS totals aligned.
// - FeedRecords uses actual record kinds for captured/imported rows and positional estimates only for placeholders.
// - Deleting the last value from a typed MISP list retains its type so Add still works, while untyped MISP lists require import.
// - Feeds collection table distinguishes empty and updating feeds from healthy current feeds using shared FEED_STATE labels.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import * as simulator from "../demo/api";
import { AlertInspector } from "./alerts";
import { ProviderOverview, ProviderFiles } from "./providers";
import { BUILD_MS } from "../demo/seed";
import { FEED_STATE, feedState } from "../src/features/feeds/state";
import { Collection } from "./collections";
import { FeedDetails } from "./details";
import { parseList } from "./feed-files";
import type { DetailProps } from "./inventory";
import { preset, sampleTime, session, type Data, type Go, type SelectTab, type Session } from "./model";
import { FeedRecords } from "./records";

const noopLink = () => ({ href: "#", onClick: () => {} });

if (typeof Element.prototype.scrollTo !== "function") {
  Element.prototype.scrollTo = () => {};
}

function clickFilterOption(name: string) {
  const popup = document.querySelector(".popup") as HTMLElement;
  fireEvent.click(within(popup).getByRole("button", { name }));
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function makeCtx(params: {
  demo: Session;
  data: Data;
  tab?: string;
  onChanged?: (msg: string) => void;
}): DetailProps {
  const noopGo: Go = Object.assign(() => {}, { link: noopLink, list: () => {} });
  const noopTab: SelectTab = Object.assign(() => {}, { link: noopLink });
  return {
    openTrial: () => {},
    createDependency: () => {},
    duplicate: noopLink,
    healthSource: ["all", () => {}],
    nameDraft: ["", () => {}],
    data: params.data,
    go: noopGo,
    range: preset(24),
    tab: params.tab ?? "Records",
    setTab: noopTab,
    overridesOnly: false,
    toggleOverrides: () => {},
    demo: params.demo,
    changed: (msg) => params.onChanged?.(msg),
  };
}

function FeedRecordsHarness({
  demo,
  feedId,
  withDetails = false,
}: {
  demo: Session;
  feedId: string;
  withDetails?: boolean;
}) {
  const [, setTick] = useState(0);
  const data = demo.read();
  const feed = data.feeds.find((f) => f.id === feedId)!;
  const ctx = makeCtx({
    demo,
    data,
    tab: "Records",
    onChanged: () => setTick((n) => n + 1),
  });
  if (withDetails) return <FeedDetails f={feed} ctx={ctx} />;
  return (
    <FeedRecords key={feed.recordVersion} feed={feed} ctx={ctx}>
      <div />
    </FeedRecords>
  );
}

function picketJsonExport(format: "adblock" | "suricata" | "misp-warninglist", entries: string[], mispType?: string) {
  return JSON.stringify({
    picket_feed_export: 1,
    feed: {
      format,
      format_options: {},
      ...(mispType ? { misp_type: mispType } : {}),
    },
    entries: entries.map((raw) => ({ raw })),
  });
}

describe("provider files and checks", () => {
  it.each(["inspector", "Files"])("keeps a file deleted from %s ignored on the next check", (route) => {
    vi.useFakeTimers();
    const demo = session();
    const file = "adblock/ultimate.txt";
    const before = demo.read().providers.find((p) => p.id === "hagezi")!.values.omit!;
    if (route === "inspector") demo.remove("feeds", "hagezi-adblock-ultimate");
    else demo.updateFiles("hagezi", [file], "remove", new Map());
    demo.checkProvider("hagezi");
    vi.advanceTimersByTime(2100);
    const data = demo.read();
    const item = data.providers.find((p) => p.id === "hagezi")!;
    expect(item.values.omit).toEqual([...before, file]);
    expect(data.feeds.some((f) => f.id === "hagezi-adblock-ultimate")).toBe(false);
    render(<ProviderFiles item={item} ctx={makeCtx({ demo, data })} editing={false} />);
    fireEvent.change(screen.getByLabelText("Search files"), { target: { value: file } });
    expect(screen.getByText("Ignored")).toBeInTheDocument();
  });

  it("marks the file of a disabled feed, also one that a bundle has", () => {
    const demo = session();
    demo.editFeed("hagezi-adblock-ultimate", { enabled: false });
    const data = demo.read();
    render(<ProviderFiles item={data.providers.find((p) => p.id === "hagezi")!} ctx={makeCtx({ demo, data })} editing={false} />);
    const row = (file: string) => screen.getByText(file).closest("tr");
    expect(row("adblock/ultimate.txt")).toHaveTextContent(/ultimate\.txt DisabledIn use$/);
    expect(row("adblock/tif.txt")).toHaveTextContent(/tif\.txtIn use$/);
  });

  it.each([
    ["failed", { kind: "feed_provider_down", feed_provider: "hagezi", details: {} }],
    ["waiting", { kind: "plugin_missing", details: { module: "lists", reason: "its file is missing", count: 1, providers: [{ id: "hagezi", name: "HaGeZi" }] } }],
  ])("marks a disabled provider that an alert names as %s", (_, more) => {
    const demo = session();
    const data = demo.read();
    const providers = data.providers.map((p) => ({ ...p, values: { ...p.values, enabled: p.id === "hagezi" ? "No" : "Yes" } }));
    const alert = { ...data.alerts[0]!, feed: null, feed_provider: null, edge: null, bundle: null, ...more };
    render(<AlertInspector alert={alert} ctx={makeCtx({ demo, data: { ...data, providers } })} />);
    expect(screen.getByRole("link", { name: /^HaGeZi/ })).toHaveTextContent(/Disabled$/);
  });

  it.each(["inspector", "Files"])("keeps selection intact when deletion from %s is refused", (route) => {
    const demo = session();
    const before = demo.read().providers.find((p) => p.id === "hagezi")!.values.omit;
    const handle = vi.spyOn(simulator, "handle").mockReturnValueOnce({
      status: 403, body: { error: { message: "Deletion refused" } },
    });
    try {
      expect(() => {
        if (route === "inspector") demo.remove("feeds", "hagezi-adblock-ultimate");
        else demo.updateFiles("hagezi", ["adblock/ultimate.txt"], "remove", new Map());
      }).toThrow("Deletion refused");
    } finally {
      handle.mockRestore();
    }
    const data = demo.read();
    expect(data.providers.find((p) => p.id === "hagezi")!.values.omit).toEqual(before);
    expect(data.feeds.some((f) => f.id === "hagezi-adblock-ultimate")).toBe(true);
  });

  it("retains the only refresh deadline when a check finishes between render and the effect", () => {
    vi.useFakeTimers();
    const demo = session();
    vi.advanceTimersByTime(24 * 3_600_000);
    expect(demo.nextChange(demo.read().readAt)).toBeUndefined();
    const started = Date.now();
    demo.checkProvider(PARTNER_THREATS);
    const data = demo.read();
    const item = data.providers.find((p) => p.id === PARTNER_THREATS)!;
    const { rerender } = render(<ProviderOverview item={item} ctx={makeCtx({ demo, data })} />);
    expect(screen.getByRole("button", { name: "Checking…" })).toBeDisabled();
    vi.advanceTimersByTime(2001);
    expect(demo.nextChange(data.readAt)).toBe(started + 2000);
    const refreshed = demo.read();
    expect(demo.nextChange(refreshed.readAt)).toBeUndefined();
    rerender(<ProviderOverview item={item} ctx={makeCtx({ demo, data: refreshed })} />);
    expect(screen.getByRole("button", { name: "Check now" })).toBeEnabled();
  });

  it("only estimates the next check for Dynamic", () => {
    const demo = session();
    const data = demo.read();
    const item = data.providers.find((p) => p.id === "hagezi")!;
    const ctx = makeCtx({ demo, data });
    const overview = (trigger: string, cron = "") =>
      <ProviderOverview item={{ ...item, values: { ...item.values, trigger, cron } }} ctx={ctx} />;
    const { rerender } = render(overview("Cron", "0 0 31 2 *"));
    const next = () => screen.getByText("Next check").nextElementSibling!;
    expect(next()).toHaveTextContent("No runs in the next two years");
    rerender(overview("Cron", "0 * * * *"));
    expect(next().querySelector("time")).toBeInTheDocument();
    rerender(overview("SQS"));
    expect(next()).toHaveTextContent("On queue message");
    rerender(overview("Dynamic"));
    const last = demo.providerChecks(item.id, data.readAt).last!;
    expect(next().querySelector("time")).toHaveAttribute("datetime", new Date(Date.parse(last.t) + 35 * 60000).toISOString());
  });
});

describe("provider import totals and bundle rebuild consistency", () => {
  it("increments Suricata and MISP provider totals by exactly one on import and zero on identical reimport", () => {
    const demo = session();

    // 1. Seeded Suricata provider feed (Community IDS rules: 1 DNS, 1 IP, 1 HTTP source rule).
    const beforeIds = demo.read().feeds.find((f) => f.id === COMMUNITY_IDS)!;
    expect(beforeIds.status.totals).toEqual({ dns: 1, ip: 1, browser: 0 });
    expect(beforeIds.idsRules).toBe(3);
    expect(beforeIds.status.original_signatures).toBe(3);
    expect(beforeIds.status.latest_run?.id).toBe(11);

    const suricataExport = picketJsonExport("suricata", [
      'alert dns any any -> any any (dns.query; content:"added.example"; endswith; sid:20099;)',
    ]);
    const parsedIds = parseList(suricataExport, "suricata", beforeIds);
    expect(demo.importRules(COMMUNITY_IDS, parsedIds, false)).toBe(1);

    const afterIds = demo.read().feeds.find((f) => f.id === COMMUNITY_IDS)!;
    expect(afterIds.status.totals).toEqual({ dns: 2, ip: 1, browser: 0 });
    expect(afterIds.idsRules).toBe(4);
    expect(afterIds.status.original_signatures).toBe(4);
    expect(afterIds.status.latest_run?.id).toBe(12);
    expect(afterIds.status.latest_run?.total).toEqual({ dns: 2, ip: 1, browser: 0 });

    // Identical reimport must not increment totals or create another run.
    expect(demo.importRules(COMMUNITY_IDS, parseList(suricataExport, "suricata", afterIds), false)).toBe(0);
    const reimportedIds = demo.read().feeds.find((f) => f.id === COMMUNITY_IDS)!;
    expect(reimportedIds.status.totals).toEqual({ dns: 2, ip: 1, browser: 0 });
    expect(reimportedIds.idsRules).toBe(4);
    expect(reimportedIds.status.latest_run?.id).toBe(12);

    // 2. Provider MISP warning list feed added from the provider listing.
    demo.updateFiles("hagezi", ["examples/warninglist.json"], "add", new Map());
    const beforeMisp = demo.read().feeds.find((f) => f.provider === "hagezi" && f.file === "examples/warninglist.json")!;
    expect(beforeMisp.format).toBe("misp-warninglist");
    expect(beforeMisp.status.totals).toEqual({ dns: 0, ip: 0, browser: 0 });
    expect(feedState(beforeMisp, beforeMisp.status)).toBe("empty");

    const mispExport = picketJsonExport("misp-warninglist", ["trusted.example"], "hostname");
    expect(demo.importRules(beforeMisp.id, parseList(mispExport, "misp-warninglist", beforeMisp), false)).toBe(1);

    const afterMisp = demo.read().feeds.find((f) => f.id === beforeMisp.id)!;
    expect(afterMisp.status.totals).toEqual({ dns: 1, ip: 0, browser: 0 });
    expect(afterMisp.mispType).toBe("hostname");
    expect(afterMisp.status.latest_run?.id).toBe(12);
    expect(feedState(afterMisp, afterMisp.status)).toBe("ok");

    // Identical reimport into the provider MISP feed must not increment totals.
    expect(demo.importRules(beforeMisp.id, parseList(mispExport, "misp-warninglist", afterMisp), false)).toBe(0);
    const reimportedMisp = demo.read().feeds.find((f) => f.id === beforeMisp.id)!;
    expect(reimportedMisp.status.totals).toEqual({ dns: 1, ip: 0, browser: 0 });
    expect(reimportedMisp.status.latest_run?.id).toBe(12);

    // 3. Importing into hagezi-adblock-fake increments totals without clearing its rejected download state.
    const beforeFake = demo.read().feeds.find((f) => f.id === "hagezi-adblock-fake")!;
    const fakeExport = picketJsonExport("adblock", ["||imported-fake.example^"]);
    expect(demo.importRules("hagezi-adblock-fake", parseList(fakeExport, "adblock", beforeFake), false)).toBe(1);
    const afterFake = demo.read().feeds.find((f) => f.id === "hagezi-adblock-fake")!;
    expect(afterFake.status.totals.dns).toBe(14_821);
    expect(afterFake.status.failures).toBe(0);
    expect(afterFake.status.latest_run?.status).toBe("rejected");
    expect(demo.feedUpdates(afterFake).map((r) => r.id)).toEqual([12, 13, 11]);
  });

  it("keeps feed status, accepted revision, and compiled DNS totals aligned across repeated bundle builds", () => {
    vi.useFakeTimers();
    const start = sampleTime;
    vi.setSystemTime(start);

    const demo = session();
    const initial = demo.read();
    const initialFeed = initial.feeds.find((f) => f.id === "hagezi-adblock-light")!;
    const initialBundle = initial.bundles.find((b) => b.id === "block-common")!;
    expect(initialFeed.status.totals).toEqual({ dns: 184_000, ip: 0, browser: 0 });
    expect(initialFeed.status.latest_run?.id).toBe(11);
    expect(initialBundle.build.feed_runs["hagezi-adblock-light"]).toBe(11);
    const initialKeys = initialBundle.keys;

    // Import one new DNS entry into hagezi-adblock-light.
    const exportOne = picketJsonExport("adblock", ["||imported-one.example^"]);
    expect(demo.importRules("hagezi-adblock-light", parseList(exportOne, "adblock", initialFeed), false)).toBe(1);

    // While the triggered build is in flight, feed status already shows the new accepted run and total.
    const midBuild = demo.read();
    const feedAfterOne = midBuild.feeds.find((f) => f.id === "hagezi-adblock-light")!;
    const bundleMid = midBuild.bundles.find((b) => b.id === "block-common")!;
    expect(feedAfterOne.status.totals).toEqual({ dns: 184_001, ip: 0, browser: 0 });
    expect(feedAfterOne.status.latest_run?.id).toBe(12);
    expect(bundleMid.build.building).toBe(true);
    expect(bundleMid.behind).toBe(true);
    expect(bundleMid.keys).toBe(initialKeys);

    // Once the build completes, feed status, accepted revision, and compiled DNS totals agree.
    vi.setSystemTime(start + BUILD_MS);
    const afterBuild = demo.read();
    const bundleAfterBuild = afterBuild.bundles.find((b) => b.id === "block-common")!;
    expect(bundleAfterBuild.build.building).toBe(false);
    expect(bundleAfterBuild.behind).toBe(false);
    expect(bundleAfterBuild.build.feed_runs["hagezi-adblock-light"]).toBe(12);
    expect(bundleAfterBuild.keys).toBe(initialKeys + 1);

    // A repeated manual rebuild must preserve the updated provider count and accepted revision.
    demo.rebuild("block-common");
    vi.setSystemTime(start + 2 * BUILD_MS);
    const afterSecondBuild = demo.read();
    const bundleAfterSecondBuild = afterSecondBuild.bundles.find((b) => b.id === "block-common")!;
    expect(bundleAfterSecondBuild.build.building).toBe(false);
    expect(bundleAfterSecondBuild.behind).toBe(false);
    expect(bundleAfterSecondBuild.build.feed_runs["hagezi-adblock-light"]).toBe(12);
    expect(bundleAfterSecondBuild.keys).toBe(initialKeys + 1);

    // Importing a second DNS rule plus IP and browser rules increments compiled DNS keys by only +1.
    const exportMixed = picketJsonExport("adblock", [
      "||imported-two.example^",
      "192.0.2.0/24",
      "example.org##.promo-banner",
    ]);
    expect(demo.importRules("hagezi-adblock-light", parseList(exportMixed, "adblock", feedAfterOne), false)).toBe(3);
    vi.setSystemTime(start + 3 * BUILD_MS);
    const afterMixed = demo.read();
    const feedAfterMixed = afterMixed.feeds.find((f) => f.id === "hagezi-adblock-light")!;
    const bundleAfterMixed = afterMixed.bundles.find((b) => b.id === "block-common")!;
    expect(feedAfterMixed.status.totals).toEqual({ dns: 184_002, ip: 1, browser: 1 });
    expect(feedAfterMixed.status.latest_run?.id).toBe(13);
    expect(bundleAfterMixed.build.feed_runs["hagezi-adblock-light"]).toBe(13);
    expect(bundleAfterMixed.keys).toBe(initialKeys + 2);

    // Provider import on a feed with a held update (hagezi-adblock-pro, held run 12) avoids run-id collision
    // and stays consistent before and after accepting the held update.
    const proBefore = afterMixed.feeds.find((f) => f.id === "hagezi-adblock-pro")!;
    const proExport = picketJsonExport("adblock", ["||pro-extra.example^"]);
    expect(demo.importRules("hagezi-adblock-pro", parseList(proExport, "adblock", proBefore), false)).toBe(1);
    vi.setSystemTime(start + 4 * BUILD_MS);
    const afterProImport = demo.read();
    const proImported = afterProImport.feeds.find((f) => f.id === "hagezi-adblock-pro")!;
    const bundleAfterProImport = afterProImport.bundles.find((b) => b.id === "block-common")!;
    expect(proImported.status.totals.dns).toBe(184_001);
    expect(proImported.status.latest_run?.id).toBe(13);
    expect(proImported.status.pending_update?.in_use?.run).toBe(13);
    expect(bundleAfterProImport.build.feed_runs["hagezi-adblock-pro"]).toBe(13);
    expect(bundleAfterProImport.keys).toBe(initialKeys + 3);

    demo.decideUpdate(proImported, "accept");
    vi.setSystemTime(start + 5 * BUILD_MS);
    const afterProAccept = demo.read();
    const proAccepted = afterProAccept.feeds.find((f) => f.id === "hagezi-adblock-pro")!;
    const bundleAfterProAccept = afterProAccept.bundles.find((b) => b.id === "block-common")!;
    expect(proAccepted.status.totals.dns).toBe(73_990);
    expect(proAccepted.status.latest_run?.id).toBe(14);
    expect(bundleAfterProAccept.build.feed_runs["hagezi-adblock-pro"]).toBe(14);
    expect(bundleAfterProAccept.keys).toBe(initialKeys + 2 - 184_000 + 73_990);

    // Suricata provider feed inside a block bundle uses its actual DNS rule count, not 184,000.
    demo.createBundle({
      id: "block-suricata-test",
      name: "Suricata block test",
      purpose: "block",
      feeds: [{ feed: COMMUNITY_IDS }],
    });
    vi.setSystemTime(start + 6 * BUILD_MS);
    const idsBundleInitial = demo.read().bundles.find((b) => b.id === "block-suricata-test")!;
    expect(idsBundleInitial.keys).toBe(1);
    expect(idsBundleInitial.build.feed_runs[COMMUNITY_IDS]).toBe(11);

    const communityFeed = demo.read().feeds.find((f) => f.id === COMMUNITY_IDS)!;
    const idsImport = picketJsonExport("suricata", [
      'alert dns any any -> any any (dns.query; content:"built-ids.example"; endswith; sid:20100;)',
    ]);
    expect(demo.importRules(COMMUNITY_IDS, parseList(idsImport, "suricata", communityFeed), false)).toBe(1);
    vi.setSystemTime(start + 7 * BUILD_MS);
    demo.rebuild("block-suricata-test");
    vi.setSystemTime(start + 8 * BUILD_MS);
    const idsBundleRebuilt = demo.read().bundles.find((b) => b.id === "block-suricata-test")!;
    expect(idsBundleRebuilt.keys).toBe(2);
    expect(idsBundleRebuilt.build.feed_runs[COMMUNITY_IDS]).toBe(12);
    expect(idsBundleRebuilt.behind).toBe(false);
  });
});

describe("FeedRecords actual record kinds and placeholder filters", () => {
  it("labels imported browser and IP rules by actual kind even inside the DNS index range and keeps filter counts exact", () => {
    const demo = session();
    const light = demo.read().feeds.find((f) => f.id === "hagezi-adblock-light")!;
    const mixed = picketJsonExport("adblock", ["example.org##.imported-ad", "192.0.2.0/24"]);
    expect(demo.importRules("hagezi-adblock-light", parseList(mixed, "adblock", light), false)).toBe(2);

    render(<FeedRecordsHarness demo={demo} feedId="hagezi-adblock-light" withDetails />);

    // Verify Records by type totals agree with the feed status.
    const countsSummary = screen.getByText("Records by type").closest("details")!;
    const dds = Array.from(countsSummary.querySelectorAll("dd")).map((el) => el.textContent);
    expect(dds).toEqual(["184,000", "1", "1"]);

    // Unfiltered page 1: captured DNS, imported Browser, imported IP, and DNS placeholders all show true kinds.
    const table = screen.getByRole("table", { name: "Feed records" });
    const rowByText = (text: string) => within(table).getByText(text).closest("tr")!;
    expect(within(rowByText("||ads.example.net^")).getByText("DNS")).toBeInTheDocument();
    expect(within(rowByText("example.org##.imported-ad")).getByText("Browser")).toBeInTheDocument();
    expect(within(rowByText("192.0.2.0/24")).getByText("IP")).toBeInTheDocument();
    expect(within(rowByText("||hagezi-light-8.example^")).getByText("DNS")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1–50 of 184,002 records/)).toBeInTheDocument();

    // Filter to Browser: only the single imported browser rule matches (no duplicate placeholder).
    fireEvent.click(screen.getByRole("button", { name: "Filter records" }));
    clickFilterOption("Browser");
    expect(screen.getByText(/Showing 1 matching record/)).toBeInTheDocument();
    expect(within(table).getAllByRole("row")).toHaveLength(2); // header + 1 data row
    expect(within(table).getByText("example.org##.imported-ad")).toBeInTheDocument();

    // Switch filter to IP: only the single imported IP rule matches.
    clickFilterOption("Browser");
    clickFilterOption("IP");
    expect(screen.getByText(/Showing 1 matching record/)).toBeInTheDocument();
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getByText("192.0.2.0/24")).toBeInTheDocument();

    // Switch filter to DNS: exactly 184,000 DNS records, excluding the imported browser and IP rows.
    clickFilterOption("IP");
    clickFilterOption("DNS");
    expect(screen.getByText(/Showing 1–50 of 184,000 records/)).toBeInTheDocument();
    expect(within(table).queryByText("example.org##.imported-ad")).not.toBeInTheDocument();
    expect(within(table).queryByText("192.0.2.0/24")).not.toBeInTheDocument();
  });

  it(`combines imported rows with remaining placeholders accurately for ${PARTNER_THREATS}`, () => {
    const demo = session();
    const partner = demo.read().feeds.find((f) => f.id === PARTNER_THREATS)!;
    expect(partner.status.totals).toEqual({ dns: 3_120, ip: 0, browser: 120 });

    const mixed = picketJsonExport("adblock", ["example.org##.partner-custom", "198.51.100.0/24"]);
    expect(demo.importRules(PARTNER_THREATS, parseList(mixed, "adblock", partner), false)).toBe(2);

    render(<FeedRecordsHarness demo={demo} feedId={PARTNER_THREATS} />);
    const table = screen.getByRole("table", { name: "Feed records" });
    const rowByText = (text: string) => within(table).getByText(text).closest("tr")!;
    expect(within(rowByText("example.org##.partner-custom")).getByText("Browser")).toBeInTheDocument();
    expect(within(rowByText("198.51.100.0/24")).getByText("IP")).toBeInTheDocument();
    expect(within(rowByText("||partner-threat-list-3.example^")).getByText("DNS")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1–50 of 3,242 records/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Filter records" }));
    clickFilterOption("Browser");
    expect(screen.getByText(/Showing 1–50 of 121 records/)).toBeInTheDocument();
    expect(within(table).getByText("example.org##.partner-custom")).toBeInTheDocument();
    expect(within(table).getByText("example.org##.promo-1")).toBeInTheDocument();

    clickFilterOption("Browser");
    clickFilterOption("IP");
    expect(screen.getByText(/Showing 1 matching record/)).toBeInTheDocument();
    expect(within(table).getByText("198.51.100.0/24")).toBeInTheDocument();

    clickFilterOption("IP");
    clickFilterOption("DNS");
    expect(screen.getByText(/Showing 1–50 of 3,120 records/)).toBeInTheDocument();
  });
});

describe("MISP list type retention after deleting the last value", () => {
  it("retains the MISP type after deleting the last entry so Add still works, while requiring import when never set", () => {
    const demo = session();
    demo.createFeed({
      id: "misp-untyped",
      name: "Untyped MISP",
      format: "misp-warninglist",
      category: "security",
      enabled: true,
      provider: null,
      file: null,
    });

    // Never-set MISP list still requires an import in Settings before inline Add is allowed.
    const { unmount } = render(<FeedRecordsHarness demo={demo} feedId="misp-untyped" />);
    expect(screen.getByText("Import a MISP warning list in Settings to set the list type.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add" })).not.toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "MISP · Values" })).toBeInTheDocument();
    unmount();

    // Typed MISP list: import one hostname, delete it, apply, and verify type is retained so Add still works.
    demo.createFeed({
      id: "misp-typed",
      name: "Typed MISP",
      format: "misp-warninglist",
      category: "security",
      enabled: true,
      provider: null,
      file: null,
    });
    const initialRules = parseList(JSON.stringify({ type: "hostname", list: ["safe.example"] }), "misp-warninglist");
    demo.importRules("misp-typed", initialRules, true);

    render(<FeedRecordsHarness demo={demo} feedId="misp-typed" />);
    expect(screen.getByRole("columnheader", { name: "MISP · hostname" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("checkbox", { name: "Select safe.example" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove 1" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    const emptied = demo.read().feeds.find((f) => f.id === "misp-typed")!;
    expect(emptied.mispType).toBe("hostname");
    expect(emptied.status.totals).toEqual({ dns: 0, ip: 0, browser: 0 });
    expect(feedState(emptied, emptied.status)).toBe("empty");
    expect(screen.getByText("No records yet.")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "MISP · hostname" })).toBeInTheDocument();
    expect(screen.queryByText("Import a MISP warning list in Settings to set the list type.")).not.toBeInTheDocument();

    // Merging a different MISP type while empty is still rejected, while replacing updates the type.
    expect(() =>
      parseList(JSON.stringify({ type: "cidr", list: ["192.0.2.0/24"] }), "misp-warninglist", emptied, false),
    ).toThrow(/same MISP type/);

    // Add still works using the retained hostname type.
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    fireEvent.change(screen.getByLabelText("Rule"), { target: { value: "restored.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    expect(screen.getByText("restored.example")).toBeInTheDocument();
    const restored = demo.read().feeds.find((f) => f.id === "misp-typed")!;
    expect(restored.mispType).toBe("hostname");
    expect(restored.status.totals).toEqual({ dns: 1, ip: 0, browser: 0 });
    expect(feedState(restored, restored.status)).toBe("ok");

    // Replacing with a different MISP type updates the retained type.
    const cidrRules = parseList(JSON.stringify({ type: "cidr", list: ["192.0.2.0/24"] }), "misp-warninglist", restored, true);
    demo.importRules("misp-typed", cidrRules, true);
    const replaced = demo.read().feeds.find((f) => f.id === "misp-typed")!;
    expect(replaced.mispType).toBe("cidr");
    expect(replaced.status.totals).toEqual({ dns: 0, ip: 1, browser: 0 });
  });
});

describe("Feeds collection status labels", () => {
  it("distinguishes empty, updating, and rejected feeds from healthy current feeds using shared FEED_STATE labels", () => {
    const demo = session();
    demo.createFeed({
      id: "empty-manual",
      name: "Empty manual list",
      format: "adblock",
      category: "mixed",
      enabled: true,
      provider: null,
      file: null,
    });
    demo.createFeed({
      id: "disabled-empty",
      name: "Disabled empty list",
      format: "adblock",
      category: "mixed",
      enabled: false,
      provider: null,
      file: null,
    });
    demo.createFeed({
      id: "suricata-http-only",
      name: "HTTP IDS only",
      format: "suricata",
      category: "security",
      enabled: true,
      provider: null,
      file: null,
    });
    demo.importRules(
      "suricata-http-only",
      parseList('alert http any any -> any any (http.uri; content:"/only-http"; sid:30001;)', "suricata"),
      true,
    );
    demo.createFeed({
      id: "suricata-empty",
      name: "Empty IDS list",
      format: "suricata",
      category: "security",
      enabled: true,
      provider: null,
      file: null,
    });

    const data = demo.read();
    const emptyManual = data.feeds.find((f) => f.id === "empty-manual")!;
    expect(feedState(emptyManual, emptyManual.status)).toBe("empty");

    // Inject an updating feed and a rejected-without-failures feed to exercise every FEED_STATE branch.
    const updatingFeed = {
      ...data.feeds.find((f) => f.id === "hagezi-adblock-light")!,
      id: "updating-feed",
      name: "Updating feed",
      status: {
        ...data.feeds.find((f) => f.id === "hagezi-adblock-light")!.status,
        busy: true,
        failures: 0,
        pending_update: null,
        manual_retry_at: null,
      },
    };
    const rejectedFeed = {
      ...data.feeds.find((f) => f.id === "hagezi-adblock-light")!,
      id: "rejected-feed",
      name: "Rejected feed",
      status: {
        ...data.feeds.find((f) => f.id === "hagezi-adblock-light")!.status,
        busy: false,
        failures: 0,
        manual_retry_at: null,
        pending_update: {
          ...data.feeds.find((f) => f.id === "hagezi-adblock-pro")!.status.pending_update!,
          status: "rejected" as const,
        },
      },
    };
    const augmentedData: Data = {
      ...data,
      feeds: [...data.feeds, updatingFeed, rejectedFeed],
      providers: data.providers.map((p) => (p.id === "hagezi" ? { ...p, values: { ...p.values, enabled: "No" } } : p)),
    };

    render(
      <Collection
        page="feeds"
        data={augmentedData}
        range={preset(24)}
        rowLink={noopLink}
        zoomed={false}
        following={false}
        pause={() => {}}
        onZoom={() => {}}
        select={() => {}}
        search=""
        setListPage={() => {}}
        updateScope={() => {}}
        order={() => {}}
      />,
    );

    const statusBadge = (feedName: string) => {
      const row = screen.getByText(feedName).closest("tr")!;
      return row.querySelectorAll("td")[1]?.querySelector(".state");
    };

    // Enabled empty manual feed uses shared FEED_STATE.empty label ("No entries") with gray tone.
    const emptyBadge = statusBadge("Empty manual list");
    expect(emptyBadge).toHaveTextContent(FEED_STATE.empty.label);
    expect(emptyBadge).toHaveClass("gray");
    expect(emptyBadge).not.toHaveClass("green");

    // Updating feed uses shared FEED_STATE.busy label ("Updating now") with blue tone.
    const busyBadge = statusBadge("Updating feed");
    expect(busyBadge).toHaveTextContent(FEED_STATE.busy.label);
    expect(busyBadge).toHaveClass("blue");
    expect(busyBadge).not.toHaveClass("green");

    // Rejected feed uses shared FEED_STATE.rejected label ("Update rejected") with red tone.
    const rejectedBadge = statusBadge("Rejected feed");
    expect(rejectedBadge).toHaveTextContent(FEED_STATE.rejected.label);
    expect(rejectedBadge).toHaveClass("red");

    // Healthy populated feed remains "Up to date" with green tone.
    const healthyBadge = statusBadge("Manual block");
    expect(healthyBadge).toHaveTextContent(FEED_STATE.ok.label);
    expect(healthyBadge).toHaveClass("green");

    // Disabled empty feed remains "Disabled".
    const disabledBadge = statusBadge("Disabled empty list");
    expect(disabledBadge).toHaveTextContent("Disabled");
    expect(disabledBadge).toHaveClass("gray");

    // Nothing checks the feeds of a disabled provider, which are up to date otherwise.
    const ofDisabledProvider = statusBadge("HaGeZi Light");
    expect(ofDisabledProvider).toHaveTextContent("Provider disabled");
    expect(ofDisabledProvider).toHaveClass("gray");

    // Suricata feed with original signatures only is "Up to date"; an empty Suricata feed is "No entries".
    const httpIdsBadge = statusBadge("HTTP IDS only");
    expect(httpIdsBadge).toHaveTextContent(FEED_STATE.ok.label);
    expect(httpIdsBadge).toHaveClass("green");

    const emptyIdsBadge = statusBadge("Empty IDS list");
    expect(emptyIdsBadge).toHaveTextContent(FEED_STATE.empty.label);
    expect(emptyIdsBadge).toHaveClass("gray");
  });
});
