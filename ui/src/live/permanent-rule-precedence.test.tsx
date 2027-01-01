import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { applyEvent } from "@/api/events";
import type { BundleDef, Explanation, FeedDef, ProfileDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { CHECKS_EVERY_ANSWER } from "@/features/check/preview";
import { mockApi, reply, type Call } from "@/test/mock-api";
import {
  LivePermanentRule,
  resolveLivePermanentRuleDestinations,
} from "./permanent-rule";
import { LiveProvider, useLiveSession } from "./provider";
import { LiveQueryInspector } from "./query-inspector";
import type { Go, SelectTab } from "../../console/routes";

function ToastProbe() {
  const { toast } = useLiveSession();
  return toast ? <output>{toast}</output> : null;
}

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }),
  list: () => {},
});
const noopTab: SelectTab = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }),
});

function makeExplanation(
  bundle: string,
  name: string,
  outcome: unknown,
  matches: Explanation["matches"] = [],
  blockCancelledIn: string[] = [],
): Explanation {
  return {
    bundle,
    name,
    outcome,
    step: outcome === "none" ? null : "query",
    built: "same",
    feed_runs: {},
    represents: { kind: "current_feeds", head: null, built_at: null },
    matches,
    partial: false,
    rewrite_order_unknown: false,
    block_cancelled_in: blockCancelledIn,
    allow_cancelled_by: [],
    allow_leaves_answer: false,
  };
}

function makeFixtureEntities() {
  const feeds: FeedDef[] = [
    { id: "manual-block", name: "Manual block", format: "adblock", enabled: true },
    { id: "canaries", name: "Canaries", format: "adblock", enabled: true },
    { id: "kids-video", name: "Video sites", format: "adblock", enabled: true },
    { id: "kids-social", name: "Social networks", format: "adblock", enabled: true },
    { id: "late-manual", name: "Late manual", format: "adblock", enabled: true },
  ];
  const bundles: BundleDef[] = [
    {
      id: "block-common",
      name: "Common blocks",
      purpose: "block",
      feeds: [{ feed: "manual-block" }, { feed: "canaries" }],
    },
    {
      id: "block-kids",
      name: "Kids: video and social",
      purpose: "block",
      feeds: [{ feed: "kids-video" }, { feed: "kids-social" }],
    },
    {
      id: "block-late",
      name: "Late blocks",
      purpose: "block",
      feeds: [{ feed: "late-manual" }],
    },
  ];
  const profiles: ProfileDef[] = [
    { id: "default", name: "Default", allow: [], block: ["block-common"] },
    { id: "kids", name: "Kids", allow: [], block: ["block-common", "block-kids", "block-late"] },
  ];
  return { feeds, bundles, profiles };
}

function makeRewriteLogDetail(id = "2026121915_e-home_boot1_99") {
  return {
    id,
    ts: "2026-12-19T15:00:00Z",
    edge: "e-home",
    boot: "boot1",
    seq: 99,
    listener: "lan",
    proto: "udp",
    source_addr: "192.0.2.25",
    device: "aa:bb:cc:dd:ee:42",
    device_key: "mac:aa:bb:cc:dd:ee:42",
    mac: "aa:bb:cc:dd:ee:42",
    network: "net-lan",
    profile: "kids",
    selected: "network_profile",
    assignment: null,
    refusal: null,
    ctag: "kids",
    qname: "search.example.com",
    qtype: "A",
    rcode: "NOERROR",
    decision: "rewrite",
    reason: { step: 3, kind: "bundle", bundle: "block-kids", stage: "query" },
    answers: ["198.51.100.10"],
    cname: ["safe.example.com"],
    targets: [],
    tc: false,
    do: false,
    truncated: false,
    answer_missing: false,
    incomplete: false,
    answer_id: null,
    wire_check: null,
    cold_check: null,
    cold_unchecked: [],
    context: {
      profile_selection: { listener: "lan", reason: "network_profile" },
      policy: {
        edge_config: null,
        edge_config_recorded: null,
        bundles: {
          "block-kids": { head: "0123456789abcdef", recorded: "0123456789abcdef", partial: false },
        },
      },
      since: { profile_changed: false, bundle_changed: [], complete: true },
    },
    response: {
      incomplete: false,
      approximate: false,
      records: ["search.example.com. 10 IN CNAME safe.example.com."],
      decoded: null,
    },
    answer: null,
    attribution: null,
    would_blocks: [],
    lookups: [],
    trace: null,
    async_waterfall: null,
  };
}

describe("live permanent-rule rewrite precedence model (#1102)", () => {
  it("keeps effective earlier-bundle destinations, excludes same/later destinations and a feed whose own exception would cancel the rule, and honors decisive feed attribution", () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    const log = {
      profile: "kids",
      decision: "rewrite",
      qtype: "A",
      reason: { bundle: "block-kids" },
    };
    const rewriteExplain = makeExplanation(
      "block-kids",
      "search.example.com",
      { rewrite: { cname: "safe.example.com" } },
      [
        { feed: "kids-social", line: 2, role: { overridden: "rewrite_exception" }, rule: "||search.example.com^$dnsrewrite=old.example" },
        { feed: "kids-video", line: 5, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" },
      ],
    );

    const res = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log,
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "none"),
        "block-kids": rewriteExplain,
        "block-late": makeExplanation("block-late", "search.example.com", "none"),
      },
    });
    expect(res.choices.map((c) => c.feed.id)).toEqual(["manual-block", "canaries"]);
    expect(res.overridden.map((c) => c.feed.id)).toEqual(["kids-video", "kids-social", "late-manual"]);
    expect(res.rewrite?.bundleId).toBe("block-kids");
    expect(res.rewrite?.feedName).toBe("Video sites");

    // manual-block's own exception would cancel a block added to it; another feed's block stands.
    const exempt = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log,
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "none", [
          { feed: "manual-block", line: 1, role: "also_matched", rule: "@@||search.example.com^" },
        ], ["manual-block"]),
        "block-kids": rewriteExplain,
        "block-late": makeExplanation("block-late", "search.example.com", "none"),
      },
    });
    expect(exempt.choices.map((c) => c.feed.id)).toEqual(["canaries"]);
    expect(exempt.cancelled.map((c) => c.feed.id)).toEqual(["manual-block"]);
    expect(exempt.overridden.map((c) => c.feed.id)).toEqual(["kids-video", "kids-social", "late-manual"]);

    // An exception that a `$badfilter` cancels is not in force: Core names no feed, and the feed is offered.
    const off = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log,
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "none", [
          { feed: "manual-block", line: 1, role: { overridden: "badfilter" }, rule: "@@||search.example.com^" },
        ]),
        "block-kids": rewriteExplain,
      },
    });
    expect(off.choices.map((c) => c.feed.id)).toEqual(["manual-block", "canaries"]);
    expect(off.cancelled).toEqual([]);

    // Without a rewrite too, a feed whose own rules cancel the block in every bundle of the profile is left out.
    const noRewrite = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log: { ...log, decision: "allow" },
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "none", [], ["manual-block"]),
        "block-kids": makeExplanation("block-kids", "search.example.com", "none"),
      },
    });
    expect(noRewrite.rewrite).toBeNull();
    expect(noRewrite.choices.map((c) => c.feed.id)).toEqual(["canaries", "kids-video", "kids-social", "late-manual"]);
    expect(noRewrite.cancelled.map((c) => c.feed.id)).toEqual(["manual-block"]);

    // An earlier bundle already blocking keeps earlier destinations eligible and still excludes rewriting/later ones.
    const earlierBlock = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log,
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "block"),
        "block-kids": rewriteExplain,
      },
    });
    expect(earlierBlock.choices.map((c) => c.feed.id)).toEqual(["manual-block", "canaries"]);
    expect(earlierBlock.overridden.map((c) => c.feed.id)).toEqual(["kids-video", "kids-social", "late-manual"]);

    // Feed that is IP-only in block-common and DNS in block-kids does not beat block-kids for DNS targets.
    const ipOnlyEarlierBundles: BundleDef[] = [
      { id: "block-common", name: "Common blocks", purpose: "block", feeds: [{ feed: "manual-block", rule_types: ["ip"] }] },
      { id: "block-kids", name: "Kids: video and social", purpose: "block", feeds: [{ feed: "manual-block", rule_types: ["dns"] }, { feed: "kids-video" }] },
    ];
    const ipOnlyRes = resolveLivePermanentRuleDestinations({
      feeds,
      bundles: ipOnlyEarlierBundles,
      profiles,
      action: "block",
      log,
      ruleType: "dns",
      explanations: {
        "block-common": makeExplanation("block-common", "search.example.com", "none"),
        "block-kids": rewriteExplain,
      },
    });
    expect(ipOnlyRes.choices).toEqual([]);
    expect(ipOnlyRes.overridden.map((c) => c.feed.id)).toEqual(["manual-block", "kids-video"]);
  });

  it("matches Core host-mapping precedence (same/earlier bundle beats host_mapping; later bundle is overridden only when mapping rewrites)", () => {
    const { feeds, bundles } = makeFixtureEntities();
    const mappingExplain = makeExplanation(
      "block-kids",
      "mapped.example.com",
      { host_mapping: ["192.0.2.9"] },
      [{ feed: "kids-video", line: 1, role: "decisive", rule: "192.0.2.9 mapped.example.com" }],
    );
    const explanations = {
      "block-common": makeExplanation("block-common", "mapped.example.com", "none"),
      "block-kids": mappingExplain,
      "block-late": makeExplanation("block-late", "mapped.example.com", "none"),
    };

    // With null_ip (default) and qtype A, host_mapping rewrites: earlier and same bundle beat it; later bundle does not.
    const nullIpProfiles: ProfileDef[] = [
      { id: "kids", name: "Kids", block_response: { type: "null_ip" }, block: ["block-common", "block-kids", "block-late"] },
    ];
    const nullIpRes = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles: nullIpProfiles,
      action: "block",
      log: { profile: "kids", qtype: "A", decision: "rewrite" },
      ruleType: "dns",
      explanations,
    });
    expect(nullIpRes.rewrite?.kind).toBe("host_mapping");
    expect(nullIpRes.choices.map((c) => c.feed.id)).toEqual(["manual-block", "canaries", "kids-video", "kids-social"]);
    expect(nullIpRes.overridden.map((c) => c.feed.id)).toEqual(["late-manual"]);

    // With nxdomain block_response or mismatched AAAA query, host_mapping already blocks rather than rewriting.
    const nxProfiles: ProfileDef[] = [
      { id: "kids", name: "Kids", block_response: { type: "nxdomain" }, block: ["block-common", "block-kids", "block-late"] },
    ];
    const nxRes = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles: nxProfiles,
      action: "block",
      log: { profile: "kids", qtype: "A" },
      ruleType: "dns",
      explanations,
    });
    expect(nxRes.rewrite).toBeNull();
    expect(nxRes.overridden).toEqual([]);

    const aaaaRes = resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles: nullIpProfiles,
      action: "block",
      log: { profile: "kids", qtype: "AAAA" },
      ruleType: "dns",
      explanations,
    });
    expect(aaaaRes.rewrite).toBeNull();
    expect(aaaaRes.overridden).toEqual([]);
  });
});

describe("permanent block in a feed that an allow bundle holds too", () => {
  const feeds: FeedDef[] = [
    { id: "both", name: "Both ways", format: "adblock", enabled: true },
    { id: "manual-block", name: "Manual block", format: "adblock", enabled: true },
  ];
  const bundles: BundleDef[] = [
    { id: "deny", name: "Deny", purpose: "block", feeds: [{ feed: "both" }, { feed: "manual-block" }] },
    { id: "names", name: "Names", purpose: "allow", feeds: [{ feed: "both", rule_types: ["dns"] }] },
  ];
  const profiles: ProfileDef[] = [
    { id: "home", name: "Home", allow: [], block: ["deny"] },
    { id: "kids", name: "Kids", allow: ["names"], block: ["deny"] },
  ];
  const offered = (profile: string | undefined, ruleType: "dns" | "ip") =>
    resolveLivePermanentRuleDestinations({
      feeds,
      bundles,
      profiles,
      action: "block",
      log: profile ? { profile } : undefined,
      ruleType,
    }).choices.map((c) => [c.feed.id, c.effectiveBundles, c.effectiveProfiles]);

  it("offers it only where the line blocks for the profile, with the reach Core checks", () => {
    const plain = ["manual-block", ["deny"], ["home", "kids"]];
    expect(offered("kids", "dns")).toEqual([plain]);
    expect(offered("home", "dns")).toEqual([plain, ["both", ["deny", "names"], ["home", "kids"]]]);
    expect(offered(undefined, "dns")).toEqual([plain, ["both", ["deny", "names"], ["home", "kids"]]]);
    // The allow bundle takes no addresses from the feed.
    expect(offered("kids", "ip")).toEqual([plain, ["both", ["deny"], ["home", "kids"]]]);
  });

  it("shows whom the line allows the name for, and refuses once another profile uses the allow bundle", async () => {
    const guests: ProfileDef = { id: "guests", name: "Guests", allow: [], block: ["deny"] };
    let guestAllow: string[] = [];
    const api = mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds.slice(0, 1), next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        body: () => ({ items: [...profiles, { ...guests, allow: guestAllow }], next_cursor: null }),
      },
      { method: "GET", path: "/bundles/deny/explain", body: makeExplanation("deny", "target.example", "none") },
    ]);
    render(
      <LiveProvider queryClient={makeQueryClient({ retry: false })}>
        <LivePermanentRule action="block" name="target.example" log={{ profile: "home", decision: "allow", qtype: "A" }} />
      </LiveProvider>,
    );
    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    const label = await screen.findByText("Allows the name instead in");
    expect(label.closest("dl")).toHaveTextContent(/Names.*Kids/);

    const blocked = screen.getByText("Blocks the name for").closest("dl");
    expect(blocked).toHaveTextContent(/Deny.*Home, Guests/);
    expect(blocked).not.toHaveTextContent("Kids");

    guestAllow = ["names"];
    await waitFor(() => expect(screen.getByRole("button", { name: "Add block rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/use the allow bundle Names changed.*allows the name/);
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });
});

describe("permanent allow that another feed's $badfilter rule cancels", () => {
  const feeds: FeedDef[] = [
    { id: "mine", name: "My allows", format: "adblock", enabled: true },
    { id: "shared", name: "Shared allows", format: "adblock", enabled: true, provider: "http" },
  ];
  const bundles: BundleDef[] = [
    { id: "ok", name: "Allowed", purpose: "allow", feeds: [{ feed: "mine" }, { feed: "shared" }] },
  ];
  const profiles: ProfileDef[] = [{ id: "home", name: "Home", allow: ["ok"], block: [] }];
  const rule = { feed: "shared", rule: "@@||shop.example^$badfilter", line: 7 };

  async function openDialog(explain: unknown, content = "", reason?: unknown) {
    const api = mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      { method: "GET", path: "/bundles/ok/explain", body: explain },
      { method: "GET", path: "/feeds/mine/file", body: { content, version: "v1" } },
      { method: "POST", path: "/feeds/mine/file/lines", body: { changed: true, version: "v2", warnings: [] } },
    ]);
    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <ToastProbe />
        <LivePermanentRule
          action="allow"
          name="shop.example"
          log={{ profile: "home", decision: "block", qname: "www.shop.example", qtype: "AAAA", reason }}
          flagged={new Set(["bad.example"])}
        />
      </LiveProvider>,
    );
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Allow permanently" })).toHaveAttribute("aria-haspopup", "dialog"),
    );
    expect(api.calls.some((c: Call) => c.path.endsWith("/explain"))).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Allow permanently" }));
    await waitFor(() => expect(screen.queryByText(/^Checking/)).toBeNull());
    return { api, qc };
  }

  it("names the rule before the save, and still adds the allow", async () => {
    const explanation = makeExplanation("ok", "www.shop.example", "none");
    const { api } = await openDialog({ ...explanation, allow_cancelled_by: [rule] });
    expect(await screen.findByText("Another rule cancels this one")).toBeInTheDocument();
    expect(screen.getByText("You can still add the rule.")).toBeInTheDocument();
    expect(screen.getByRole("listitem")).toHaveTextContent("@@||shop.example^$badfilter in Shared allows (line 7)");
    const asked = api.calls.find((c: Call) => c.path.endsWith("/explain"));
    expect(Object.fromEntries(asked?.query ?? [])).toEqual({
      name: "www.shop.example",
      block: "shop.example",
      qtype: "AAAA",
    });
    fireEvent.click(screen.getByRole("button", { name: "Add allow rule" }));
    expect(await screen.findByText("Rule added to My allows")).toBeInTheDocument();
    const saved = api.calls.find((c: Call) => c.method === "POST");
    expect(saved?.body).toEqual({ lines: ["@@||shop.example^"] });
  });

  it("asks again when a feed changes, without holding the save", async () => {
    const explanation = makeExplanation("ok", "www.shop.example", "none");
    let rules: Explanation["allow_cancelled_by"] = [];
    const { qc } = await openDialog(() => ({ ...explanation, allow_cancelled_by: rules }));
    rules = [rule];
    act(() => applyEvent(qc, { type: "feed_run", data: { runs: [{ feed: "shared", run: 2 }], runs_truncated: false } }));
    expect(screen.getByRole("button", { name: "Add allow rule" })).toBeEnabled();
    expect(await screen.findByText("Another rule cancels this one")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Another rule cancels this one");
  });

  it("says nothing when no rule cancels it", async () => {
    await openDialog(makeExplanation("ok", "www.shop.example", "none"));
    expect(screen.getByRole("button", { name: "Add allow rule" })).toBeEnabled();
    expect(screen.queryByText("Another rule cancels this one")).toBeNull();
  });

  it("says that it doesn't allow a checked answer, and which (#2433)", async () => {
    const explanation = { ...makeExplanation("ok", "www.shop.example", "none"), allow_leaves_answer: true };
    const { api } = await openDialog(explanation, "", { step: 5, stage: "cname", value: "tracker.bad.example" });
    expect(screen.getByText("This rule doesn't allow the answer")).toBeInTheDocument();
    expect(screen.getByText(CHECKS_EVERY_ANSWER)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "blocked for tracker[.]bad[.]example, a name the answer pointed to (CNAME). It stays blocked unless another rule",
    );
    expect(screen.getByRole("button", { name: "Add allow rule" })).toBeEnabled();
    const asked = api.calls.find((c: Call) => c.path.endsWith("/explain"));
    expect(asked?.query.get("profile")).toBe("home");
    expect(asked?.query.get("answer")).toBe("tracker.bad.example");
  });

  it("doesn't offer to add a rule that is there already", async () => {
    const explanation = makeExplanation("ok", "www.shop.example", "none");
    await openDialog({ ...explanation, allow_cancelled_by: [rule] }, "@@||shop.example^\n");
    expect(await screen.findByText("Rule already in this feed")).toBeInTheDocument();
    expect(screen.getByText("Another rule cancels this one")).toBeInTheDocument();
    expect(screen.queryByText("You can still add the rule.")).toBeNull();
  });

  it("says that it could not check, and still offers the save", async () => {
    await openDialog(() => reply(500, { error: { code: "internal", message: "no database" } }));
    expect(await screen.findByText("Could not check whether another rule cancels this one")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add allow rule" })).toBeEnabled();
  });
});

describe("live query inspector and permanent-rule Block rewrite precedence (#1102)", () => {
  it("forwards query context to Explain, keeps earlier-bundle destinations, excludes overridden ones, and appends to effective destination", async () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    const detail = makeRewriteLogDetail();
    const api = mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "search.example.com", "none"),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation(
          "block-kids",
          "search.example.com",
          { rewrite: { cname: "safe.example.com" } },
          [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
        ),
      },
      {
        method: "GET",
        path: "/bundles/block-late/explain",
        body: makeExplanation("block-late", "search.example.com", "none"),
      },
      {
        method: "POST",
        path: "/feeds/manual-block/file/lines",
        body: { version: "v2", saved_at: "2026-12-19T15:05:00Z", changed: true, warnings: [] },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <LiveQueryInspector
          recordId={detail.id}
          tab="Overview"
          setTab={noopTab}
          go={noopGo}
          dismiss={() => {}}
        />
      </LiveProvider>,
    );

    let blockBtn: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Block" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      blockBtn = btn;
    });

    // Verify explain calls received the full query context and stopped at block-kids without needing block-late.
    const commonExplain = api.calls.find((c) => c.path === "/bundles/block-common/explain");
    const kidsExplain = api.calls.find((c) => c.path === "/bundles/block-kids/explain");
    expect(commonExplain?.query.get("name")).toBe("search.example.com");
    expect(commonExplain?.query.get("qtype")).toBe("A");
    expect(commonExplain?.query.get("source_addr")).toBe("192.0.2.25");
    expect(commonExplain?.query.get("client")).toBe("aa:bb:cc:dd:ee:42");
    expect(commonExplain?.query.get("tags")).toBe("kids");
    expect(kidsExplain).toBeDefined();
    expect(api.calls.some((c) => c.path === "/bundles/block-late/explain")).toBe(false);

    fireEvent.click(blockBtn!);
    expect(await screen.findByText("||search.example.com^")).toBeInTheDocument();
    expect(screen.getByText(/Only feeds checked before Kids: video and social can override/)).toBeInTheDocument();

    // Destination picker keeps effective earlier feeds and excludes same/later-bundle feeds.
    fireEvent.click(screen.getByRole("button", { name: "Change" }));
    fireEvent.click(screen.getByRole("combobox", { name: "Manual feed" }));
    expect(screen.getByRole("option", { name: "Manual block" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Canaries" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "Video sites" })).toBeNull();
    expect(screen.queryByRole("option", { name: "Social networks" })).toBeNull();
    expect(screen.queryByRole("option", { name: "Late manual" })).toBeNull();
    fireEvent.click(screen.getByRole("option", { name: "Manual block" }));

    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    await waitFor(() => {
      const post = api.calls.find((c) => c.method === "POST" && c.path === "/feeds/manual-block/file/lines");
      expect(post?.body).toEqual({ lines: ["||search.example.com^"] });
      expect(post?.query.get("expect_action")).toBe("block");
      expect(post?.query.get("expect_rule_type")).toBe("dns");
      expect(post?.query.get("expect_bundles")).toBe("block-common");
      expect(post?.query.get("expect_profiles")).toBe("default,kids");
    });
  });

  it("disables Block and explains editing the rewrite rule when only same-bundle or later-bundle destinations exist", async () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    // Case 1: Earlier-bundle manual feeds disabled -> only same/later-bundle feeds remain.
    const disabledEarlierFeeds = feeds.map((f) =>
      f.id === "manual-block" || f.id === "canaries" ? { ...f, enabled: false } : f,
    );
    const api1 = mockApi([
      { method: "GET", path: "/feeds", body: { items: disabledEarlierFeeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "search.example.com", "none"),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation(
          "block-kids",
          "search.example.com",
          { rewrite: { cname: "safe.example.com" } },
          [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
        ),
      },
    ]);

    const qc1 = makeQueryClient({ retry: false });
    const { unmount } = render(
      <LiveProvider queryClient={qc1}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A", reason: { bundle: "block-kids" } }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(api1.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true));
    const btn1 = screen.getByRole("button", { name: "Block" });
    expect(btn1).toHaveAttribute("aria-disabled", "true");
    act(() => btn1.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /The rewrite rule in Video sites \(Kids: video and social\) takes precedence.*Edit or remove that rewrite rule in Video sites instead/,
    );
    fireEvent.click(btn1);
    expect(screen.queryByRole("button", { name: "Add block rule" })).toBeNull();
    expect(api1.calls.some((c) => c.method === "POST")).toBe(false);
    unmount();

    // Case 2: Rewriting bundle is ordered first -> later block-common destination is overridden too.
    const reorderedProfiles: ProfileDef[] = [
      { id: "kids", name: "Kids", allow: [], block: ["block-kids", "block-common"] },
    ];
    const api2 = mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: reorderedProfiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation(
          "block-kids",
          "search.example.com",
          { rewrite: { cname: "safe.example.com" } },
          [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
        ),
      },
    ]);

    const qc2 = makeQueryClient({ retry: false });
    const { unmount: unmount2 } = render(
      <LiveProvider queryClient={qc2}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A", reason: { bundle: "block-kids" } }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(api2.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true));
    expect(api2.calls.some((c) => c.path === "/bundles/block-common/explain")).toBe(false);
    const btn2 = screen.getByRole("button", { name: "Block" });
    expect(btn2).toHaveAttribute("aria-disabled", "true");
    act(() => btn2.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /The rewrite rule in Video sites \(Kids: video and social\) takes precedence/,
    );
    unmount2();

    // Case 3: No compatible manual feed covers the profile -> generic missing-feed message without Explain calls.
    const allDisabled = feeds.map((f) => ({ ...f, enabled: false }));
    const api3 = mockApi([
      { method: "GET", path: "/feeds", body: { items: allDisabled, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
    ]);

    const qc3 = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc3}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A", reason: { bundle: "block-kids" } }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(api3.calls.some((c) => c.path === "/profiles")).toBe(true));
    const btn3 = screen.getByRole("button", { name: "Block" });
    expect(btn3).toHaveAttribute("aria-disabled", "true");
    act(() => btn3.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      "No compatible enabled manual Adblock feed can block this name for this profile.",
    );
    expect(api3.calls.some((c) => c.path.endsWith("/explain"))).toBe(false);
  });

  it("rechecks precedence on submit if profile block order or earlier exceptions change, and transitions back to disabled on Cancel", async () => {
    const { feeds, bundles } = makeFixtureEntities();
    let kidsBlockOrder = ["block-common", "block-kids"];
    let commonCancels: string[] = [];

    const api = mockApi([
      { method: "GET", path: "/feeds", body: () => ({ items: feeds, next_cursor: null }) },
      { method: "GET", path: "/bundles", body: () => ({ items: bundles, next_cursor: null }) },
      {
        method: "GET",
        path: "/profiles",
        body: () => ({
          items: [
            { id: "default", name: "Default", allow: [], block: ["block-common"] },
            { id: "kids", name: "Kids", allow: [], block: kidsBlockOrder },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: () => makeExplanation("block-common", "search.example.com", "none", [], commonCancels),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: () =>
          makeExplanation(
            "block-kids",
            "search.example.com",
            { rewrite: { cname: "safe.example.com" } },
            [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
          ),
      },
      {
        method: "POST",
        path: "/feeds/manual-block/file/lines",
        body: { version: "v2", saved_at: "2026-12-19T15:05:00Z", changed: true, warnings: [] },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{
            profile: "kids",
            decision: "rewrite",
            qtype: "A",
            source_addr: "192.0.2.25",
            device: "aa:bb:cc:dd:ee:42",
            ctag: "kids",
            reason: { bundle: "block-kids" },
          }}
        />
      </LiveProvider>,
    );

    let trigger: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Block" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      trigger = btn;
    });
    fireEvent.click(trigger!);
    expect(await screen.findByRole("button", { name: "Add block rule" })).toBeEnabled();

    // Reorder profile.block on Core while the dialog is open before submitting.
    const explainCountBeforeSubmit = api.calls.filter((c) => c.path.endsWith("/explain")).length;
    kidsBlockOrder = ["block-kids", "block-common"];
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /The rewrite rule in Video sites \(Kids: video and social\) now takes precedence over Manual block/,
    );
    const recheckExplain = api.calls
      .slice(explainCountBeforeSubmit)
      .find((c) => c.path === "/bundles/block-kids/explain");
    expect(recheckExplain?.query.get("qtype")).toBe("A");
    expect(recheckExplain?.query.get("source_addr")).toBe("192.0.2.25");
    expect(recheckExplain?.query.get("client")).toBe("aa:bb:cc:dd:ee:42");
    expect(recheckExplain?.query.get("tags")).toBe("kids");
    expect(api.calls.some((c: Call) => c.method === "POST")).toBe(false);
    expect(screen.getByRole("button", { name: "Add block rule" })).toBeDisabled();

    // Closing the dialog transitions cleanly back to the disabled Block trigger.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Add block rule" })).toBeNull());
    const disabledTrigger = screen.getByRole("button", { name: "Block" });
    expect(disabledTrigger).toHaveAttribute("aria-disabled", "true");
    act(() => disabledTrigger.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /The rewrite rule in Video sites \(Kids: video and social\) takes precedence/,
    );

    // Also verify an exception added to the destination itself blocks submit.
    kidsBlockOrder = ["block-common", "block-kids"];
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });
    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    expect(await screen.findByRole("button", { name: "Add block rule" })).toBeEnabled();

    commonCancels = ["manual-block"];
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /Manual block has an exception or \$badfilter rule for this name, which cancels a block added to the same feed/,
    );
    expect(api.calls.some((c: Call) => c.method === "POST")).toBe(false);
  });

  it("warns, and still adds the rule, when a block bundle's patterns weren't checked for a rewrite", async () => {
    const { feeds, bundles } = makeFixtureEntities();
    mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Kids", allow: [], block: ["block-common"] }], next_cursor: null } },
      { method: "GET", path: "/feeds/manual-block/file", body: { content: "", version: "v1" } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: { ...makeExplanation("block-common", "search.example.com", "none"), partial: true },
      },
    ]);
    render(
      <LiveProvider queryClient={makeQueryClient({ retry: false })}>
        <LivePermanentRule action="block" name="search.example.com" log={{ profile: "kids", decision: "allow", qtype: "A" }} />
      </LiveProvider>,
    );
    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    expect(await screen.findByText(/too many wildcard and regular expression rules/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add block rule" })).toBeEnabled();
  });

  it("says why the only manual feed won't work when its own exception lets an allowed name pass (#1768)", async () => {
    const { feeds, bundles } = makeFixtureEntities();
    mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds.filter((f) => f.id === "manual-block"), next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Kids", allow: [], block: ["block-common"] }], next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: { ...makeExplanation("block-common", "search.example.com", "none", [], ["manual-block"]), partial: true },
      },
    ]);
    render(
      <LiveProvider queryClient={makeQueryClient({ retry: false })}>
        <LivePermanentRule action="block" name="search.example.com" log={{ profile: "kids", decision: "allow", qtype: "A" }} />
      </LiveProvider>,
    );
    await waitFor(() => {
      const button = screen.getByRole("button", { name: "Block" });
      act(() => button.focus());
      expect(screen.getByRole("tooltip")).toHaveTextContent(
        /Manual block has an exception or \$badfilter rule for this name.*None of them was checked/,
      );
    });
    expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-disabled", "true");
  });

  it("skips 404 bundles during Explain and fails closed when Explain returns a server error", async () => {
    const { feeds, bundles } = makeFixtureEntities();
    const profiles: ProfileDef[] = [
      { id: "kids", name: "Kids", allow: [], block: ["block-common", "block-kids"] },
    ];

    // 404 on block-common (deleted bundle) is skipped so block-kids rewrite is still detected.
    const api404 = mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "no such bundle" } }),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation(
          "block-kids",
          "search.example.com",
          { rewrite: { cname: "safe.example.com" } },
          [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
        ),
      },
    ]);

    const qc404 = makeQueryClient({ retry: false });
    const { unmount } = render(
      <LiveProvider queryClient={qc404}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A" }}
        />
      </LiveProvider>,
    );
    await waitFor(() => expect(api404.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true));
    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    unmount();

    // 500 error on block-common fails closed instead of guessing there is no rewrite.
    const api500 = mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        refuses: true,
        body: () => reply(500, { error: { code: "internal", message: "explain unavailable" } }),
      },
    ]);

    const qc500 = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc500}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A" }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(api500.calls.some((c) => c.path === "/bundles/block-common/explain")).toBe(true));
    const btn = screen.getByRole("button", { name: "Block" });
    expect(btn).toHaveAttribute("aria-disabled", "true");
    act(() => btn.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /Could not check active rewrite rules for Common blocks: explain unavailable/,
    );
  });

  it("checks current rewrite and host-mapping precedence for recorded allow queries while preserving the historical decision (#1300)", async () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    const detail = {
      ...makeRewriteLogDetail("2026121915_e-home_boot1_101"),
      qname: "allowed.example.com",
      decision: "allow",
      reason: { step: 2, kind: "allow", bundle: null, stage: "query" },
      cname: [],
    };
    const manualLines = ["||existing.example.com^"];
    let commonOutcome: unknown = "none";
    let kidsOutcome: unknown = { rewrite: { cname: "safe.example.com" } };
    let kidsMatches: Explanation["matches"] = [
      { feed: "kids-video", line: 4, role: "decisive", rule: "||allowed.example.com^$dnsrewrite=safe.example.com" },
    ];
    let failExplain = false;

    const api = mockApi([
      { method: "GET", path: `/logs/${detail.id}`, body: detail },
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        refuses: true,
        body: () =>
          failExplain
            ? reply(500, { error: { code: "internal", message: "explain unavailable" } })
            : makeExplanation("block-common", "allowed.example.com", commonOutcome),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: () => makeExplanation("block-kids", "allowed.example.com", kidsOutcome, kidsMatches),
      },
      {
        method: "POST",
        path: "/feeds/manual-block/file/lines",
        body: (c: Call) => {
          const incoming = ((c.body as { lines?: string[] }).lines ?? []).map((l) => l.trim());
          let changed = false;
          for (const line of incoming) {
            if (!manualLines.includes(line)) {
              manualLines.push(line);
              changed = true;
            }
          }
          return { version: changed ? "v2" : "v1", saved_at: "2026-12-19T15:05:00Z", changed, warnings: [] };
        },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    const { unmount } = render(
      <LiveProvider queryClient={qc}>
        <LiveQueryInspector
          recordId={detail.id}
          tab="Overview"
          setTab={noopTab}
          go={noopGo}
          dismiss={() => {}}
        />
      </LiveProvider>,
    );

    let trigger: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Block" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      trigger = btn;
    });
    // Historical recorded decision remains Allowed while Block checks current precedence.
    expect(screen.getAllByText("Allowed").length).toBeGreaterThan(0);
    expect(api.calls.some((c) => c.path === "/bundles/block-common/explain")).toBe(true);
    expect(api.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true);

    // Only earlier-bundle feeds are offered; same/later feeds overridden by the new rewrite are excluded.
    fireEvent.click(trigger!);
    expect(await screen.findByText(/Only feeds checked before Kids: video and social can override/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Change" }));
    fireEvent.click(screen.getByRole("combobox", { name: "Manual feed" }));
    expect(screen.getByRole("option", { name: "Manual block" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "Video sites" })).toBeNull();
    expect(screen.queryByRole("option", { name: "Late manual" })).toBeNull();
    fireEvent.click(screen.getByRole("option", { name: "Manual block" }));

    // A failed Explain check during submit recheck refuses the write without calling POST.
    failExplain = true;
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /Could not check active rewrite rules for Common blocks: explain unavailable/,
    );
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);

    // A rewrite added to the same bundle while the dialog is open overrides Manual block before submit.
    failExplain = false;
    commonOutcome = { rewrite: { cname: "override.example.com" } };
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /The rewrite rule in Common blocks now takes precedence over Manual block/,
    );
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);

    // Recovering to no blocking override allows saving once, and a repeat submit does not duplicate the rule.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    commonOutcome = "none";
    await qc.invalidateQueries({ queryKey: ["bundles", "rewrite-precedence"] });
    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add block rule" }));
    await waitFor(() => expect(manualLines).toEqual(["||existing.example.com^", "||allowed.example.com^"]));

    // Re-opening and submitting again when the rule already exists keeps one line in the file.
    await waitFor(() => expect(screen.queryByRole("button", { name: "Add block rule" })).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add block rule" }));
    await waitFor(() =>
      expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/manual-block/file/lines")).toHaveLength(2),
    );
    expect(manualLines).toEqual(["||existing.example.com^", "||allowed.example.com^"]);
    unmount();

    // Also verify host_mapping precedence applies to recorded allow queries (late-only destination is disabled).
    const lateOnlyFeeds = feeds.map((f) => (f.id === "late-manual" ? f : { ...f, enabled: false }));
    kidsOutcome = { host_mapping: ["192.0.2.9"] };
    kidsMatches = [{ feed: "kids-video", line: 1, role: "decisive", rule: "192.0.2.9 allowed.example.com" }];
    const apiHost = mockApi([
      { method: "GET", path: "/feeds", body: { items: lateOnlyFeeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "allowed.example.com", "none"),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation("block-kids", "allowed.example.com", kidsOutcome, kidsMatches),
      },
    ]);

    const qcHost = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qcHost}>
        <LivePermanentRule
          action="block"
          name="allowed.example.com"
          log={{ profile: "kids", decision: "allow", qtype: "A" }}
        />
      </LiveProvider>,
    );
    await waitFor(() => expect(apiHost.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true));
    const hostBtn = screen.getByRole("button", { name: "Block" });
    expect(hostBtn).toHaveAttribute("aria-disabled", "true");
    act(() => hostBtn.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /The host mapping in Video sites \(Kids: video and social\) takes precedence over block rules in later bundles/,
    );
  });

  it("reports when a permanent rule is already present in the destination feed (#1300)", async () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "already.example.com", "none"),
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: makeExplanation("block-kids", "already.example.com", "none"),
      },
      {
        method: "GET",
        path: "/bundles/block-late/explain",
        body: makeExplanation("block-late", "already.example.com", "none"),
      },
      {
        method: "POST",
        path: "/feeds/manual-block/file/lines",
        body: { version: "v1", saved_at: "2026-12-19T15:00:00Z", changed: false, warnings: [] },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <LivePermanentRule
          action="block"
          name="already.example.com"
          log={{ profile: "kids", decision: "allow", qtype: "A" }}
        />
        <ToastProbe />
      </LiveProvider>,
    );

    let trigger: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Block" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      trigger = btn;
    });
    fireEvent.click(trigger!);
    fireEvent.click(await screen.findByRole("button", { name: "Add block rule" }));
    expect(await screen.findByText("Rule already present in Manual block")).toBeInTheDocument();
  });

  it("renders host-mapping wording in the dialog and unavailable tooltip", async () => {
    const { feeds, bundles, profiles } = makeFixtureEntities();
    const mappingExplain = makeExplanation(
      "block-kids",
      "mapped.example.com",
      { host_mapping: ["192.0.2.9"] },
      [{ feed: "kids-video", line: 1, role: "decisive", rule: "192.0.2.9 mapped.example.com" }],
    );

    // Case 1: Earlier and same-bundle feeds beat host_mapping; late-manual is overridden.
    mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "mapped.example.com", "none"),
      },
      { method: "GET", path: "/bundles/block-kids/explain", body: mappingExplain },
    ]);

    const qc1 = makeQueryClient({ retry: false });
    const { unmount } = render(
      <LiveProvider queryClient={qc1}>
        <LivePermanentRule
          action="block"
          name="mapped.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A" }}
        />
      </LiveProvider>,
    );

    let trigger: HTMLElement | null = null;
    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Block" });
      expect(btn).toHaveAttribute("aria-haspopup", "dialog");
      trigger = btn;
    });
    fireEvent.click(trigger!);
    expect(
      await screen.findByText(
        /Only feeds in or checked before Kids: video and social can override its host mapping in Video sites \(Kids: video and social\)/,
      ),
    ).toBeInTheDocument();
    unmount();

    // Case 2: Only late-manual (after block-kids) is enabled -> disabled with host-mapping explanation.
    const lateOnlyFeeds = feeds.map((f) => (f.id === "late-manual" ? f : { ...f, enabled: false }));
    const api2 = mockApi([
      { method: "GET", path: "/feeds", body: { items: lateOnlyFeeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: profiles, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: makeExplanation("block-common", "mapped.example.com", "none"),
      },
      { method: "GET", path: "/bundles/block-kids/explain", body: mappingExplain },
    ]);

    const qc2 = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc2}>
        <LivePermanentRule
          action="block"
          name="mapped.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A" }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(api2.calls.some((c) => c.path === "/bundles/block-kids/explain")).toBe(true));
    const btn = screen.getByRole("button", { name: "Block" });
    expect(btn).toHaveAttribute("aria-disabled", "true");
    act(() => btn.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent(
      /The host mapping in Video sites \(Kids: video and social\) takes precedence over block rules in later bundles/,
    );
  });

  it("disables Block while initial Explain is pending and blocks submit with a status announcement while open re-checks", async () => {
    const { feeds, bundles } = makeFixtureEntities();
    let kidsBlockOrder = ["block-common", "block-kids"];
    let releaseExplain: (() => void) | null = null;
    let explainCall = 0;

    mockApi([
      { method: "GET", path: "/feeds", body: { items: feeds, next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: bundles, next_cursor: null } },
      {
        method: "GET",
        path: "/profiles",
        body: () => ({
          items: [{ id: "kids", name: "Kids", allow: [], block: kidsBlockOrder }],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        body: async () => {
          explainCall += 1;
          if (explainCall === 1) {
            await new Promise<void>((resolve) => {
              releaseExplain = resolve;
            });
          }
          return makeExplanation("block-common", "search.example.com", "none");
        },
      },
      {
        method: "GET",
        path: "/bundles/block-kids/explain",
        body: async () => {
          if (kidsBlockOrder[0] === "block-kids") {
            await new Promise<void>((resolve) => {
              releaseExplain = resolve;
            });
          }
          return makeExplanation(
            "block-kids",
            "search.example.com",
            { rewrite: { cname: "safe.example.com" } },
            [{ feed: "kids-video", line: 4, role: "decisive", rule: "||search.example.com^$dnsrewrite=safe.example.com" }],
          );
        },
      },
    ]);

    const qc = makeQueryClient({ retry: false });
    render(
      <LiveProvider queryClient={qc}>
        <LivePermanentRule
          action="block"
          name="search.example.com"
          log={{ profile: "kids", decision: "rewrite", qtype: "A" }}
        />
      </LiveProvider>,
    );

    await waitFor(() => expect(releaseExplain).not.toBeNull());
    const pendingBtn = screen.getByRole("button", { name: "Block" });
    expect(pendingBtn).toHaveAttribute("aria-disabled", "true");
    act(() => pendingBtn.focus());
    expect(await screen.findByRole("tooltip")).toHaveTextContent("Checking active rewrite rules…");

    const releaseFirst = releaseExplain as unknown as () => void;
    releaseExplain = null;
    releaseFirst();

    await waitFor(() => expect(screen.getByRole("button", { name: "Block" })).toHaveAttribute("aria-haspopup", "dialog"));
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    expect(await screen.findByRole("button", { name: "Add block rule" })).toBeEnabled();

    // Change profile.block order while open so a new Explain query enters pending state.
    kidsBlockOrder = ["block-kids", "block-common"];
    await qc.invalidateQueries({ queryKey: ["config", "profiles"] });

    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Checking active rewrite rules…"));
    expect(screen.getByRole("button", { name: "Add block rule" })).toBeDisabled();

    const releaseSecond = releaseExplain as unknown as () => void;
    releaseSecond();
    expect(await screen.findByText(/now takes precedence over Manual block/)).toBeInTheDocument();
  });
});
