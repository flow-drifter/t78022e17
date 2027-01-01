import { KIDS_BUNDLE, KIDS_SOCIAL, KIDS_VIDEO, LOCAL_IDS } from "../demo/ids";
// Regression tests for effective DNS rule scope, domain validation, decisive Explain
// attribution, rewrite precedence in Block actions, and live destination checks on alerts.
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { BUILD_MS } from "../demo/seed";
import type { BundleDef, FeedDef, ProfileDef } from "../src/api/schema";
import { AlertInspector, checkManualBlockSuggestion } from "./alerts";
import { BundleDetails, ProfileDetails, formatBundleCheckResult, validateDomainInput } from "./details";
import { parseList } from "./feed-files";
import type { DetailProps } from "./inventory";
import { preset, sampleTime, session, type Data, type Go, type SelectTab, type Session } from "./model";
import { QueryActions, resolvePermanentRuleDestinations } from "./query";
import { checksFor, defaultSafety, sampleOverlaps } from "./safety";

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }), list: () => {},
});
const noopTab: SelectTab = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }), list: () => {},
});

function makeCtx(demo: Session, data: Data = demo.read(), changed = vi.fn()): DetailProps {
  return {
    data,
    demo,
    go: noopGo,
    changed,
    range: preset(24),
    tab: "Overview",
    setTab: noopTab,
    openTrial: () => {},
    createDependency: () => {},
    duplicate: () => ({ href: "#", onClick: () => {} }),
    healthSource: ["", () => {}],
    nameDraft: ["", () => {}],
    overridesOnly: false,
    toggleOverrides: () => {},
  };
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("safety checks DNS participation on both sides", () => {
  it("excludes IP-only block memberships from DNS comparisons while preserving unassigned and other DNS block bundles", () => {
    const feeds: FeedDef[] = [
      { id: LOCAL_IDS, name: "Local IDS rules", category: "security", enabled: true, format: "suricata" },
      { id: "hagezi-adblock-fake", name: "adblock/fake.txt", category: "security", enabled: true, format: "adblock", provider: "hagezi" },
      { id: "allow-provider", name: "Provider allow", category: "mixed", enabled: true, format: "adblock", provider: "partner" },
      { id: "manual-warn", name: "Manual warn", category: "mixed", enabled: true, format: "adblock" },
    ];
    const rules = [
      { feed: LOCAL_IDS, name: "malware.example", does: "block" },
      { feed: "hagezi-adblock-fake", name: "time.apple.com", does: "block" },
      { feed: "allow-provider", name: "malware.example", does: "allow" },
      { feed: "manual-warn", name: "malware.example", does: "block" },
      { feed: "manual-warn", name: "time.apple.com", does: "block" },
    ];
    const profiles: ProfileDef[] = [
      { id: "default", block: ["block-common"], allow: ["allow-common"] },
      { id: "kids", block: ["block-common", KIDS_BUNDLE], allow: ["allow-common"] },
    ];

    // Local IDS switched to IP-only in Common blocks (and in Common IDS): exclude its DNS rule
    // from both warn-common and allow-common comparisons, without falling back to unassigned.
    const ipOnlyBundles: BundleDef[] = [
      { id: "warn-common", purpose: "reference", feeds: [{ feed: "manual-warn" }] },
      { id: "allow-common", purpose: "allow", feeds: [{ feed: "allow-provider" }] },
      { id: "ids-common", purpose: "ids", feeds: [{ feed: LOCAL_IDS }] },
      { id: "block-common", purpose: "block", feeds: [{ feed: LOCAL_IDS, rule_types: ["ip"] }] },
      { id: KIDS_BUNDLE, purpose: "block", feeds: [] },
    ];
    const ipOnlyOverlaps = sampleOverlaps(feeds, ipOnlyBundles, profiles, rules, defaultSafety);
    expect(ipOnlyOverlaps.has(`safety_finding:warn-common:${LOCAL_IDS}`)).toBe(false);
    expect(ipOnlyOverlaps.has("allow_override:allow-common:block-common")).toBe(false);
    // Unassigned security feed remains checked against warn-common.
    expect(ipOnlyOverlaps.get("safety_finding:warn-common:hagezi-adblock-fake")).toEqual([
      expect.objectContaining({ feed: "hagezi-adblock-fake", by_bundle: "warn-common", bundle: undefined, value: "time.apple.com" }),
    ]);

    // When Local IDS is IP-only in block-common AND participates in DNS in the Kids bundle,
    // exclude block-common but keep DNS comparisons for the Kids bundle.
    const mixedBundles: BundleDef[] = [
      { id: "warn-common", purpose: "reference", feeds: [{ feed: "manual-warn" }] },
      { id: "allow-common", purpose: "allow", feeds: [{ feed: "allow-provider" }] },
      { id: "ids-common", purpose: "ids", feeds: [{ feed: LOCAL_IDS }] },
      { id: "block-common", purpose: "block", feeds: [{ feed: LOCAL_IDS, rule_types: ["ip"] }] },
      { id: KIDS_BUNDLE, purpose: "block", feeds: [{ feed: LOCAL_IDS, rule_types: ["dns"] }] },
    ];
    const mixedOverlaps = sampleOverlaps(feeds, mixedBundles, profiles, rules, defaultSafety);
    expect(mixedOverlaps.get(`safety_finding:warn-common:${LOCAL_IDS}`)).toEqual([
      expect.objectContaining({ feed: LOCAL_IDS, by_bundle: "warn-common", bundle: KIDS_BUNDLE, value: "malware.example" }),
    ]);
    expect(mixedOverlaps.has("allow_override:allow-common:block-common")).toBe(false);
    expect(mixedOverlaps.get(`allow_override:allow-common:${KIDS_BUNDLE}`)).toEqual([
      expect.objectContaining({ feed: LOCAL_IDS, by_bundle: "allow-common", bundle: KIDS_BUNDLE, value: "malware.example" }),
    ]);

    // Reference side switched to IP-only excludes DNS rules from the reference comparison too.
    const ipOnlyReference: BundleDef[] = [
      { id: "warn-common", purpose: "reference", feeds: [{ feed: "manual-warn", rule_types: ["ip"] }] },
      { id: "allow-common", purpose: "allow", feeds: [{ feed: "allow-provider", rule_types: ["ip"] }] },
      { id: "block-common", purpose: "block", feeds: [{ feed: LOCAL_IDS, rule_types: ["dns", "ip"] }] },
    ];
    const refExcluded = sampleOverlaps(feeds, ipOnlyReference, profiles, rules, defaultSafety);
    expect(refExcluded.size).toBe(0);

    // Reference bundle allow rules (`@@`) are excluded from safety-finding comparisons.
    const refAllowOnly = sampleOverlaps(
      feeds,
      ipOnlyBundles,
      profiles,
      [
        { feed: "hagezi-adblock-fake", name: "time.apple.com", does: "block" },
        { feed: "manual-warn", name: "time.apple.com", does: "allow" },
      ],
      defaultSafety,
    );
    expect(refAllowOnly.has("safety_finding:warn-common:hagezi-adblock-fake")).toBe(false);

    // Feed with DNS storage mode set to drop is excluded even when unassigned.
    const droppedDnsFeed: FeedDef = {
      id: "dns-dropped",
      category: "security",
      enabled: true,
      modes: { dns: { mode: "drop" } },
    };
    const droppedOverlaps = sampleOverlaps(
      [...feeds, droppedDnsFeed],
      ipOnlyBundles,
      profiles,
      [...rules, { feed: "dns-dropped", name: "time.apple.com", does: "block" }],
      defaultSafety,
    );
    expect(droppedOverlaps.has("safety_finding:warn-common:dns-dropped")).toBe(false);
    expect(checksFor({ id: "misp-unassigned", category: "security", enabled: true, format: "misp-warninglist" }, ipOnlyBundles, defaultSafety)).toEqual([]);
  });

  it("updates demo safety alerts when Local IDS is switched to IP-only in Common blocks", () => {
    const demo = session();
    demo.addRule("manual-warn", "||malware.example^");
    let data = demo.read();
    const initialAlert = data.alerts.find((a) => a.dedupe_key === `safety_finding:warn-common:${LOCAL_IDS}`);
    expect(initialAlert?.state).toBe("open");
    expect(initialAlert?.overlaps?.[0]?.bundle).toBe("block-common");

    const common = data.bundles.find((b) => b.id === "block-common")!;
    demo.editBundle("block-common", common.name, {
      feeds: (common.feeds ?? []).map((m) => (m.feed === LOCAL_IDS ? { ...m, rule_types: ["ip"] } : m)),
    });
    data = demo.read();
    expect(data.alerts.find((a) => a.dedupe_key === `safety_finding:warn-common:${LOCAL_IDS}`)?.state).toBe("resolved");
    expect(data.alerts.find((a) => a.dedupe_key === "safety_finding:warn-common:hagezi-adblock-fake")?.state).toBe("open");

    const kids = data.bundles.find((b) => b.id === KIDS_BUNDLE)!;
    demo.editBundle(KIDS_BUNDLE, kids.name, {
      feeds: [...(kids.feeds ?? []), { feed: LOCAL_IDS, rule_types: ["dns"] }],
    });
    data = demo.read();
    const reopened = data.alerts.find((a) => a.dedupe_key === `safety_finding:warn-common:${LOCAL_IDS}`);
    expect(reopened?.state).toBe("open");
    expect(reopened?.overlaps?.[0]?.bundle).toBe(KIDS_BUNDLE);
  });
});

describe("shared domain validation and decisive Explain handling in details.tsx", () => {
  it("validates domain labels and total lengths identically before Explain", () => {
    const label63 = "a".repeat(63);
    const label64 = "a".repeat(64);
    const length253 = `${label63}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    const length254 = `${label63}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`;

    expect(length253).toHaveLength(253);
    expect(length254).toHaveLength(254);

    expect(validateDomainInput("www.example.net")).toBe("www.example.net");
    expect(validateDomainInput("WWW.example.NET.")).toBe("www.example.net");
    expect(validateDomainInput(`${label63}.example.net`)).toBe(`${label63}.example.net`);
    expect(validateDomainInput(length253)).toBe(length253);

    expect(validateDomainInput("www..example.net")).toBeNull();
    expect(validateDomainInput(".example.net")).toBeNull();
    expect(validateDomainInput("www.example.net..")).toBeNull();
    expect(validateDomainInput(`${label64}.example.net`)).toBeNull();
    expect(validateDomainInput(length254)).toBeNull();
    expect(validateDomainInput("192.0.2.1")).toBeNull();
    expect(validateDomainInput("2001:db8::1")).toBeNull();
  });

  it("rejects www..example.net and oversized names before Explain in both profile and bundle Check a name", () => {
    const demo = session();
    const data = demo.read();
    const explainSpy = vi.spyOn(demo, "explain");
    const common = data.bundles.find((b) => b.id === "block-common")!;
    const defaultProfile = data.profiles.find((p) => p.id === "default")!;

    const { unmount } = render(<BundleDetails b={common} ctx={makeCtx(demo, data)} />);
    const bundleInput = screen.getByLabelText("Domain name");
    fireEvent.change(bundleInput, { target: { value: "www..example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    fireEvent.change(bundleInput, { target: { value: `${"a".repeat(64)}.example.net` } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    const tooLong = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`;
    fireEvent.change(bundleInput, { target: { value: tooLong } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    fireEvent.change(bundleInput, { target: { value: "www.example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(explainSpy).toHaveBeenCalledWith("block-common", { qname: "www.example.net", qtype: "A" });
    expect(screen.getByText("No match")).toBeInTheDocument();
    unmount();

    explainSpy.mockClear();
    render(<ProfileDetails p={defaultProfile} ctx={makeCtx(demo, data)} />);
    const profileInput = screen.getByLabelText("Domain name");
    fireEvent.change(profileInput, { target: { value: "www..example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    fireEvent.change(profileInput, { target: { value: `${"a".repeat(64)}.example.net` } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    fireEvent.change(profileInput, { target: { value: tooLong } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("Invalid name")).toBeInTheDocument();
    expect(explainSpy).not.toHaveBeenCalled();

    fireEvent.change(profileInput, { target: { value: "www.example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(explainSpy).toHaveBeenCalled();
    expect(document.querySelector(".check-result")).toHaveTextContent("Allowed");
  });

  it("uses the decisive match and outcome for exceptions, blocks, rewrites, and non-decisive matches", () => {
    const demo = session();
    const data = demo.read();
    const common = data.bundles.find((b) => b.id === "block-common")!;
    const kids = data.bundles.find((b) => b.id === KIDS_BUNDLE)!;

    // The exception in Manual block lifts nothing of HaGeZi Light (docs/decisions/0310-feed-local-exceptions.md).
    const rawExplain = demo.explain("block-common", { qname: "cdn.tracker.example.com", qtype: "A" });
    expect(rawExplain.matches[0]?.role).toBe("decisive");
    expect(rawExplain.matches[1]?.role).toBe("overridden");

    const { unmount } = render(<BundleDetails b={common} ctx={makeCtx(demo, data)} />);
    const input = screen.getByLabelText("Domain name");
    fireEvent.change(input, { target: { value: "cdn.tracker.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    const output = document.querySelector(".check-result")!;
    expect(output).toHaveTextContent("Blocked");
    expect(output).toHaveTextContent("Matched HaGeZi Light.");
    expect(output).not.toHaveTextContent("Manual block");

    // In its own feed it does.
    demo.addRule("manual-block", "@@||telemetry.vendor.example^");
    fireEvent.change(input, { target: { value: "telemetry.vendor.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(output).toHaveTextContent("Exception in Manual block");

    fireEvent.change(input, { target: { value: "ads.example.net" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(output).toHaveTextContent("Blocked");
    expect(output).toHaveTextContent("Matched HaGeZi Light.");
    unmount();

    render(<BundleDetails b={kids} ctx={makeCtx(demo, data)} />);
    fireEvent.change(screen.getByLabelText("Domain name"), { target: { value: "search.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    const kidsOutput = document.querySelector(".check-result")!;
    expect(kidsOutput).toHaveTextContent("Rewritten");
    expect(kidsOutput).toHaveTextContent("Video sites");

    // Non-decisive / overridden matches with outcome "none" must not name any feed as winner.
    const noneWithOverridden = formatBundleCheckResult(
      { purpose: "allow" },
      {
        outcome: "none",
        matches: [{ feed: "hagezi-adblock-light", rule: "||blocked.example^", line: 1, role: "overridden" }],
      },
      data.feeds,
    );
    expect(noneWithOverridden[0]).toBe("No match");
    expect(noneWithOverridden[1]).not.toContain("HaGeZi Light");

    // Even if an outcome has no decisive row, never attribute an overridden match as winner.
    const blockWithoutDecisive = formatBundleCheckResult(
      { purpose: "block" },
      {
        outcome: "block",
        matches: [{ feed: "hagezi-adblock-light", rule: "||ads.example.net^", line: 1, role: "overridden" }],
      },
      data.feeds,
    );
    expect(blockWithoutDecisive[0]).toBe("Blocked");
    expect(blockWithoutDecisive[1]).not.toContain("HaGeZi Light");

    // Reference bundle matches use "Match" rather than "Blocked", and rewrite refusal uses "Refused".
    const referenceMatch = formatBundleCheckResult(
      { purpose: "reference" },
      {
        outcome: "block",
        matches: [{ feed: "manual-warn", rule: "||time.apple.com^", line: 1, role: "decisive" }],
      },
      data.feeds,
    );
    expect(referenceMatch[0]).toBe("Match");
    expect(referenceMatch[1]).toContain("Manual warn");

    const rewriteRefusal = formatBundleCheckResult(
      { purpose: "block" },
      {
        outcome: { rewrite: { rcode: "NXDOMAIN" } },
        matches: [{ feed: KIDS_VIDEO, rule: "||search.example.com^$dnsrewrite=NXDOMAIN", line: 1, role: "decisive" }],
      },
      data.feeds,
    );
    expect(rewriteRefusal[0]).toBe("Refused");
    expect(rewriteRefusal[1]).toContain("Video sites");
  });
});

/** A second list of the admin's own in Common blocks, beside Manual block. */
const OWN = "0b9e2f6c-5d1a-4c3e-8f70-2a6d1c9b4e55";
function withOwnList() {
  const demo = session();
  const { feeds, bundles } = demo.read();
  demo.createFeed({ ...feeds.find((f) => f.id === "manual-block")!, id: OWN, name: "My blocks" });
  const common = bundles.find((b) => b.id === "block-common")!;
  demo.editBundle(common.id, common.name, { feeds: [...(common.feeds ?? []), { feed: OWN }] });
  return demo;
}

describe("rewrite precedence in query Block action", () => {
  it("keeps effective destinations before the rewriting bundle and excludes destinations where the rewrite still wins", () => {
    const demo = withOwnList();
    const data = demo.read();
    const rewriteLog = data.queries.find((q) => q.profile === "kids" && q.qname === "search.example.com" && q.decision === "rewrite")!;
    expect(rewriteLog).toBeDefined();

    // In default Kids order (block-common then the Kids bundle), only manual feeds in block-common
    // precede the the Kids bundle rewrite; Video sites and Social networks are excluded.
    const resolved = resolvePermanentRuleDestinations(demo, data, "block", "search.example.com", rewriteLog);
    expect(resolved.choices.map((c) => c.feed.id)).toEqual(["manual-block", OWN]);
    expect(resolved.overridden.map((c) => c.feed.id)).toEqual(expect.arrayContaining([KIDS_VIDEO, KIDS_SOCIAL]));
    expect(resolved.rewrite?.bundleId).toBe(KIDS_BUNDLE);
    expect(resolved.rewrite?.feedId).toBe(KIDS_VIDEO);

    const changed = vi.fn();
    render(<QueryActions log={rewriteLog} ctx={makeCtx(demo, data, changed)} />);
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    expect(screen.getByText("Manual block")).toBeInTheDocument();
    expect(screen.getByText(/Only feeds checked before Kids: video and social can override/)).toBeInTheDocument();

    // Opening the destination picker keeps effective destinations and omits Video sites / Social networks.
    fireEvent.click(screen.getByRole("button", { name: "Change" }));
    fireEvent.click(screen.getByRole("combobox", { name: "Manual feed" }));
    expect(screen.getByRole("option", { name: "Manual block" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "My blocks" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "Video sites" })).toBeNull();
    expect(screen.queryByRole("option", { name: "Social networks" })).toBeNull();
    fireEvent.click(screen.getByRole("option", { name: "Manual block" }));

    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(changed).toHaveBeenCalledWith("Rule added to Manual block", false);
    expect(demo.read().rules.some((r) => r.feed === "manual-block" && r.text === "||search.example.com^")).toBe(true);
    // The new block rule in Common blocks now wins before Kids: video and social,
    // and destinations inside the Kids bundle remain excluded because the rewrite still wins there.
    expect(demo.explain("block-common", { qname: "search.example.com", qtype: "A" }).outcome).toBe("block");
    demo.editFeed(OWN, { enabled: false });
    const afterAdd = demo.read();
    const resolvedAfter = resolvePermanentRuleDestinations(demo, afterAdd, "block", "search.example.com", rewriteLog);
    expect(resolvedAfter.choices.map((c) => c.feed.id)).toEqual(["manual-block"]);
    expect(resolvedAfter.overridden.map((c) => c.feed.id)).toEqual(expect.arrayContaining([KIDS_VIDEO, KIDS_SOCIAL]));
    cleanup();
    render(<QueryActions log={rewriteLog} ctx={makeCtx(demo, afterAdd, changed)} />);
    expect(screen.getByRole("button", { name: "Rule added" })).toHaveAttribute("aria-disabled", "true");
  });

  it("says that a block has no effect on a name that Picket allows", () => {
    const demo = session();
    const data = demo.read();
    const log = { ...data.queries.find((q) => q.profile === "default")!, qname: "ipv4only.arpa", decision: "allow" as const };
    const changed = vi.fn();
    render(<QueryActions log={log} ctx={makeCtx(demo, data, changed)} />);
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(changed).toHaveBeenCalledWith(
      expect.stringMatching(/^Rule added to Manual block\. This list blocks ipv4only\.arpa, but Picket allows it/),
      true,
    );
  });

  it.each([
    ["arpa", 0],
    ["||arpa^", 1],
    ["||ipv4only.arpa^$dnsrewrite=NOERROR;CNAME;safe.example.com", 1],
    ["||ipv4only.arpa^\n@@||ipv4only.arpa^", 0],
  ])("warns of a list with %j as Core does", (text, warnings) => {
    const demo = session();
    demo.importRules("manual-block", parseList(text, "adblock"), true, text);
    expect(demo.addRule("manual-block", "||other.example^")).toHaveLength(warnings);
  });

  it("explains when the existing rewrite needs editing if no manual destination precedes it", () => {
    const demo = withOwnList();
    // Disable both manual feeds in Common blocks so only Video sites and Social networks (inside the Kids bundle) cover Kids.
    demo.editFeed("manual-block", { enabled: false });
    demo.editFeed(OWN, { enabled: false });
    const data = demo.read();
    const rewriteLog = data.queries.find((q) => q.profile === "kids" && q.qname === "search.example.com" && q.decision === "rewrite")!;

    const resolved = resolvePermanentRuleDestinations(demo, data, "block", "search.example.com", rewriteLog);
    expect(resolved.choices).toEqual([]);
    expect(resolved.overridden.map((c) => c.feed.id)).toEqual(expect.arrayContaining([KIDS_VIDEO, KIDS_SOCIAL]));
    expect(resolved.rewrite?.feedName).toBe("Video sites");

    const changed = vi.fn();
    render(<QueryActions log={rewriteLog} ctx={makeCtx(demo, data, changed)} />);
    const blockBtn = screen.getByRole("button", { name: "Block" });
    expect(blockBtn).toHaveAttribute("aria-disabled", "true");
    act(() => blockBtn.focus());
    expect(screen.getByRole("tooltip")).toHaveTextContent(
      /The rewrite rule in Video sites \(Kids: video and social\) takes precedence.*Edit or remove that rewrite rule in Video sites instead/,
    );
    fireEvent.click(blockBtn);
    expect(screen.queryByRole("button", { name: "Add block rule" })).toBeNull();
    expect(changed).not.toHaveBeenCalled();

    // When no manual feed covers Kids at all, fall back to the missing-feed explanation.
    demo.editFeed(KIDS_VIDEO, { enabled: false });
    demo.editFeed(KIDS_SOCIAL, { enabled: false });
    const noFeedsData = demo.read();
    cleanup();
    render(<QueryActions log={rewriteLog} ctx={makeCtx(demo, noFeedsData, changed)} />);
    const noFeedsBtn = screen.getByRole("button", { name: "Block" });
    expect(noFeedsBtn).toHaveAttribute("aria-disabled", "true");
    act(() => noFeedsBtn.focus());
    expect(screen.getByRole("tooltip")).toHaveTextContent("No compatible manual feed can block this name for this profile.");
  });

  it("excludes a feed whose own exception would cancel the rule and rechecks on submit when bundle order changes", () => {
    const demo = withOwnList();
    const data = demo.read();
    const rewriteLog = data.queries.find((q) => q.profile === "kids" && q.qname === "search.example.com" && q.decision === "rewrite")!;

    // manual-block's own exception would cancel a block added to it; another feed's block stands.
    const bypassedDemo = withOwnList();
    bypassedDemo.addRule("manual-block", "@@||search.example.com^");
    const bypassedResolved = resolvePermanentRuleDestinations(
      bypassedDemo,
      bypassedDemo.read(),
      "block",
      "search.example.com",
      rewriteLog,
    );
    expect(bypassedResolved.choices.map((c) => c.feed.id)).toEqual([OWN]);
    expect(bypassedResolved.overridden.map((c) => c.feed.id)).toEqual(
      expect.arrayContaining(["manual-block", KIDS_VIDEO, KIDS_SOCIAL]),
    );

    // Open Block while block-common precedes the Kids bundle, then reorder Kids before submitting.
    const changed = vi.fn();
    render(<QueryActions log={rewriteLog} ctx={makeCtx(demo, data, changed)} />);
    fireEvent.click(screen.getByRole("button", { name: "Block" }));
    demo.editProfile("kids", { block: [KIDS_BUNDLE, "block-common"] });
    fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/rewrite rule in Video sites.*now takes precedence/i);
    expect(changed).not.toHaveBeenCalled();
    expect(demo.read().rules.some((r) => r.feed === "manual-block" && r.text === "||search.example.com^")).toBe(false);

    const resolved = resolvePermanentRuleDestinations(demo, demo.read(), "block", "search.example.com", rewriteLog);
    expect(resolved.choices).toEqual([]);
    expect(resolved.overridden.map((c) => c.feed.id)).toContain("manual-block");
    expect(resolved.rewrite?.index).toBe(0);
  });
});

describe("alert manual block suggestion destination and reach rechecks", () => {
  const findFilesCdnAlert = (data: Data) =>
    data.alerts.find((a) => (a.details as { add_to_manual_block?: { line?: string } } | null)?.add_to_manual_block?.line === "||files-cdn.example^")!;

  it("blocks offering the suggestion when Manual block is disabled, removed from bundles, IP-only, or unused by profiles", () => {
    const demo = withOwnList();
    const suggestion = { feed: "manual-block", line: "||files-cdn.example^" };
    expect(checkManualBlockSuggestion(demo.read(), suggestion).eligible).toBe(true);

    // 1. Disabled feed.
    demo.editFeed("manual-block", { enabled: false });
    const disabledData = demo.read();
    const disabledAlert = findFilesCdnAlert(disabledData);
    const disabledStatus = checkManualBlockSuggestion(disabledData, suggestion);
    expect(disabledStatus.eligible).toBe(false);
    if (!disabledStatus.eligible) expect(disabledStatus.reason).toMatch(/Manual block is disabled/);
    const changed = vi.fn();
    const { unmount } = render(<AlertInspector alert={disabledAlert} ctx={makeCtx(demo, disabledData, changed)} />);
    const disabledButton = screen.getByRole("button", { name: "Add to manual block feed" });
    expect(disabledButton).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(disabledButton);
    expect(screen.queryByRole("button", { name: "Add rule" })).toBeNull();
    expect(changed).not.toHaveBeenCalled();
    expect(demo.read().rules.some((r) => r.feed === "manual-block" && r.text === suggestion.line)).toBe(false);
    unmount();

    // 2. Re-enabled, then switched to IP-only in Common blocks.
    demo.editFeed("manual-block", { enabled: true });
    const common = demo.read().bundles.find((b) => b.id === "block-common")!;
    demo.editBundle("block-common", common.name, {
      feeds: (common.feeds ?? []).map((m) => (m.feed === "manual-block" ? { ...m, rule_types: ["ip"] } : m)),
    });
    const ipOnlyStatus = checkManualBlockSuggestion(demo.read(), suggestion);
    expect(ipOnlyStatus.eligible).toBe(false);
    if (!ipOnlyStatus.eligible) expect(ipOnlyStatus.reason).toMatch(/DNS blocking in any block bundle/);

    // 3. Removed from Common blocks altogether.
    demo.editBundle("block-common", common.name, {
      feeds: (common.feeds ?? []).filter((m) => m.feed !== "manual-block"),
    });
    const removedData = demo.read();
    const { unmount: unmountRemoved } = render(
      <AlertInspector alert={findFilesCdnAlert(removedData)} ctx={makeCtx(demo, removedData, changed)} />,
    );
    expect(screen.getByRole("button", { name: "Add to manual block feed" })).toHaveAttribute("aria-disabled", "true");
    unmountRemoved();

    // 4. Re-added to Common blocks with DNS, then Common blocks removed from all profiles.
    demo.editBundle("block-common", common.name, { feeds: common.feeds });
    for (const p of demo.read().profiles) {
      demo.editProfile(p.id, { block: (p.block ?? []).filter((id) => id !== "block-common") });
    }
    const unusedStatus = checkManualBlockSuggestion(demo.read(), suggestion);
    expect(unusedStatus.eligible).toBe(false);
    if (!unusedStatus.eligible) expect(unusedStatus.reason).toMatch(/cover any profile/);
  });

  it("refuses applying the rule when Manual block is disabled or removed from bundles after opening the panel", () => {
    // Subcase A: feed disabled after opening the panel, before React re-renders.
    const demo1 = session();
    const data1 = demo1.read();
    const changed1 = vi.fn();
    const { unmount } = render(<AlertInspector alert={findFilesCdnAlert(data1)} ctx={makeCtx(demo1, data1, changed1)} />);
    fireEvent.click(screen.getByRole("button", { name: "Add to manual block feed" }));
    expect(screen.getByRole("button", { name: "Add rule" })).toBeEnabled();

    demo1.editFeed("manual-block", { enabled: false });
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Manual block is disabled/);
    expect(changed1).not.toHaveBeenCalled();
    expect(demo1.read().rules.some((r) => r.feed === "manual-block" && r.text === "||files-cdn.example^")).toBe(false);
    unmount();

    // Subcase B: feed removed from Common blocks after opening the panel, with React re-rendering updated data.
    const demo2 = session();
    const data2 = demo2.read();
    const changed2 = vi.fn();
    const { rerender } = render(<AlertInspector alert={findFilesCdnAlert(data2)} ctx={makeCtx(demo2, data2, changed2)} />);
    fireEvent.click(screen.getByRole("button", { name: "Add to manual block feed" }));
    expect(screen.getByRole("button", { name: "Add rule" })).toBeEnabled();

    const common = data2.bundles.find((b) => b.id === "block-common")!;
    demo2.editBundle("block-common", common.name, {
      feeds: (common.feeds ?? []).filter((m) => m.feed !== "manual-block"),
    });
    const updated2 = demo2.read();
    rerender(<AlertInspector alert={findFilesCdnAlert(updated2)} ctx={makeCtx(demo2, updated2, changed2)} />);
    expect(screen.getByText("Destination unavailable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add rule" })).toBeDisabled();
    expect(changed2).not.toHaveBeenCalled();
    expect(demo2.read().rules.some((r) => r.feed === "manual-block" && r.text === "||files-cdn.example^")).toBe(false);

    // Closing the panel transitions back to the disabled trigger.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Add rule" })).toBeNull();
    expect(screen.getByRole("button", { name: "Add to manual block feed" })).toHaveAttribute("aria-disabled", "true");
  });
});

describe.each(["basic", "full"] as const)("a bundle without rules in the %s data", (dataSet) => {
  const warning = /No source feed gives this bundle any rules/;
  function start() {
    vi.useFakeTimers();
    vi.setSystemTime(sampleTime);
    return session(dataSet);
  }
  function show(demo: Session, id: string) {
    cleanup();
    const data = demo.read();
    const b = data.bundles.find((x) => x.id === id)!;
    render(<BundleDetails b={b} ctx={makeCtx(demo, data)} />);
    return b;
  }

  it("isn't warned about while its first build still reads its feed's rules", () => {
    const demo = start();
    const manual = demo.read().feeds.find((f) => f.name === "Manual block")!;
    demo.createFeed({ id: "one-rule", name: "One rule", format: "adblock", enabled: true });
    demo.importRules("one-rule", parseList("||one-rule.example^", "adblock"), true);
    demo.createBundle({ id: "from-manual", name: "From manual", purpose: "block", feeds: [{ feed: manual.id }] });
    demo.createBundle({ id: "from-one", name: "From one", purpose: "block", feeds: [{ feed: "one-rule" }] });
    for (const id of ["from-manual", "from-one"]) {
      expect(show(demo, id)).toMatchObject({ keys: 0, build: { building: true } });
      expect(screen.queryByText(warning)).not.toBeInTheDocument();
    }
    vi.setSystemTime(sampleTime + BUILD_MS);
    for (const [id, keys] of [["from-manual", 2], ["from-one", 1]] as const) {
      expect(show(demo, id)).toMatchObject({ keys, build: { building: false } });
      expect(screen.queryByText(warning)).not.toBeInTheDocument();
    }
  });

  it("is warned about once built when no feed gives it a rule of its types", () => {
    const demo = start();
    demo.createFeed({ id: "empty", name: "Empty", format: "adblock", enabled: true });
    demo.createBundle({ id: "from-empty", name: "From empty", purpose: "block", feeds: [{ feed: "empty" }] });
    demo.createBundle({ id: "no-ip", name: "No IP rules", purpose: "block", feeds: [{ feed: KIDS_VIDEO, rule_types: ["ip"] }] });
    vi.setSystemTime(sampleTime + BUILD_MS);
    for (const id of ["from-empty", "no-ip"]) {
      expect(show(demo, id)).toMatchObject({ keys: 0, build: { building: false } });
      expect(screen.getByText(warning)).toBeInTheDocument();
    }
  });

  it("counts the DNS rules of a finished build the same from its feeds", () => {
    const demo = start();
    for (const b of demo.read().bundles) demo.rebuild(b.id);
    vi.setSystemTime(sampleTime + BUILD_MS);
    const { bundles, feeds } = demo.read();
    for (const b of bundles) {
      const dns = (b.feeds ?? []).filter((m) => !m.rule_types || m.rule_types.includes("dns"))
        .reduce((sum, m) => sum + (feeds.find((f) => f.id === m.feed)?.status.totals.dns ?? 0), 0);
      expect(dns, b.id).toBe(b.keys);
    }
  });
});
