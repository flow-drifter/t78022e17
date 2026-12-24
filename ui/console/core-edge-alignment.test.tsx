// Regression tests aligning demo/console query logging, IPv6 resolver identity,
// DNS lookup EDE validation, and retention day serialization with Core and Edge.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { durationSecs, edgeRetentionH } from "../src/test/local-core";
import { parseCoreDuration } from "../src/lib/duration";
import { handle } from "../demo/api";
import { queryAdmitted, queryLogged, seed } from "../demo/seed";
import type { Entry } from "./catalog";
import type { DetailProps } from "./inventory";
import { normalizeLookupRules, validateLookup } from "./lookup";
import { CatalogEditor } from "./manage";
import { preset, session, type Data, type Go, type SelectTab, type Session } from "./model";
import { parseDaysSetting, SystemSettings } from "./settings";
import { EndpointHealth, ServerList } from "./upstreams";

const noopGo: Go = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }),
});
const noopTab: SelectTab = Object.assign(() => {}, {
  link: () => ({ href: "#", onClick: () => {} }),
});

function makeCtx(
  demo: Session,
  data: Data = demo.read(),
  overrides: Partial<DetailProps> = {},
): DetailProps {
  return {
    data,
    demo,
    go: noopGo,
    changed: vi.fn(),
    range: preset(24),
    tab: "Overview",
    setTab: noopTab,
    openTrial: () => {},
    createDependency: () => {},
    duplicate: () => ({ href: "#", onClick: () => {} }),
    healthSource: ["core", () => {}],
    nameDraft: ["", () => {}],
    overridesOnly: false,
    toggleOverrides: () => {},
    ...overrides,
  };
}

function makeLookupEntry(demo: Session, id: string): Entry {
  const found = demo.read().lookups.find((l) => l.id === id);
  if (!found) throw Error(`Missing lookup ${id}`);
  return found;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("query logging admission alignment with Edge query_admitted", () => {
  it("keeps plain upstream SERVFAIL timeouts distinct from firewall SERVFAIL, lookup failures, cold unchecked, and trial hits", () => {
    const plainAllow = { decision: "allow", cold_unchecked: [] };
    const upstreamServfail = {
      decision: "servfail",
      upstream: { cached: false, group: "cloudflare", ms: 2000, stale: false, upstream: null, cause: "timeout" },
      cold_unchecked: [],
    };
    const fwAllowedOnly = { decision: "allow", fw: { added: 2 }, cold_unchecked: [] };
    const fwServfailSetFull = { decision: "servfail", fw: { added: 0, servfail: "set_full" }, cold_unchecked: [] };
    const fwServfailAck = { decision: "servfail", fw: { added: 0, servfail: "ack_timeout" }, cold_unchecked: [] };
    const block = { decision: "block", cold_unchecked: [] };
    const rewrite = { decision: "rewrite", cold_unchecked: [] };
    const refused = { decision: "refused", cold_unchecked: [] };
    const coldUnchecked = { decision: "allow", cold_unchecked: ["block-common"] };
    const cleanLookup = [{ verdict: "clean", timed_out: false, rejected: false, retry: false }];
    const lookupTimeout = [{ verdict: "timeout", timed_out: false, retry: false }];
    const lookupError = [{ verdict: "error", timed_out: false, retry: false }];
    const lookupRejectedVerdict = [{ verdict: "rejected", timed_out: false, retry: false }];
    const lookupTimedOutFlag = [{ verdict: "unknown", timed_out: true, retry: false }];
    const lookupRejectedFlag = [{ verdict: "unknown", timed_out: false, rejected: true, retry: false }];
    const lookupRetryFlag = [{ verdict: "unknown", timed_out: false, retry: true }];
    const trialHit = { decision: "allow", cold_unchecked: [], trials: [{ bundle: "trial-1" }] };

    // All queries mode admits every query.
    for (const q of [plainAllow, upstreamServfail, fwAllowedOnly, fwServfailSetFull, block, rewrite, refused, coldUnchecked]) {
      expect(queryAdmitted("all", q)).toBe(true);
      expect(queryLogged("all", q)).toBe(true);
    }

    // Blocked and problems excludes plain allows and plain upstream SERVFAIL timeouts,
    // while admitting blocks, rewrites, refused, firewall SERVFAIL, lookup failures, and cold unchecked.
    expect(queryAdmitted("blocked_and_problems", plainAllow)).toBe(false);
    expect(queryAdmitted("blocked_and_problems", upstreamServfail)).toBe(false);
    expect(queryAdmitted("blocked_and_problems", fwAllowedOnly)).toBe(false);
    expect(queryAdmitted("blocked_and_problems", plainAllow, cleanLookup)).toBe(false);
    expect(queryAdmitted("blocked_and_problems", upstreamServfail, cleanLookup)).toBe(false);

    expect(queryAdmitted("blocked_and_problems", block)).toBe(true);
    expect(queryAdmitted("blocked_and_problems", rewrite)).toBe(true);
    expect(queryAdmitted("blocked_and_problems", refused)).toBe(true);
    expect(queryAdmitted("blocked_and_problems", fwServfailSetFull)).toBe(true);
    expect(queryAdmitted("blocked_and_problems", fwServfailAck)).toBe(true);
    expect(queryAdmitted("blocked_and_problems", coldUnchecked)).toBe(true);

    for (const failure of [
      lookupTimeout,
      lookupError,
      lookupRejectedVerdict,
      lookupTimedOutFlag,
      lookupRejectedFlag,
      lookupRetryFlag,
    ]) {
      expect(queryAdmitted("blocked_and_problems", plainAllow, failure)).toBe(true);
      expect(queryAdmitted("blocked_and_problems", { ...plainAllow, lookups: failure })).toBe(true);
    }

    // Trial hits are captured even when query_admitted excludes the underlying query.
    expect(queryAdmitted("blocked_and_problems", trialHit)).toBe(false);
    expect(queryLogged("blocked_and_problems", trialHit)).toBe(true);

    // No queries mode admits nothing through query_admitted, keeping only trial hits via queryLogged.
    for (const q of [plainAllow, upstreamServfail, fwServfailSetFull, block, rewrite, refused, coldUnchecked]) {
      expect(queryAdmitted("none", q)).toBe(false);
      expect(queryLogged("none", q)).toBe(false);
    }
    expect(queryAdmitted("none", plainAllow, lookupTimeout)).toBe(false);
    expect(queryAdmitted("none", trialHit)).toBe(false);
    expect(queryLogged("none", trialHit)).toBe(true);
  });

  it("applies query_admitted to historical seeded samples under all, blocked_and_problems, and none", () => {
    const fixedNow = Date.parse("2026-12-19T12:00:00Z");
    const seeded = seed(structuredClone({ ...wave5, ...core }), fixedNow);

    // Guests uses blocked_and_problems: traffic contains plain allows and plain upstream SERVFAIL
    // timeouts, but historical logs admit only blocks/problems.
    const guestTraffic = seeded.traffic.filter((r) => r.profile === "guests");
    const guestLogs = seeded.logs.filter((r) => r.profile === "guests");
    expect(guestTraffic.some((r) => r.decision === "allow")).toBe(true);
    expect(guestTraffic.some((r) => r.decision === "servfail")).toBe(true);
    expect(guestLogs.length).toBeGreaterThan(0);
    expect(guestLogs.some((r) => r.decision === "block")).toBe(true);
    expect(guestLogs.some((r) => r.decision === "allow")).toBe(false);
    expect(guestLogs.some((r) => r.decision === "servfail")).toBe(false);

    // Default uses all: historical logs keep allows, blocks, and plain upstream SERVFAIL timeouts.
    const defaultLogs = seeded.logs.filter((r) => r.profile === "default");
    expect(defaultLogs.some((r) => r.decision === "allow")).toBe(true);
    expect(defaultLogs.some((r) => r.decision === "block")).toBe(true);
    expect(defaultLogs.some((r) => r.decision === "servfail")).toBe(true);

    // Console session historical queries also exclude plain allows and plain upstream SERVFAIL for Guests.
    const consoleGuests = session().read().queries.filter((q) => q.profile === "guests");
    expect(consoleGuests.length).toBeGreaterThan(0);
    expect(consoleGuests.every((q) => q.decision === "block")).toBe(true);

    // When a profile is configured with query_log: "none", historical seeding admits no ordinary records for it.
    const noneFixtures = structuredClone({ ...wave5, ...core }) as Record<string, unknown>;
    const templateProfile = (noneFixtures["/profiles"] as { items: { query_log?: string }[] }).items[0]!;
    templateProfile.query_log = "none";
    const noneSeeded = seed(noneFixtures, fixedNow);
    const officeWorkstationMac = noneSeeded.unifi.stations.find((s) => s.name === "Office workstation")!.mac;
    expect(noneSeeded.traffic.some((r) => r.device === officeWorkstationMac)).toBe(true);
    expect(noneSeeded.logs.filter((r) => r.device === officeWorkstationMac)).toEqual([]);
  });

  it("matches Edge logging modes for live Follow samples with and without trials", () => {
    const runCycle = (mode: "all" | "blocked_and_problems" | "none", withTrial: boolean) => {
      const demo = session();
      demo.editProfile("guests", { query_log: mode });
      if (withTrial) demo.startTrial("guests", "kids-social");
      // Step through one full 24h replay cycle.
      for (let i = 0; i < 600; i++) demo.followQuery();
      return demo.read().queries.filter((q) => q.profile === "guests" && q.id.startsWith("live-"));
    };

    const allLive = runCycle("all", false);
    expect(allLive.some((q) => q.decision === "allow")).toBe(true);
    expect(allLive.some((q) => q.decision === "block")).toBe(true);
    expect(allLive.some((q) => q.decision === "servfail")).toBe(true);

    const problemsOnly = runCycle("blocked_and_problems", false);
    expect(problemsOnly.some((q) => q.decision === "block")).toBe(true);
    expect(problemsOnly.some((q) => q.decision === "allow")).toBe(false);
    expect(problemsOnly.some((q) => q.decision === "servfail")).toBe(false);

    const problemsWithTrial = runCycle("blocked_and_problems", true);
    expect(problemsWithTrial.some((q) => q.decision === "block")).toBe(true);
    expect(problemsWithTrial.some((q) => q.decision === "allow" && (q.trials?.length ?? 0) > 0)).toBe(true);
    expect(problemsWithTrial.some((q) => q.decision === "allow" && (q.trials?.length ?? 0) === 0)).toBe(false);
    expect(problemsWithTrial.some((q) => q.decision === "servfail")).toBe(false);

    const noneWithoutTrial = runCycle("none", false);
    expect(noneWithoutTrial).toEqual([]);

    const noneWithTrial = runCycle("none", true);
    expect(noneWithTrial.length).toBeGreaterThan(0);
    expect(noneWithTrial.every((q) => (q.trials?.length ?? 0) > 0)).toBe(true);
    expect(noneWithTrial.some((q) => q.decision === "block")).toBe(false);
    expect(noneWithTrial.some((q) => q.decision === "servfail")).toBe(false);

    // Follow also preserves seeded investigation queries added to state.logs (e.g. alert fixtures).
    const fullDemo = session();
    for (let i = 0; i < 600; i++) fullDemo.followQuery();
    const liveAll = fullDemo.read().queries.filter((q) => q.id.startsWith("live-"));
    expect(liveAll.some((q) => q.qname === "malware-c2.example.org")).toBe(true);
    expect(liveAll.some((q) => q.qname === "www.dnssec-failed.example")).toBe(true);
  });
});

describe("canonical IPv6 upstream observations and route eligibility", () => {
  const compressedV6 = "2606:4700:4700::1111";
  const expandedV6 = "2606:4700:4700:0000:0000:0000:0000:1111";
  const uppercaseV6 = "2606:4700:4700:0:0:0:0:1001";
  const expandedQuad9V6 = "2620:00FE:0000:0000:0000:0000:0000:00FE";

  function upstreamItem(values: Entry["values"], id = "u-custom", name = "Custom IPv6"): Entry {
    return { id, name, values };
  }

  it("matches observations and IPv4-only route eligibility identically for expanded and compressed IPv6 spellings", () => {
    const demo = session();
    const data = demo.read();

    // On Core, expanded and compressed IPv6 resolve to the same observation and canonical endpoint.
    const compressedItem = upstreamItem({ transport: "DoT", ip: compressedV6, port: "853", host: "one.one.one.one" }, "u-c");
    const expandedItem = upstreamItem({ transport: "DoT", ip: expandedV6, port: "853", host: "one.one.one.one" }, "u-e");

    const { rerender } = render(
      <EndpointHealth item={compressedItem} ctx={makeCtx(demo, data, { healthSource: ["core", () => {}] })} />,
    );
    expect(screen.getByText("DoT · [2606:4700:4700::1111]:853")).toBeInTheDocument();
    expect(screen.getByText("32")).toBeInTheDocument();
    expect(screen.getByText("14.1 ms")).toBeInTheDocument();

    rerender(<EndpointHealth item={expandedItem} ctx={makeCtx(demo, data, { healthSource: ["core", () => {}] })} />);
    expect(screen.getByText("DoT · [2606:4700:4700::1111]:853")).toBeInTheDocument();
    expect(screen.getByText("32")).toBeInTheDocument();
    expect(screen.getByText("14.1 ms")).toBeInTheDocument();

    // Secondary IPv6 expanded spelling also matches its observation on Core.
    const secondaryExpanded = upstreamItem({ transport: "DoT", ip: uppercaseV6, port: "853", host: "one.one.one.one" }, "u-s");
    rerender(<EndpointHealth item={secondaryExpanded} ctx={makeCtx(demo, data, { healthSource: ["core", () => {}] })} />);
    expect(screen.getByText("DoT · [2606:4700:4700::1001]:853")).toBeInTheDocument();
    expect(screen.getByText("27")).toBeInTheDocument();
    expect(screen.getByText("19.3 ms")).toBeInTheDocument();

    // On an IPv4-only gateway (Home gateway / e-home), both spellings and Quad9 IPv6 are skipped for missing IPv6 route.
    for (const item of [
      compressedItem,
      expandedItem,
      upstreamItem({ transport: "DoT", ip: expandedQuad9V6, port: "853", host: "dns.quad9.net" }, "u-q9"),
    ]) {
      rerender(<EndpointHealth item={item} ctx={makeCtx(demo, data, { healthSource: ["e-home", () => {}] })} />);
      expect(screen.getByText("Skipped · No IPv6 route from this gateway.")).toBeInTheDocument();
    }

    // Group ServerList shows the same route eligibility and observations for expanded standalone IPv6 members.
    const group: Entry = {
      id: "g-v6",
      name: "Custom IPv6 group",
      values: { strategy: "Fastest", members: ["u-e"] },
    };
    const dataWithCustom: Data = { ...data, upstreams: [...data.upstreams, expandedItem] };
    rerender(<ServerList item={group} ctx={makeCtx(demo, dataWithCustom, { healthSource: ["core", () => {}] })} />);
    expect(screen.getByText("Healthy")).toBeInTheDocument();

    rerender(<ServerList item={group} ctx={makeCtx(demo, dataWithCustom, { healthSource: ["e-home", () => {}] })} />);
    expect(screen.getByText("No IPv6 route from this gateway.")).toBeInTheDocument();
    expect(screen.getByText("Skipped")).toBeInTheDocument();

    // Non-WAN IPv6 (e.g. ULA) is not treated as an Internet WAN address on the IPv4-only gateway.
    const ulaItem = upstreamItem({ transport: "DoT", ip: "fd00:0000:0000:0000:0000:0000:0000:0001", port: "853", host: "one.one.one.one" });
    rerender(<EndpointHealth item={ulaItem} ctx={makeCtx(demo, data, { healthSource: ["e-home", () => {}] })} />);
    expect(screen.getByText("No recorded queries for this endpoint.")).toBeInTheDocument();
  });

  it("preserves transport, port, TLS host, DoH path, and sender checks for observations", () => {
    const demo = session();
    const data = demo.read();

    const cases: { label: string; source: string; values: Entry["values"]; hasObservation: boolean }[] = [
      {
        label: "wrong transport",
        source: "core",
        values: { transport: "DoH", ip: expandedV6, port: "853", host: "one.one.one.one", path: "/dns-query" },
        hasObservation: false,
      },
      {
        label: "wrong port",
        source: "core",
        values: { transport: "DoT", ip: expandedV6, port: "8853", host: "one.one.one.one" },
        hasObservation: false,
      },
      {
        label: "wrong TLS host",
        source: "core",
        values: { transport: "DoT", ip: expandedV6, port: "853", host: "other.example" },
        hasObservation: false,
      },
      {
        label: "wrong sender for IPv6 (e-office instead of core)",
        source: "e-office",
        values: { transport: "DoT", ip: expandedV6, port: "853", host: "one.one.one.one" },
        hasObservation: false,
      },
      {
        label: "wrong sender for IPv4 (core instead of e-home)",
        source: "core",
        values: { transport: "DoT", ip: "1.1.1.1", port: "853", host: "one.one.one.one" },
        hasObservation: false,
      },
      {
        label: "DoH default path matches on e-home",
        source: "e-home",
        values: { transport: "DoH", ip: "1.1.1.1", port: "443", host: "cloudflare-dns.com", path: "/dns-query" },
        hasObservation: true,
      },
      {
        label: "DoH non-default path rejected",
        source: "e-home",
        values: { transport: "DoH", ip: "1.1.1.1", port: "443", host: "cloudflare-dns.com", path: "/custom" },
        hasObservation: false,
      },
    ];

    for (const c of cases) {
      cleanup();
      render(
        <EndpointHealth
          item={upstreamItem(c.values)}
          ctx={makeCtx(demo, data, { healthSource: [c.source, () => {}] })}
        />,
      );
      if (c.hasObservation) {
        expect(screen.getByText("53"), c.label).toBeInTheDocument();
      } else {
        expect(screen.getByText("No recorded queries for this endpoint."), c.label).toBeInTheDocument();
      }
    }
  });
});

describe("lookup EDE sentinel trimming, validation, and persistence", () => {
  it("accepts a single none with surrounding whitespace, trims it, rejects combinations, and enforces numeric bounds", () => {
    const data = session().read();
    const values = { module: "dns", group: "quad9" };
    const makeRule = (ede: string) => [{ id: "a".repeat(32), verdict: "block" as const, when: { ede } }];

    for (const sentinel of ["none", " none ", "\tnone\n"]) {
      const input = makeRule(sentinel);
      const normalized = validateLookup(data, values, input);
      expect(normalized[0]?.when.ede).toBe("none");
      expect(normalizeLookupRules(input)[0]?.when.ede).toBe("none");
      if (sentinel === "none") expect(normalizeLookupRules(input)).toBe(input);
    }

    // Valid numeric codes and bounds (0..=65535, up to 64 entries).
    expect(validateLookup(data, values, makeRule("0"))[0]?.when.ede).toBe("0");
    expect(validateLookup(data, values, makeRule(" 15 , 16 "))[0]?.when.ede).toBe("15 , 16");
    expect(validateLookup(data, values, makeRule("65535"))[0]?.when.ede).toBe("65535");
    expect(validateLookup(data, values, makeRule(Array.from({ length: 64 }, (_, i) => String(i)).join(", ")))).toHaveLength(1);

    // Reject none combined with numeric codes, duplicates, uppercase, out-of-range, fractions, and empty values.
    const invalid = [
      "none, 15",
      "15, none",
      " none , 15 ",
      "none, none",
      "none,",
      ", none",
      "NONE",
      "-1",
      "65536",
      "15, 65536",
      "15.5",
      "1e2",
      "",
      "   ",
      Array.from({ length: 65 }, (_, i) => String(i)).join(", "),
    ];
    for (const bad of invalid) {
      expect(() => validateLookup(data, values, makeRule(bad)), JSON.stringify(bad)).toThrow(/Extended DNS error/);
    }
  });

  it("trims and persists EDE none through CatalogEditor and rejects combined none + code", () => {
    const demo = session();
    const lookupId = demo.read().lookups[0]!.id;

    function EditorHarness() {
      const [data, setData] = useState(() => demo.read());
      const item = data.lookups.find((l) => l.id === lookupId)!;
      const nameDraft = useState(item.name);
      return (
        <CatalogEditor
          page="lookups"
          item={item}
          ctx={makeCtx(demo, data, {
            nameDraft,
            changed: () => setData(demo.read()),
          })}
        />
      );
    }

    render(<EditorHarness />);

    // Open Verdict rules section and edit Rule 1.
    fireEvent.click(screen.getByText(/Verdict rules/));
    fireEvent.click(screen.getByRole("button", { name: /^Edit rule 1,/ }));
    const edeInput = screen.getByLabelText("Extended DNS error");

    // Reject combination with numeric code and out-of-range numeric code without persisting.
    for (const invalid of ["none, 15", "65536"]) {
      fireEvent.change(edeInput, { target: { value: invalid } });
      fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
      expect(screen.getByRole("alert")).toHaveTextContent(/Extended DNS error/);
      expect(makeLookupEntry(demo, lookupId).rules).toBeUndefined();
    }

    // Accept single none with surrounding whitespace and persist trimmed "none".
    fireEvent.change(edeInput, { target: { value: "  none  " } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Apply Changes" })).not.toBeInTheDocument();
    expect(makeLookupEntry(demo, lookupId).rules?.[0]?.when.ede).toBe("none");
    expect(screen.getByLabelText("Extended DNS error")).toHaveValue("none");
    // Collapsed rule summary displays "No EDE".
    fireEvent.click(screen.getByRole("button", { name: "Finish editing rule 1" }));
    expect(screen.getByRole("button", { name: "Edit rule 1, No EDE, block" })).toBeInTheDocument();
  });
});

describe("settings numeric day serialization, bounds, reload, and reset", () => {
  it("serializes scientific integer day inputs cleanly and rejects bounds and fractions", () => {
    const field = { label: "Short-term storage (days)", min: 1, max: 366 };
    expect(parseDaysSetting("1e1", field)).toBe("10d");
    expect(parseDaysSetting("1E1", field)).toBe("10d");
    expect(parseDaysSetting(" 1e1 ", field)).toBe("10d");
    expect(parseDaysSetting("1", field)).toBe("1d");
    expect(parseDaysSetting("1e0", field)).toBe("1d");
    expect(parseDaysSetting("366", field)).toBe("366d");
    expect(parseDaysSetting("3.66e2", field)).toBe("366d");
    expect(parseDaysSetting(null, field)).toBeNull();

    // The serialized duration is accepted by both UI and Core-mirror duration parsers.
    expect(parseCoreDuration(parseDaysSetting("1e1", field)!)).toBe(10 * 86_400);
    expect(durationSecs(parseDaysSetting("1e1", field)!)).toBe(10 * 86_400);
    expect(edgeRetentionH(parseDaysSetting("1e1", field)!)).toBe(240);
    expect(parseCoreDuration("1e1d")).toBeNull();
    expect(durationSecs("1e1d")).toBeNull();

    for (const invalid of ["0", "-1", "367", "1e3", "1.5", "1e-1", "0.5", "1.25e1", "", "   ", "10d", "0x10", "1e309"]) {
      expect(() => parseDaysSetting(invalid, field), JSON.stringify(invalid)).toThrow(/whole number of days from 1 to 366/);
    }

    // Demo PUT /settings also rejects unparseable/out-of-bounds retention strings like 1e1d.
    const state = seed(structuredClone({ ...wave5, ...core }));
    expect(handle(state, "PUT", "/settings", new URLSearchParams(), { retention: { short_term: "1e1d" } }, state.startedAt).status).toBe(422);
    expect(handle(state, "PUT", "/settings", new URLSearchParams(), { retention: { short_term: "367d" } }, state.startedAt).status).toBe(422);
    expect(handle(state, "PUT", "/settings", new URLSearchParams(), { retention: { short_term: "10d" } }, state.startedAt).status).toBe(200);
  });

  it("saves 1e1 as 10d in SystemSettings, enforces bounds and fractions, survives reload, and resets cleanly", () => {
    const demo = session();

    function SettingsHarness() {
      const [data, setData] = useState(() => demo.read());
      return (
        <SystemSettings
          ctx={makeCtx(demo, data, {
            changed: () => setData(demo.read()),
          })}
        />
      );
    }

    const view = render(<SettingsHarness />);
    const shortInput = () => screen.getByLabelText<HTMLInputElement>("Short-term storage (days)");
    const longInput = () => screen.getByLabelText<HTMLInputElement>("Long-term storage (days)");
    const submitForm = () => {
      const form = document.querySelector("form.inline-edit");
      if (!form) throw Error("Missing settings form");
      fireEvent.submit(form);
    };

    // Entering 1e1 saves 10d (not 1e1d).
    fireEvent.change(shortInput(), { target: { value: "1e1" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.retention?.short_term).toBe("10d");
    expect(demo.read().settings.stored).toContain("retention.short_term");

    // Reloading SystemSettings restores the canonical "10" value and override state.
    view.unmount();
    const reloaded = render(<SettingsHarness />);
    expect(shortInput().value).toBe("10");
    expect(screen.getByRole("button", { name: "Reset Short-term storage (days) to default" })).toBeInTheDocument();

    // Bounds and invalid fractions are rejected without overwriting the saved 10d value.
    for (const invalid of ["0", "367", "1.5", "1e-1"]) {
      fireEvent.change(shortInput(), { target: { value: invalid } });
      submitForm();
      expect(screen.getByRole("alert")).toHaveTextContent(/whole number of days from 1 to 366/);
      expect(demo.read().settings.settings.retention?.short_term).toBe("10d");
    }

    // Reset restores the default 3d and survives reload.
    fireEvent.click(screen.getByRole("button", { name: "Reset Short-term storage (days) to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.retention?.short_term).toBe("3d");
    expect(demo.read().settings.stored).not.toContain("retention.short_term");

    reloaded.unmount();
    render(<SettingsHarness />);
    expect(shortInput().value).toBe("3");
    expect(screen.queryByRole("button", { name: "Reset Short-term storage (days) to default" })).not.toBeInTheDocument();

    // Long-term storage also saves 1e1 as 10d and resets to 60d.
    fireEvent.change(longInput(), { target: { value: "1e1" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.retention?.long_term).toBe("10d");
    const longSection = document.getElementById("settings-retention")!;
    fireEvent.click(within(longSection).getByRole("button", { name: "Reset Long-term storage (days) to default" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.retention?.long_term).toBe("60d");
    expect(longInput().value).toBe("60");

    // Whole-day durations serialized in hours or weeks (e.g. Core's "72h" or "1w") display as whole days.
    demo.saveSettings({ retention: { short_term: "72h", long_term: "1w" } }, demo.read().safety);
    cleanup();
    render(<SettingsHarness />);
    expect(shortInput().value).toBe("3");
    expect(longInput().value).toBe("7");
  });

  it("preserves a disabled metrics.port of 0 across unrelated Settings saves and rejects 0 when metrics are enabled", () => {
    const demo = session();
    demo.saveSettings({ metrics: { enabled: false, port: 0 } }, demo.read().safety);

    function SettingsHarness() {
      const [, setTick] = useState(0);
      const ctx = {
        data: demo.read(),
        demo,
        changed: () => setTick((n) => n + 1),
        overridesOnly: false,
        toggleOverrides: () => {},
        go: Object.assign(() => {}, {
          link: () => ({ href: "#", onClick: () => {} }),
        }),
        createDependency: () => {},
      } as unknown as Omit<DetailProps, "nameDraft">;
      return <SystemSettings ctx={ctx} />;
    }

    render(<SettingsHarness />);
    const metricsSection = document.getElementById("settings-metrics")!;
    const portInput = within(metricsSection).getByLabelText<HTMLInputElement>("Port");
    expect(portInput.value).toBe("0");
    expect(portInput.min).toBe("0");
    expect(portInput.checkValidity()).toBe(true);

    // Unrelated edit saves cleanly without HTML constraint validation blocking on metrics.port === 0.
    const shortInput = screen.getByLabelText<HTMLInputElement>("Short-term storage (days)");
    fireEvent.change(shortInput, { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.retention?.short_term).toBe("5d");
    expect(demo.read().settings.settings.metrics).toMatchObject({ enabled: false, port: 0 });

    // Enabling metrics switches the port minimum to 1 and rejects saving port 0.
    const metricsToggle = within(metricsSection).getByRole("switch", { name: "Enable metrics endpoint" });
    fireEvent.click(metricsToggle);
    expect(portInput.min).toBe("1");
    expect(portInput.checkValidity()).toBe(false);
    const form = portInput.closest("form")!;
    fireEvent.submit(form);
    expect(screen.getByRole("alert")).toHaveTextContent(/1 to 65535/i);
    expect(demo.read().settings.settings.metrics?.enabled).toBe(false);

    // Providing a valid port allows saving.
    fireEvent.change(portInput, { target: { value: "9464" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(demo.read().settings.settings.metrics).toMatchObject({ enabled: true, port: 9464 });
  });
});
