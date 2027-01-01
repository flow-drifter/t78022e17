import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "@/api/http";
import { makeQueryClient } from "@/lib/query-client";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, socket } from "@/test/sockets";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("live query investigations, timelines, expired logs, and coverage (#1004)", () => {
  it("pins explicit UTC bounds, marks expired logs on the chart, applies would_block to totals/logs/export, and preserves exact trace & async_waterfall", async () => {
    const savedBlobs: { name: string; text: string }[] = [];
    vi.spyOn(http, "saveBlob").mockImplementation((blob, name) => {
      void blob.text().then((text) => savedBlobs.push({ name, text }));
    });

    const recordId = "2026112401_e-home_boot1_42";
    const exactTrace = {
      spans: [
        {
          id: 0,
          parent: null,
          operation: "admission",
          source: "listener",
          outcome: "ok",
          start_us: 0,
          duration_us: 120,
        },
        {
          id: 1,
          parent: null,
          operation: "resolution",
          source: "cloudflare",
          outcome: "answered",
          start_us: 140,
          duration_us: 1850,
        },
      ],
      delivery: { start_us: 2000, end_us: 2150, outcome: "sent" },
      truncated: true,
    };
    const exactAsync = {
      spans: [
        {
          provider: "q9",
          outcome: "block",
          queued_us: 100,
          start_us: 600,
          end_us: 2800,
          shared: true,
          prior_failures: 1,
        },
      ],
      truncated: true,
    };

    const logRow = {
      id: recordId,
      ts: "2026-11-24T01:30:00Z",
      edge: "e-home",
      boot: "boot1",
      seq: 42,
      listener: "lan",
      proto: "udp",
      source_addr: "192.0.2.15",
      device: "aa:bb:cc:dd:ee:01",
      device_key: "mac:aa:bb:cc:dd:ee:01",
      mac: "aa:bb:cc:dd:ee:01",
      network: "net-lan",
      profile: "family",
      selected: "network_profile",
      assignment: "asgn-99",
      refusal: null,
      qname: "bad.evil.example",
      qtype: "A",
      rcode: "NOERROR",
      decision: "allow",
      reason: { kind: "bundle", bundle: "block-common", stage: "query" },
      answers: ["198.51.100.7"],
      cname: [],
      targets: [],
      tc: false,
      do: true,
      truncated: false,
      answer_missing: false,
      incomplete: false,
      answer_id: "ans-42",
      wire_check: "mismatch",
      cold_check: "missed",
      cold_unchecked: ["cold-sec"],
    };

    const api = mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-11-24T01:00:00Z", retention_s: 86400, sample_s: null },
          dnssec_results: { retained_from: "2026-11-24T01:00:00Z", retention_s: 86400, sample_s: null },
          metrics: { retained_from: "2026-11-20T00:00:00Z", retention_s: 2592000, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      {
        method: "GET",
        path: "/alerts",
        body: {
          items: [
            {
              id: 500,
              kind: "category_blocked",
              dedupe_key: "category_blocked:evil.example",
              title: "Blocked bad.evil.example",
              type: "security",
              area: "traffic",
              severity: "critical",
              edge: "e-home",
              bundle: "block-common",
              feed: null,
              feed_provider: null,
              first_seen: "2026-11-24T01:00:00Z",
              last_seen: "2026-11-24T01:30:00Z",
              count: 3,
              state: "open",
              resolved_by_hand: false,
              details: { name: "evil.example" },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T01:35:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/bundles",
        body: {
          items: [
            { id: "block-common", name: "Block common", purpose: "block", feeds: [] },
            { id: "trial-strict", name: "Trial strict", purpose: "block", feeds: [] },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/unifi/known-devices",
        body: [
          { id: "dev-tablet", edge: "e-home", mac: "aa:bb:cc:dd:ee:01", name: "Family tablet", unifi_device: false },
        ],
      },
      {
        method: "GET",
        path: "/lookup-providers",
        body: {
          items: [{ id: "q9", name: "Quad9 Threat", module: "dns", category: "security" }],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/logs",
        body: () => ({ items: [logRow], next_cursor: null }),
      },
      {
        method: "GET",
        path: "/logs/totals",
        body: (c: Call) => ({
          total: c.query.get("would_block") === "trial-strict" ? 1 : 9,
          by_decision: { allow: 1, block: 0, rewrite: 0, refused: 0, servfail: 0 },
          complete: true,
          from: "2026-11-24T01:00:00Z",
          to: c.query.get("to") ?? "2026-11-24T02:00:00Z",
          over_time: [{
            labels: { decision: "allow" },
            points: [[Date.parse("2026-11-24T00:00:00Z") / 1000, 0], [Date.parse("2026-11-24T01:00:00Z") / 1000, 1]],
          }],
          step_s: 3600,
          most: null,
        }),
      },
      {
        method: "GET",
        path: `/logs/${recordId}`,
        body: {
          ...logRow,
          ctag: "family",
          device_id: "dev-tablet",
          device_context: {
            at: "2026-11-24T01:30:00Z",
            confidence: "high",
            edge: "e-home",
            flags: [],
            identity: "mac",
            location: "wireless",
            mac: "aa:bb:cc:dd:ee:01",
            membership: [],
            name: "Family tablet",
            neighbours: [],
            network: "Home LAN",
            parents: [],
            record: recordId,
            resolved_at: "2026-11-24T01:30:01Z",
            essid: "HomeWiFi",
          },
          context: {
            profile_selection: { listener: "lan", reason: "network_profile" },
            policy: {
              edge_config: "cfg-abcdef0123456789",
              edge_config_recorded: "cfg-abcdef01234567",
              bundles: {
                "block-common": {
                  head: null,
                  recorded: "deadbeef01234567",
                  partial: false,
                },
              },
            },
            since: { profile_changed: true, bundle_changed: ["block-common"], complete: false },
          },
          response: {
            incomplete: false,
            approximate: false,
            records: ["bad.evil.example. 60 IN A 198.51.100.7"],
            decoded: {
              rcode: "NOERROR",
              flags: ["qr", "rd", "ra"],
              complete: true,
              answer: [{ name: "bad.evil.example", ttl: 60, type: "A", data: "198.51.100.7" }],
              authority: [],
              additional: [{ name: ".", ttl: 0, type: "OPT", class: "IN", data: "udp=1232" }],
            },
          },
          answer: {
            answer_id: "ans-42",
            records: ["bad.evil.example. 60 IN A 198.51.100.7"],
            decoded: null,
          },
          attribution: {
            state: "complete",
            self_check: "ok",
            self_check_reason: null,
            unavailable: [],
            comparisons: [],
            decisive: [1, "block-common"],
            matches: [{ feed: "manual-block", text: "||evil.example^", line: 7, format: "adblock", role: "decisive" }],
          },
          would_blocks: [{ bundle: "trial-strict", head: "1122334455667788", stage: "query", matches: [] }],
          lookups: [
            {
              provider: "q9",
              verdict: "block",
              ms: 18,
              reason: "malware",
              source: "cache",
              retry: false,
              score: null,
              detail: null,
              timed_out: false,
            },
          ],
          trace: exactTrace,
          async_waterfall: exactAsync,
        },
      },
      {
        method: "GET",
        path: "/bundles/block-common/explain",
        refuses: true,
        body: (c: Call) => {
          if (c.query.get("head")) {
            return reply(410, {
              error: { code: "version_not_retained", message: "bundle version not retained" },
            });
          }
          return {
            bundle: "block-common",
            name: "bad.evil.example",
            outcome: "block",
            step: "query",
            built: { status: "same" },
            feed_runs: { "manual-block": 3 },
            represents: { kind: "current_feeds", head: null, built_at: null },
            matches: [{ feed: "manual-block", line: 7, role: "decisive", rule: "||evil.example^" }],
          };
        },
      },
      {
        method: "GET",
        path: "/dnssec/results",
        body: {
          items: [
            {
              id: 88,
              answer_id: "ans-42",
              at: "2026-11-24T01:30:05Z",
              name: "bad.evil.example",
              qtype: "A",
              outcome: "bogus",
              ede: 6,
              ede_text: "DNSSEC Bogus",
              group: "cloudflare",
              groups: ["cloudflare"],
              clients: ["192.0.2.15"],
              edges: ["e-home"],
              zone: "evil.example",
              proof: "RRSIG expired",
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/dnssec/results/88",
        body: {
          id: 88,
          answer_id: "ans-42",
          at: "2026-11-24T01:30:05Z",
          name: "bad.evil.example",
          qtype: "A",
          outcome: "bogus",
          ede: 6,
          ede_text: "DNSSEC Bogus",
          group: "cloudflare",
          groups: ["cloudflare"],
          clients: ["192.0.2.15"],
          edges: ["e-home"],
          zone: "evil.example",
          proof: "RRSIG expired",
        },
      },
    ]);

    renderLive("/queries?from=2026-11-24T00:00:00Z&to=2026-11-24T02:00:00Z&would_block=trial-strict");
    await screen.findByRole("heading", { name: "Queries" });

    const chart = await screen.findByRole("slider", { name: /1 query/ });
    expect(chart).toContainElement(await screen.findByText("Expired"));
    expect(chart.querySelector(".missing-label")).toHaveTextContent(/^Expired$/);
    expect(screen.queryByText("Partial query log coverage")).not.toBeInTheDocument();
    expect(chart.querySelectorAll(".chart-expired .bucket")).toHaveLength(1);
    fireEvent.focus(chart);
    expect(chart.getAttribute("aria-valuetext")).toContain("Expired before");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Queries 1");

    // Flagged domain is defanged for display only.
    expect(await screen.findByText("bad[.]evil[.]example")).toBeInTheDocument();

    // Exact URL bounds & would_block are preserved and applied to BOTH /logs and /logs/totals.
    const sp = new URLSearchParams(window.location.search);
    expect(sp.get("from")).toBe("2026-11-24T00:00:00Z");
    expect(sp.get("to")).toBe("2026-11-24T02:00:00Z");
    expect(sp.get("would_block")).toBe("trial-strict");
    const logCall = api.calls.find((c) => c.path === "/logs");
    const totalsCall = api.calls.find((c) => c.path === "/logs/totals");
    expect(logCall?.query.get("would_block")).toBe("trial-strict");
    expect(totalsCall?.query.get("would_block")).toBe("trial-strict");

    // Export uses the exact same filter and preserves original un-defanged qname in exported JSON.
    fireEvent.click(screen.getByRole("button", { name: "Export matching queries" }));
    await waitFor(() => expect(savedBlobs.some((b) => b.name === "picket-queries.json")).toBe(true));
    const exportedQueries: unknown = JSON.parse(savedBlobs.find((b) => b.name === "picket-queries.json")!.text);
    expect(exportedQueries).toMatchObject({
      filter: { would_block: "trial-strict" },
      items: [{ qname: "bad.evil.example" }],
    });

    // Open query inspector: verify recorded context, assignment, un-defanged rule, 410 head explain, DNSSEC, additional records, and window preservation.
    fireEvent.click(screen.getByRole("link", { name: /bad\[\.\]evil\[\.\]example/ }));
    expect(await screen.findByText("asgn-99")).toBeInTheDocument();
    expect(screen.getByText("Profile changed since this query")).toBeInTheDocument();
    expect(screen.getByText("||evil.example^")).toBeInTheDocument();
    expect(screen.getByText("Additional records (1)")).toBeInTheDocument();
    expect(await screen.findByText("EDE 6 (DNSSEC Bogus)")).toBeInTheDocument();
    const dnssecCall = api.calls.find((c) => c.path === "/dnssec/results");
    expect(dnssecCall?.query.get("answer_id")).toBe("ans-42");

    // "Same name" preserves the active investigation window.
    const sameNameHref = screen.getByRole("link", { name: /Same name/i }).getAttribute("href") ?? "";
    expect(sameNameHref).toContain("from=2026-11-24T00:00:00Z");
    expect(sameNameHref).toContain("to=2026-11-24T02:00:00Z");

    // Pruned bundle version (head: null, recorded: deadbeef01234567) still allows explaining at recorded head with full query context.
    fireEvent.click(screen.getByRole("button", { name: /Explain at recorded head/i }));
    expect(await screen.findByText("Historical bundle version no longer retained")).toBeInTheDocument();
    const explainCall = api.calls.find((c) => c.path === "/bundles/block-common/explain");
    expect(explainCall?.query.get("head")).toBe("deadbeef01234567");
    expect(explainCall?.query.get("qtype")).toBe("A");
    expect(explainCall?.query.get("client")).toBe("aa:bb:cc:dd:ee:01");
    expect(explainCall?.query.get("source_addr")).toBe("192.0.2.15");
    expect(explainCall?.query.get("tags")).toBe("family");
    fireEvent.click(screen.getByRole("button", { name: "Check this bundle again" }));
    expect(await screen.findByText("Current feeds")).toBeInTheDocument();

    // Exact DNSSEC details (including proof error) render directly without a redundant full-record fetch button.
    expect(await screen.findByText("RRSIG expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Load full validation record/i })).not.toBeInTheDocument();

    // Switch to Timeline tab: check units, truncation notices, and exact JSON timeline export.
    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    expect(await screen.findByText("Request trace truncated")).toBeInTheDocument();
    expect(screen.getByText("Background trace truncated")).toBeInTheDocument();
    expect(screen.getAllByText(/2\.15 ms/).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /Export timeline/i }));
    await waitFor(() => expect(savedBlobs.some((b) => b.name === `picket-timeline-${recordId}.json`)).toBe(true));
    const timelineJson: unknown = JSON.parse(
      savedBlobs.find((b) => b.name === `picket-timeline-${recordId}.json`)!.text,
    );
    expect(timelineJson).toMatchObject({
      trace: exactTrace,
      async_waterfall: exactAsync,
    });
  });

  it("splits a tiny expired prefix off a counted bucket and keeps retained zeroes distinct", async () => {
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    const cutoff = "2026-11-24T00:00:01.234567Z";
    const start = Date.parse(from) / 1000;
    mockApi([
      { path: "/coverage", body: { query_logs: { retained_from: null, retention_s: 86400 }, metrics: {} } },
      { path: "/logs", body: { items: [], next_cursor: null } },
      {
        path: "/logs/totals",
        body: {
          total: 3, by_decision: { allow: 3, block: 0 }, complete: true, from: cutoff, to, step_s: 3600,
          over_time: [{ labels: { decision: "allow" }, points: [[start, 3], [start + 3600, 0]] }],
        },
      },
    ]);
    renderLive(`/queries?from=${from}&to=${to}`);
    const chart = await screen.findByRole("slider", { name: /3 queries/ });
    expect(chart.querySelectorAll(".bar-stack")).toHaveLength(1);
    fireEvent.focus(chart);
    expect(chart.getAttribute("aria-valuetext")).toContain("00:00:01.234567");
    expect(chart.querySelector(".chart-tip")).toHaveTextContent("00:00:01.234567");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Queries 3");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Queries 0");
    fireEvent.keyDown(chart, { key: "Home" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Expired before");
  });

  it("keeps partial coverage visible with zero matches and distinguishes uncounted partitions", async () => {
    const from = "2026-11-24T00:00:00Z";
    const to = "2026-11-24T02:00:00Z";
    const retained = "2026-11-24T00:30:00Z";
    const counted = "2026-11-24T01:15:00Z";
    mockApi([
      { path: "/coverage", body: { query_logs: { retained_from: retained, retention_s: 86400 }, metrics: {} } },
      { path: "/logs", body: { items: [], next_cursor: null } },
      {
        path: "/logs/totals",
        body: {
          total: 0, by_decision: {}, complete: false, from: counted, to, step_s: 3600,
          over_time: [{ labels: { decision: "allow" }, points: [[Date.parse("2026-11-24T01:00:00Z") / 1000, 0]] }],
        },
      },
    ]);
    renderLive(`/queries?from=${from}&to=${to}`);
    const chart = await screen.findByRole("slider", { name: /0 queries/ });
    expect(screen.getByText("Totals cover newest partitions")).toBeInTheDocument();
    expect(chart.getAttribute("aria-valuetext")).toContain("Expired before");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Data unavailable");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart.getAttribute("aria-valuetext")).toContain("Queries 0");
  });

  describe("time before the first query log", () => {
    const at = (hour: number) => new Date(Date.UTC(2026, 10, 24, hour)).toISOString();

    /** Queries from 00:00 to 06:00 with 5 in the last hour, of a Core that keeps what it has from `kept` on. */
    async function renderHours(
      labels: string[],
      { began, kept = 0 }: { began: string; kept?: number },
    ) {
      mockApi([
        { path: "/coverage", body: { query_logs: {}, metrics: {}, logs_began: began } },
        { path: "/logs", body: { items: [], next_cursor: null } },
        {
          path: "/logs/totals",
          body: {
            total: 5, by_decision: { allow: 5 }, complete: true, from: at(kept), to: at(6), step_s: 3600,
            over_time: [{
              labels: { decision: "allow" },
              points: Array.from({ length: 6 - kept }, (_, i) => [Date.parse(at(kept + i)) / 1000, kept + i === 5 ? 5 : 0]),
            }],
          },
        },
      ]);
      renderLive(`/queries?from=${at(0)}&to=${at(6)}`);
      const chart = await screen.findByRole("slider", { name: /5 queries/ });
      await waitFor(() =>
        expect(Array.from(chart.querySelectorAll(".missing-label"), (el) => el.textContent)).toEqual(labels),
      );
      fireEvent.focus(chart);
      const steps = Array.from({ length: Number(chart.getAttribute("aria-valuemax")) }, () => {
        const text = chart.querySelector(".chart-tip")?.textContent ?? "";
        fireEvent.keyDown(chart, { key: "ArrowRight" });
        return /No data yet|Expired before|Data unavailable|Queries\d+/.exec(text)?.[0];
      });
      return { steps: [...new Set(steps)], chart };
    }

    it("is no data yet on a new Core, and the hour of the first log counts", async () => {
      const { steps, chart } = await renderHours(["No data yet"], { began: "2026-11-24T04:20:00Z" });
      expect(steps).toEqual(["No data yet", "Queries0", "Queries5"]);
      expect(chart.querySelectorAll(".missing .bucket")).toHaveLength(4);
    });

    it("is no data yet on a new Core also where the range reaches past the retention time", async () => {
      const { steps } = await renderHours(["No data yet"], { began: at(4), kept: 2 });
      expect(steps).toEqual(["No data yet", "Queries0", "Queries5"]);
    });

    it("is expired on a Core older than the retention time", async () => {
      const { steps } = await renderHours(["Expired"], { began: "2026-11-01T00:00:00Z", kept: 2 });
      expect(steps).toEqual(["Expired before", "Queries0", "Queries5"]);
    });

    it("has both where the log began in the range and its start has been deleted", async () => {
      const { steps } = await renderHours(["No data yet", "Expired"], { began: at(1), kept: 3 });
      expect(steps).toEqual(["No data yet", "Expired before", "Queries0", "Queries5"]);
    });

    it("hides no count from before the log began, which a gateway can deliver in its first hour", async () => {
      const { steps } = await renderHours(["No data yet"], { began: at(6) });
      expect(steps).toEqual(["No data yet", "Queries5"]);
    });

    it("counts 0 where an old Core logged nothing within the retention time", async () => {
      const { steps } = await renderHours([], { began: "2026-11-01T00:00:00Z" });
      expect(steps).toEqual(["Queries0", "Queries5"]);
    });
  });

  it("shows a wholly expired window once when both log requests reject the range", async () => {
    const cutoff = "2026-11-24T02:00:00Z";
    const error = { code: "range_not_retained", message: "Outside retention", details: { retained_from: cutoff } };
    mockApi([
      { path: "/coverage", body: { query_logs: { retained_from: null, retention_s: 86400 }, metrics: {} } },
      { path: "/logs", status: 422, body: { error } },
      { path: "/logs/totals", status: 422, body: { error } },
    ]);
    renderLive(`/queries?from=2026-11-24T00:00:00Z&to=${cutoff}`);
    const chart = await screen.findByRole("slider", { name: "Query logs expired" });
    const count = Number(chart.getAttribute("aria-valuemax"));
    expect(count).toBeGreaterThan(1);
    expect(count).toBeLessThanOrEqual(101);
    expect(chart.querySelectorAll(".missing-label")).toHaveLength(1);
    fireEvent.focus(chart);
    const first = chart.getAttribute("aria-valuetext");
    fireEvent.keyDown(chart, { key: "End" });
    expect(chart.getAttribute("aria-valuetext")).not.toBe(first);
    expect(chart.getAttribute("aria-valuetext")).toContain("Expired before");
    expect(chart.getAttribute("aria-valuetext")).not.toContain("Queries 0");
    expect(screen.queryByText(/Could not load quer|No matching queries/)).not.toBeInTheDocument();

    fireEvent.keyDown(chart, { key: "ArrowLeft", shiftKey: true });
    fireEvent.keyDown(chart, { key: "Enter" });
    const params = new URLSearchParams(window.location.search);
    expect(params.get("parent_to")).toBe(cutoff);
    expect(params.get("from")).toBe("2026-11-24T01:56:00Z");
  });

  it("handles expired query record lookup by ID (404) with retention coverage notice", async () => {
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-11-24T00:00:00Z", retention_s: 86400, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      {
        method: "GET",
        path: "/logs/expired-rec-1",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "query record not found" } }),
      },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/queries/expired-rec-1");
    expect(await screen.findByText("Query record expired or not found")).toBeInTheDocument();
    expect(screen.getByText(/Retained query logs currently start at/i)).toBeInTheDocument();
  });

  it("distinguishes failed/cancelled DNS reply delivery and renders zero-match attribution self-check failures", async () => {
    mockApi([
      {
        method: "GET",
        path: "/logs/rec-fail-1",
        body: {
          id: "rec-fail-1",
          ts: "2026-11-24T01:30:00Z",
          edge: "e-home",
          boot: "b1",
          seq: 9,
          listener: "lan",
          proto: "udp",
          source_addr: "192.0.2.15",
          device: null,
          device_key: "addr:192.0.2.15",
          mac: null,
          network: null,
          profile: "default",
          selected: "network_profile",
          assignment: null,
          refusal: null,
          qname: "broken.example",
          qtype: "AAAA",
          rcode: "SERVFAIL",
          decision: "servfail",
          reason: null,
          answers: [],
          cname: [],
          targets: [],
          tc: false,
          do: false,
          truncated: false,
          answer_missing: false,
          incomplete: false,
          answer_id: null,
          cold_unchecked: [],
          context: {
            profile_selection: { listener: "lan", reason: "network_profile" },
            policy: { edge_config: null, edge_config_recorded: null, bundles: {} },
            since: { profile_changed: false, bundle_changed: [], complete: true },
          },
          response: { incomplete: false, approximate: false, records: [], decoded: null },
          answer: null,
          attribution: {
            state: "incomplete",
            self_check: "mismatch",
            self_check_reason: "decision",
            unavailable: [{ bundle: "b1", head: "0123456789abcdef", reason: "pruned" }],
            comparisons: [],
            decisive: null,
            matches: [],
          },
          would_blocks: [],
          lookups: [
            {
              provider: "q9",
              verdict: null,
              ms: 500,
              reason: null,
              source: "provider",
              retry: false,
              score: null,
              detail: null,
              timed_out: true,
            },
          ],
          trace: {
            spans: [
              { id: 0, parent: null, operation: "admission", source: "lan", outcome: "ok", start_us: 0, duration_us: 50 },
            ],
            delivery: { start_us: 60, end_us: 120, outcome: "failed" },
            truncated: false,
          },
          async_waterfall: null,
        },
      },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/queries/rec-fail-1");
    expect(await screen.findByText("Attribution self-check mismatch")).toBeInTheDocument();
    expect(screen.getByText(/timed out/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    expect(await screen.findByText("Reply failed")).toBeInTheDocument();
    expect(screen.queryByText("Answer sent")).not.toBeInTheDocument();
  });
});

describe("live alert evidence, snapshot export, defanging, replay, and correlations (#1004)", () => {
  it("separates loaded/retained copies from occurrences, exports atomic snapshot (and reports failure honestly), preserves copy after log expiry, and replays with non-empty interval", async () => {
    let failExport = true;
    const downloadSpy = vi.spyOn(http, "download").mockImplementation(async (path) => {
      if (failExport) throw new http.ApiError(503, "busy", "evidence export slots busy");
      expect(path).toBe("/alerts/101/evidence/export");
    });

    const securityAlert = {
      id: 101,
      kind: "category_blocked",
      dedupe_key: "category_blocked:e-home:aa:bb:cc:dd:ee:01:malware.example",
      title: "Family tablet blocked malware.example",
      type: "security",
      area: "traffic",
      severity: "critical",
      edge: "e-home",
      bundle: "block-common",
      feed: "manual-block",
      feed_provider: null,
      first_seen: "2026-11-24T02:00:00Z",
      last_seen: "2026-11-24T02:00:00Z",
      count: 14,
      state: "open",
      resolved_by_hand: false,
      details: {
        name: "malware.example",
        edge: "e-home",
        device: "aa:bb:cc:dd:ee:01",
        record: "rec-ev-1",
      },
    };

    const copy1 = {
      id: "rec-ev-1",
      ts: "2026-11-24T02:00:00Z",
      edge: "e-home",
      boot: "b1",
      seq: 1,
      listener: "lan",
      proto: "udp",
      source_addr: "192.0.2.15",
      device: "aa:bb:cc:dd:ee:01",
      device_id: "dev-tablet",
      qname: "sub.malware.example",
      qtype: "A",
      rcode: "NXDOMAIN",
      decision: "block",
      answers: [],
      cname: [],
      targets: [],
      tc: false,
      do: false,
      truncated: false,
      answer_missing: false,
      incomplete: false,
      cold_unchecked: [],
      lookups: [],
      response: "AAABAAABAAAAAAA=",
      response_decoded: {
        rcode: "NXDOMAIN",
        flags: ["qr"],
        complete: true,
        answer: [],
        authority: [],
        additional: [],
      },
    };
    const copy2 = { ...copy1, id: "rec-ev-2", seq: 2, ts: "2026-11-24T01:59:00Z" };
    let evidenceTotal = 2;

    const api = mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-11-24T00:00:00Z", retention_s: 86400, sample_s: null },
          dnssec_results: { retained_from: "2026-11-24T00:00:00Z", retention_s: 86400, sample_s: null },
          metrics: { retained_from: "2026-11-20T00:00:00Z", retention_s: 2592000, sample_s: 300 },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [securityAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/101",
        body: {
          alert: securityAlert,
          ctag: "family",
          device_id: "dev-tablet",
          device_context: null,
          history: [
            { at: "2026-11-24T02:00:00Z", change: "raised", detail: { record: "rec-ev-1" } },
            { at: "2026-11-24T02:01:00Z", change: "repeated", detail: null },
          ],
          history_dropped: 0,
        },
      },
      {
        method: "GET",
        path: "/alerts/101/evidence",
        body: (c: Call) => {
          if (c.query.get("cursor") === "MTA") {
            return {
              items: [copy2],
              answers: [],
              counts: {},
              examples: [],
              incomplete: false,
              next_cursor: null,
              rule: null,
              total: evidenceTotal,
            };
          }
          return {
            items: [copy1],
            answers: [],
            counts: { name: { "malware.example": 14 } },
            examples: [],
            incomplete: false,
            next_cursor: "MTA",
            rule: { domain: "malware.example", edge: "e-home" },
            total: evidenceTotal,
          };
        },
      },
      {
        method: "GET",
        path: "/alerts/101/evidence/rec-ev-1",
        body: { item: copy1, answers: [] },
      },
      {
        method: "GET",
        path: "/logs/rec-ev-1",
        refuses: true,
        body: () => reply(404, { error: { code: "not_found", message: "log expired" } }),
      },
      { method: "GET", path: "/logs", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T02:05:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/alerts/101");
    openSocket();

    // Title is defanged for display.
    expect(await screen.findByRole("heading", { name: /Family tablet blocked malware\[\.\]example/ })).toBeInTheDocument();

    // Replay link carries exact verified edge, device_id, raw qname, and usable non-empty [from, to) around equal first_seen/last_seen.
    const replayLink = screen.getByRole("link", { name: /Open in Queries · malware\[\.\]example/i });
    const replayHref = replayLink.getAttribute("href") ?? "";
    expect(replayHref).toContain("gateway=e-home");
    expect(replayHref).toContain("device=dev-tablet");
    expect(replayHref).toContain("qname=malware.example");
    expect(replayHref).toContain("from=2026-11-24T01:59:00Z");
    expect(replayHref).toContain("to=2026-11-24T02:01:00Z");

    // History tab detects expired query rec-ev-1 (no broken View query link) while keeping View evidence copy link.
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    expect(await screen.findByText("Query expired from log")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "View query" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "View evidence copy" }));

    // Evidence tab separates occurrences (14), retained copies (2), and loaded copies (1 of 2),
    // keeps capture rule un-defanged, and preserves copy details even when /logs/{id} is 404.
    expect(await screen.findByText("1 of 2")).toBeInTheDocument();
    expect(
      screen.getByText(/Total occurrences \(14\) is tracked separately from retained evidence copies \(2\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText("malware.example")).toBeInTheDocument();
    expect(await screen.findByText("Original query expired from query log")).toBeInTheDocument();
    expect(screen.getByText(/Preserved \(11 bytes decoded from base64\)/i)).toBeInTheDocument();

    // Load page 2 of evidence copies.
    fireEvent.click(screen.getByRole("button", { name: "Load more copies" }));
    expect(await screen.findByText("2 of 2")).toBeInTheDocument();

    // Snapshot export reports error honestly on failure (no fake fallback) and succeeds on retry.
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText("Could not export evidence snapshot")).toBeInTheDocument();
    expect(screen.getByText(/evidence export slots busy/i)).toBeInTheDocument();

    failExport = false;
    fireEvent.click(screen.getByRole("button", { name: /Export evidence/i }));
    await waitFor(() => expect(downloadSpy).toHaveBeenCalledTimes(2));

    // Concurrent WS alert event for alert #101 invalidates and refetches evidence.
    evidenceTotal = 3;
    const beforeCalls = api.calls.filter((c) => c.path === "/alerts/101/evidence").length;
    act(() => {
      socket().emit(alertFrame([{ id: 101, kind: "category_blocked", state: "open", count: 15 }]));
    });
    await waitFor(() =>
      expect(api.calls.filter((c) => c.path === "/alerts/101/evidence").length).toBeGreaterThan(beforeCalls),
    );

    // WS deletion event surfaces a clear deleted notice on the evidence tab.
    act(() => {
      socket().emit(alertFrame([{ id: 101, kind: "category_blocked", state: "open", deleted: true }]));
    });
    expect(await screen.findByText("Alert deleted")).toBeInTheDocument();
  });

  it("correlates temporary_allow_refused by (gateway, device, grant_id), lookup_provider_down by (provider, sender), and escapes edge_fw_ack_late steps", async () => {
    const refusedAlert = {
      id: 201,
      kind: "temporary_allow_refused",
      dedupe_key: "temporary_allow_refused:e-home:aa:bb:cc:dd:ee:01:grant-1",
      title: "Edge Home gateway: temporary allow refused for aa:bb:cc:dd:ee:01 (ads.example)",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T03:00:00Z",
      last_seen: "2026-11-24T03:00:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: {
        edge: "e-home",
        grant_id: "grant-1",
        record: "rec-blk-1",
        device: "aa:bb:cc:dd:ee:01",
        source_addr: "192.0.2.15",
        name: "ads.example",
        refusal: "max_active",
        reason: "The device already has as many temporary allows as its profiles permit.",
      },
    };

    const providerDownAlert = {
      id: 202,
      kind: "lookup_provider_down",
      dedupe_key: "lookup_provider_down:q9",
      title: "Lookup provider q9 is down",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: null,
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T03:00:00Z",
      last_seen: "2026-11-24T03:15:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: {
        provider: "q9",
        breaker_open: false,
        breaker_open_on_core: false,
        breaker_open_on_edges: [],
        paused: true,
        paused_on_core: true,
        paused_on_edges: ["e-home"],
        paused_until: "2026-11-24T03:45:00Z",
      },
    };

    const fwLateAlert = {
      id: 203,
      kind: "edge_fw_ack_late",
      dedupe_key: "edge_fw_ack_late:e-home",
      title: "Edge Home gateway: 6 late firewall confirmations in the last 5 min",
      type: "operational",
      area: "health",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T03:00:00Z",
      last_seen: "2026-11-24T03:03:00Z",
      count: 2,
      state: "open",
      resolved_by_hand: false,
      details: {
        edge: "e-home",
        observed: 6,
        reports: 3,
        window_s: 300,
        steps: "Inspect helper\u202e\nCheck nftables latency",
      },
    };

    mockApi([
      { method: "GET", path: "/alerts", body: { items: [refusedAlert, providerDownAlert, fwLateAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/201",
        body: { alert: refusedAlert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      {
        method: "GET",
        path: "/alerts/202",
        body: { alert: providerDownAlert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      {
        method: "GET",
        path: "/alerts/203",
        body: { alert: fwLateAlert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      {
        method: "GET",
        path: "/allow-grants",
        body: {
          items: [
            // Another gateway with the same MAC must NOT correlate to e-home's grant.
            {
              id: "grant-1",
              edge: "e-other",
              record: "rec-other",
              device: "aa:bb:cc:dd:ee:01",
              device_id: "dev-wrong-gateway",
              source_addr: "198.51.100.9",
              target: "ads.example",
              subdomains: false,
              state: "refused",
              refusal: "max_active",
              requested_at: "2026-11-24T02:59:00Z",
              expires_at: "2026-11-24T03:59:00Z",
              alert_id: 999,
            },
            {
              id: "grant-1",
              edge: "e-home",
              record: "rec-blk-1",
              device: "aa:bb:cc:dd:ee:01",
              device_id: "dev-home-exact",
              source_addr: "192.0.2.15",
              target: "ads.example",
              subdomains: false,
              state: "refused",
              refusal: "max_active",
              requested_at: "2026-11-24T02:59:00Z",
              expires_at: "2026-11-24T03:59:00Z",
              reported_at: "2026-11-24T03:00:00Z",
              alert_id: 201,
            },
          ],
          next_cursor: null,
        },
      },
      {
        method: "GET",
        path: "/lookup-providers",
        body: { items: [{ id: "q9", name: "Quad9 Threat", module: "dns", category: "security" }], next_cursor: null },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9/status",
        body: {
          provider: "q9",
          module: "dns",
          cache_generation: "g1",
          state: "rate_limited",
          retry_at: "2026-11-24T03:45:00Z",
          breaker: "closed",
          paused_until: "2026-11-24T03:45:00Z",
          open_alert_id: 202,
          open_alerts: [
            { id: 202, kind: "lookup_provider_down", title: "Lookup provider q9 is down", severity: "warning" },
          ],
          flush_state: "confirmed",
          flush_history: [],
          calls: 10,
          errors: 4,
          timeouts: 0,
          rejected: 4,
          refused: 0,
          auth_errors: 0,
          cache_hits: 0,
          cache_misses: 0,
          blocks: 0,
          verdicts: 0,
          tombstones: 0,
          queue: 2,
          queue_by_reason: { retry: 2 },
          limits: {},
          instances: [
            {
              where: "core",
              online: true,
              state: "rate_limited",
              retry_at: "2026-11-24T03:45:00Z",
              calls: 10,
              errors: 4,
              timeouts: 0,
              rejected: 4,
              refused: 0,
              auth_errors: 0,
              paused: 4,
              cache_hits: 0,
              set_hits: 0,
              cache_misses: 0,
              breaker_open: false,
              cache_generation: "g1",
              flush_state: "confirmed",
              reported_at: "2026-11-24T03:15:00Z",
            },
            {
              where: "e-home",
              online: true,
              state: "rate_limited",
              retry_at: "2026-11-24T03:50:00Z",
              calls: 5,
              errors: 2,
              timeouts: 0,
              rejected: 2,
              refused: 0,
              auth_errors: 0,
              paused: 2,
              cache_hits: 0,
              set_hits: 0,
              cache_misses: 0,
              breaker_open: false,
              cache_generation: "g1",
              flush_state: "confirmed",
              reported_at: "2026-11-24T03:15:00Z",
            },
          ],
        },
      },
      {
        method: "GET",
        path: "/lookup-providers/q9/resolved",
        body: { provider: "q9", module: "dns", fields: [] },
      },
      {
        method: "GET",
        path: "/lookup-modules",
        body: [],
      },
      {
        method: "GET",
        path: "/logs/rec-blk-1",
        body: {
          id: "rec-blk-1",
          ts: "2026-11-24T02:59:00Z",
          edge: "e-home",
          boot: "b1",
          seq: 10,
          listener: "lan",
          proto: "udp",
          source_addr: "192.0.2.15",
          device: "aa:bb:cc:dd:ee:01",
          device_id: "dev-home-exact",
          qname: "ads.example",
          qtype: "A",
          rcode: "NXDOMAIN",
          decision: "block",
          answers: [],
          cname: [],
          targets: [],
          tc: false,
          do: false,
          truncated: false,
          answer_missing: false,
          incomplete: false,
          cold_unchecked: [],
          lookups: [],
          context: {
            profile_selection: { reason: null, listener: "lan" },
            policy: {},
          },
          response: { records: [], decoded: null },
          answer: { records: [], decoded: null },
        },
      },
      {
        method: "GET",
        path: "/logs",
        body: { items: [], next_cursor: null },
      },
      {
        method: "GET",
        path: "/edges",
        body: {
          items: [
            {
              id: "e-home",
              name: "Home gateway",
              status: { edge: "e-home", online: true, last_seen: "2026-11-24T03:15:00Z", conditions: [] },
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    // 1. temporary_allow_refused correlates exact gateway+device+grant_id (never dev-wrong-gateway) and verifies log retention.
    const first = renderLive("/alerts/201");
    expect(await screen.findByText("dev-home-exact")).toBeInTheDocument();
    expect(screen.queryByText("dev-wrong-gateway")).not.toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /Blocked query · ads\.example/i })).toHaveAttribute(
      "href",
      "/queries/rec-blk-1",
    );
    first.unmount();

    // 2. lookup_provider_down renders per-sender pause & retry times and verified link to /lookups/q9 (and back to alert #202).
    const second = renderLive("/alerts/202");
    expect(await screen.findByText("Current live sender status")).toBeInTheDocument();
    expect(screen.getByText(/Picket Core/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: /Quad9 Threat/i }));
    expect(await screen.findByRole("link", { name: /Open alert/i })).toHaveAttribute(
      "href",
      "/alerts/202",
    );
    second.unmount();

    // 3. edge_fw_ack_late escapes control characters in details.steps, states 5-minute automatic recovery, and links Core's log, which has its line, and the helper's.
    renderLive("/alerts/203");
    expect(await screen.findByText("Inspect helper\\u{202e}\\nCheck nftables latency")).toBeInTheDocument();
    expect(screen.getByText(/5 continuous minutes of healthy heartbeats/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View logs" }).getAttribute("href")).toMatch(/^\/diagnostics\?(.*&)?q=e-home(&|$)/);
    expect(screen.getByRole("link", { name: "View logs" }).getAttribute("href")).toMatch(/[?&]component=gateways(&|$)/);
    const helperLogsLink = screen.getByRole("link", { name: /Gateway helper logs/i });
    expect(helperLogsLink.getAttribute("href")).toContain("process=helper");
  });

  it("bases retrospective replay on the recorded answer interval and omits expired bounds even when detection is later", async () => {
    const retroAlert = {
      id: 301,
      kind: "dnssec_bogus",
      dedupe_key: "dnssec_bogus:broken-zone.example",
      title: "DNSSEC validation failed for broken-zone.example",
      type: "security",
      area: "traffic",
      severity: "warning",
      edge: "e-home",
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T10:00:00Z",
      last_seen: "2026-11-24T10:05:00Z",
      count: 1,
      state: "open",
      resolved_by_hand: false,
      details: {
        zone: "broken-zone.example",
        answered_at: "2026-11-24T04:00:00Z",
      },
    };
    mockApi([
      {
        method: "GET",
        path: "/coverage",
        body: {
          query_logs: { retained_from: "2026-11-24T05:00:00Z", retention_s: 86400, sample_s: null },
          dnssec_results: { retained_from: null, retention_s: 86400, sample_s: null },
          metrics: { retained_from: null, retention_s: 86400, sample_s: null },
          alerts: { retained_from: null, retention_s: null, sample_s: null },
        },
      },
      { method: "GET", path: "/alerts", body: { items: [retroAlert], next_cursor: null } },
      {
        method: "GET",
        path: "/alerts/301",
        body: { alert: retroAlert, device_id: null, device_context: null, history: [], history_dropped: 0 },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts/301");
    expect(await screen.findByText("Original query interval expired")).toBeInTheDocument();
    const replay = await screen.findByRole("link", { name: /Open in Queries · broken-zone\.example/i });
    const href = replay.getAttribute("href") ?? "";
    expect(href).toContain("qname=broken-zone.example");
    // answered_at (04:00Z) expired before retained_from (05:00Z); later detection (10:00Z) must not fabricate a partial window.
    expect(href).not.toContain("from=");
    expect(href).not.toContain("to=");
  });

  it("omits bulk Resolve all while keeping individual alert resolve, reopen, and delete actions", async () => {
    let state: "open" | "resolved" = "open";
    let resolvedByHand = false;
    let deleted = false;
    const makeAlert = (id: number, title: string, alertState: "open" | "resolved", byHand: boolean) => ({
      id,
      kind: "edge_offline",
      dedupe_key: `edge_offline:e-${id}`,
      title,
      type: "operational",
      area: "health",
      severity: "warning",
      edge: `e-${id}`,
      bundle: null,
      feed: null,
      feed_provider: null,
      first_seen: "2026-11-24T01:00:00Z",
      last_seen: "2026-11-24T01:05:00Z",
      count: 1,
      state: alertState,
      resolved_by_hand: byHand,
      details: {},
    });

    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: () => ({
          items: [
            ...(deleted ? [] : [makeAlert(11, "Gateway A offline", state, resolvedByHand)]),
            makeAlert(12, "Gateway B offline", "open", false),
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/alerts/11",
        body: () => ({
          alert: makeAlert(11, "Gateway A offline", state, resolvedByHand),
          device_id: null,
          device_context: null,
          history: [],
          history_dropped: 0,
        }),
      },
      {
        method: "POST",
        path: "/alerts/11/resolve",
        body: () => {
          state = "resolved";
          resolvedByHand = true;
          return {};
        },
      },
      {
        method: "POST",
        path: "/alerts/11/reopen",
        body: () => {
          state = "open";
          resolvedByHand = false;
          return {};
        },
      },
      {
        method: "DELETE",
        path: "/alerts/11",
        status: 204,
        body: () => {
          deleted = true;
          return null;
        },
      },
      { method: "GET", path: "/edges", body: { items: [], next_cursor: null } },
    ]);

    renderLive("/alerts");
    expect(await screen.findByText("Gateway A offline")).toBeInTheDocument();
    expect(screen.getByText("Gateway B offline")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Resolve \d+ open/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve all" })).not.toBeInTheDocument();

    // Open individual alert and exercise Resolve, Reopen, and Delete.
    fireEvent.click(screen.getByRole("link", { name: "Gateway A offline" }));
    fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "/alerts/11/resolve")).toBe(true));

    fireEvent.click(await screen.findByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.path === "/alerts/11/reopen")).toBe(true));

    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete alert" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/alerts/11")).toBe(true));
    expect(api.calls.some((c) => c.path === "/alerts/resolve")).toBe(false);
  });
});

describe("live diagnostics retention expiry, gaps on empty searches, and unavailable sources (#1004)", () => {
  it("distinguishes confirmed retention expiry, dropped entries, and restarts even on empty searches", async () => {
    mockApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        body: [
          { id: "core", kind: "core", name: "Picket Core", online: true, available: true, last_seen: null, diag_log: null },
          {
            id: "e-home",
            kind: "edge",
            name: "Home gateway",
            online: true,
            available: true,
            last_seen: "2026-11-24T04:00:00Z",
            diag_log: { destination: "journal", reason: "low_space", lost: 4 },
          },
        ],
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-home",
        body: {
          items: [],
          next_cursor: null,
          gaps: ["removed", "dropped", "restarted", "unreadable"],
        },
      },
    ]);

    renderLive("/diagnostics?gateway=e-home&q=never-matches");
    expect(await screen.findByText("No matching log entries.")).toBeInTheDocument();
    expect(screen.getByText("Retention expiry")).toBeInTheDocument();
    expect(screen.getByText("Unreadable diagnostic file")).toBeInTheDocument();
    expect(screen.getByText("Dropped log entries")).toBeInTheDocument();
    expect(screen.getByText("Process restarted")).toBeInTheDocument();
    expect(screen.getByText("Gateway diagnostic storage notice")).toBeInTheDocument();
    expect(screen.getByText(/the SSD is low on space.*4 lines lost/i)).toBeInTheDocument();
  });

  it("keeps source and selected interval visible when a gateway source is unavailable", async () => {
    const api = mockApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        body: [
          { id: "core", kind: "core", name: "Picket Core", online: true, available: true, last_seen: null, diag_log: null },
          {
            id: "e-offline",
            kind: "edge",
            name: "Cabin gateway",
            online: false,
            available: false,
            last_seen: "2026-11-24T01:00:00Z",
            diag_log: null,
          },
        ],
      },
    ]);

    renderLive("/diagnostics?gateway=e-offline");
    expect(await screen.findByText("Source unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Log source")).toBeInTheDocument();
    expect(screen.getByLabelText("Log range")).toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Cabin gateway.*Unavailable.*Last 24 hours/i);
    expect(api.calls.some((c) => c.path === "/diagnostics/edges/e-offline")).toBe(false);
  });

  it("distinguishes sparse empty scan slices with a cursor and marks source unavailable on 503 stream failure", async () => {
    mockApi([
      {
        method: "GET",
        path: "/diagnostics/sources",
        body: [
          { id: "core", kind: "core", name: "Picket Core", online: true, available: true, last_seen: null, diag_log: null },
          { id: "e-busy", kind: "edge", name: "Busy gateway", online: true, available: true, last_seen: "2026-11-24T04:00:00Z", diag_log: null },
        ],
      },
      {
        method: "GET",
        path: "/diagnostics/core",
        body: { items: [], next_cursor: "scan-slice-2", gaps: [] },
      },
      {
        method: "GET",
        path: "/diagnostics/edges/e-busy",
        refuses: true,
        body: () => reply(503, { error: { code: "offline", message: "the edge isn't connected" } }),
      },
    ]);

    const first = renderLive("/diagnostics?q=rare-needle");
    expect(await screen.findByText(/No matches in the newest scanned log slice/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Load more" })).toBeInTheDocument();
    first.unmount();

    renderLive("/diagnostics?gateway=e-busy");
    expect(await screen.findByText("Source unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Selected diagnostic scope")).toHaveTextContent(/Busy gateway.*Unavailable/i);
  });
});
