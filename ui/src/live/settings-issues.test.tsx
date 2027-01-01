import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function baseSettingsView() {
  return {
    version: "v1",
    stored: [] as string[],
    read_only: [] as string[],
    release_keys: [],
    crosscheck_paused: false,
    crosscheck_conflicts: [],
    lanca: {
      fingerprint: "SHA256:testlanca",
      zones: ["home.arpa"],
      created_at: "2026-12-01T00:00:00Z",
      download: "/lanca/ca.crt",
      pem: "",
      clock_synced: true,
      listeners: [],
    },
    settings: {
      web: {
        port: 8443,
        tls: "managed",
        names: ["picket.home.arpa"],
        addresses: [],
        bind: null,
        cert_file: null,
        key_file: null,
        session_idle: "1h",
        session_lifetime: "12h",
      },
      downloads: { port: 8444, bind: null, http_port: null, public_url: null },
      edge_api: { port: 7443, bind: null },
      edge_dns: { name: "dns.home.arpa", port: 5335, dot_port: 853, doh_port: 9853 },
      lanca: { zones: ["home.arpa"] },
      retention: { short_term: "3d", long_term: "60d", raw_downloads_previous: 2 },
      feeds: { max_download_mib: 256, max_per_provider: 50 },
      dnssec: { audit: { enabled: true }, group: "cloudflare", dedupe_window: "1d", max_per_minute: 120 },
      crosscheck: { enabled: false, group: null, dedupe_window: "1d", max_per_minute: 60, negative: true, sinkhole: true },
      resolver: "system",
      metrics: { enabled: false, port: 9464, bind: null },
    },
  };
}

describe("LiveSettingsPage configuration issues banner", () => {
  it("lists configuration issues sorted errors first, links known destinations, and escapes control characters", async () => {
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      { method: "GET", path: "/profiles", body: { items: [{ id: "kids", name: "Children", upstream_group: "g1" }], next_cursor: null } },
      {
        method: "GET",
        path: "/config/issues",
        pure: true,
        body: {
          items: [
            {
              severity: "warning",
              entity: "proxy",
              id: "corp-proxy",
              field: "url",
              code: "plain_proxy",
              message: "Proxy uses plain HTTP",
            },
            {
              severity: "error",
              entity: "profile",
              id: "kids",
              field: "upstream_group",
              code: "unknown_upstream_group",
              message: "Unknown upstream group\u0007\u202e",
            },
            {
              severity: "error",
              entity: "settings",
              id: "web.port",
              field: null,
              code: "bad_setting",
              message: "Port collides with downloads.port",
            },
            {
              severity: "warning",
              entity: "settings",
              id: "lanca.zones",
              field: null,
              code: "bad_setting",
              message: "Zone list needs review",
            },
            {
              severity: "warning",
              entity: "settings",
              id: "dnssec.group",
              field: "group",
              code: "unknown_upstream_group",
              message: "Missing DNSSEC group",
            },
            {
              severity: "warning",
              entity: "unknown_kind",
              id: "mystery",
              field: null,
              code: "other",
              message: "Unmapped entity warning",
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    renderLive("/settings");
    const heading = await screen.findByText("Configuration issues");
    const note = heading.closest(".note") as HTMLElement;
    expect(note).toHaveClass("red");
    expect(within(note).getByText("2 errors and 4 warnings reported by Core.")).toBeInTheDocument();

    const items = within(note).getAllByRole("listitem");
    expect(items).toHaveLength(6);
    // Errors sort ahead of warnings.
    expect(within(items[0]!).getByText("Error")).toBeInTheDocument();
    expect(within(items[1]!).getByText("Error")).toBeInTheDocument();
    expect(within(items[2]!).getByText("Warning")).toBeInTheDocument();

    // Known entities and settings sections map to console links.
    // By name; the proxy is gone, so its ID stands in.
    expect(await within(note).findByRole("link", { name: /Profile Children/ })).toHaveAttribute("href", "/profiles/kids");
    expect(within(note).getByRole("link", { name: /Proxy corp-proxy/ })).toHaveAttribute("href", "/proxies/corp-proxy");
    expect(within(note).getByRole("link", { name: /Settings web\.port/ })).toHaveAttribute("href", "/administration");
    expect(within(note).getByRole("link", { name: /Settings lanca\.zones/ })).toHaveAttribute("href", "/lan-ca");
    expect(within(note).getByRole("link", { name: /Settings dnssec\.group/ })).toHaveAttribute(
      "href",
      "/settings/dnssec",
    );

    // Unknown entities stay plain text without a broken link.
    expect(within(note).queryByRole("link", { name: /unknown_kind/ })).not.toBeInTheDocument();
    expect(within(note).getByText("unknown_kind mystery")).toBeInTheDocument();

    // Control and bidi override characters are escaped.
    expect(within(note).getByText(/Unknown upstream group\\x07\\u\{202e\}/)).toBeInTheDocument();
  });

  it("uses warning tone when only warnings are present and omits the banner when issues are empty", async () => {
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      {
        method: "GET",
        path: "/config/issues",
        pure: true,
        body: {
          items: [
            {
              severity: "warning",
              entity: "secret",
              id: "vt_key",
              field: null,
              code: "empty_secret",
              message: "Secret has no value",
            },
          ],
          next_cursor: null,
        },
      },
    ]);

    const first = renderLive("/settings");
    const heading = await screen.findByText("Configuration issues");
    const note = heading.closest(".note") as HTMLElement;
    expect(note).toHaveClass("amber");
    expect(within(note).getByText("1 warning reported by Core.")).toBeInTheDocument();
    expect(within(note).getByRole("link", { name: /Secret vt_key/ })).toHaveAttribute("href", "/secrets/vt_key");
    first.unmount();

    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      { method: "GET", path: "/config/issues", pure: true, body: { items: [], next_cursor: null } },
    ]);

    renderLive("/settings");
    await screen.findByLabelText("Short-term storage");
    expect(screen.queryByText("Configuration issues")).not.toBeInTheDocument();
  });

  it("shows a retryable warning note when loading configuration issues fails", async () => {
    let fail = true;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      {
        method: "GET",
        path: "/config/issues",
        body: () => {
          if (fail) {
            return reply(503, { error: { code: "unavailable", message: "validator busy" } });
          }
          return {
            items: [
              {
                severity: "warning",
                entity: "edge",
                id: "gw-1",
                field: null,
                code: "edge_warn",
                message: "Edge needs attention",
              },
            ],
            next_cursor: null,
          };
        },
      },
    ]);

    renderLive("/settings");
    const errHeading = await screen.findByText("Could not load configuration issues");
    const errNote = errHeading.closest(".note") as HTMLElement;
    expect(within(errNote).getByText(/validator busy/i)).toBeInTheDocument();

    fail = false;
    fireEvent.click(within(errNote).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Configuration issues")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Gateway gw-1/ })).toHaveAttribute("href", "/unifi-devices/gw-1");
  });

  it("links bare dnssec and safety_checks settings issues and caps long lists", async () => {
    const items = [
      {
        severity: "warning",
        entity: "settings",
        id: "dnssec",
        field: "group",
        code: "bad_setting",
        message: "DNSSEC group missing",
      },
      {
        severity: "warning",
        entity: "settings",
        id: "safety_checks.security",
        field: null,
        code: "bad_setting",
        message: "Reference bundle missing",
      },
      ...Array.from({ length: 26 }, (_, idx) => ({
        severity: "warning",
        entity: "feed",
        id: `feed-${idx + 1}`,
        field: null,
        code: "feed_warn",
        message: `Feed warning ${idx + 1}`,
      })),
    ];
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => baseSettingsView() },
      { method: "GET", path: "/config/issues", pure: true, body: { items, next_cursor: null } },
    ]);

    renderLive("/settings");
    const heading = await screen.findByText("Configuration issues");
    const note = heading.closest(".note") as HTMLElement;
    expect(within(note).getByRole("link", { name: /Settings dnssec/ })).toHaveAttribute("href", "/settings/dnssec");
    expect(within(note).getByRole("link", { name: /Settings safety_checks\.security/ })).toHaveAttribute(
      "href",
      "/settings/safety",
    );
    expect(document.getElementById("settings-safety")).not.toBeNull();
    expect(within(note).getAllByRole("listitem")).toHaveLength(25);
    expect(within(note).getByText("Showing 25 of 28 issues.")).toBeInTheDocument();
  });
});
