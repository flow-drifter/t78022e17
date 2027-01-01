// Delete sections refresh references after a refused delete, and offer Retry when a references
// refetch fails over cached data (#1512).
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FeedProviderDef, SecretView, SqsQueueDef, TrustStoreDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

const QUEUE: SqsQueueDef = {
  id: "feed-q",
  name: "Partner events",
  queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
  access_key_id: "AKIAIOSFODNN7EXAMPLE",
  secret_access_key: "${secret:aws_secret}",
};

const STORE: TrustStoreDef = { id: "internal-ca", name: "Internal CA", mozilla_roots: true, pem: "", certificates: [] };

const SECRET: SecretView = {
  name: "shared_tok",
  display_name: "Shared token",
  source: "local",
  source_unavailable: false,
  writable: true,
  has_value: true,
  reference: "${secret:shared_tok}",
  revision: "rev-1",
  updated_at: "2026-12-10T00:00:00Z",
  edges: [],
};

const PROVIDER: FeedProviderDef = {
  id: "prov-1",
  name: "Used Provider",
  module: "http",
  enabled: true,
  config: { url: "https://lists.example/a.txt" },
  files: [],
  exclude: [],
  trigger: { kind: "dynamic" },
};

interface Case {
  noun: string;
  kind: string;
  id: string;
  path: string;
  deletePath: string;
  user: { kind: string; id: string; name: string; field: string };
  /** The page lists references ("Used by") beside its Delete section. */
  listsUsers: boolean;
  routes: Route[];
}

const CASES: Case[] = [
  {
    noun: "SQS queue",
    kind: "sqs_queue",
    id: QUEUE.id,
    path: "/sqs-queues/feed-q",
    deletePath: "/sqs-queues/feed-q",
    user: { kind: "feed_provider", id: "partner-feed", name: "Partner Feed", field: "trigger.queue" },
    listsUsers: true,
    routes: [
      { method: "GET", path: "/sqs-queues", pure: true, body: { items: [QUEUE], next_cursor: null } },
      { method: "GET", path: "/sqs-queues/feed-q", pure: true, body: QUEUE },
      { method: "GET", path: "/sqs-queue-status", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
    ],
  },
  {
    noun: "trust store",
    kind: "trust_store",
    id: STORE.id,
    path: "/trust-stores/internal-ca",
    deletePath: "/trust-stores/internal-ca",
    user: { kind: "upstream", id: "secure-dns", name: "Secure DNS", field: "trust_store" },
    listsUsers: true,
    routes: [
      { method: "GET", path: "/alerts", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [STORE], next_cursor: null } },
      { method: "GET", path: "/trust-stores/internal-ca", pure: true, body: STORE },
    ],
  },
  {
    noun: "secret",
    kind: "secret",
    id: SECRET.name,
    path: "/secrets/shared_tok",
    deletePath: "/secrets/shared_tok",
    user: { kind: "feed_provider", id: "partner-feed", name: "Partner Feed", field: "config.token" },
    listsUsers: true,
    routes: [
      { method: "GET", path: "/secrets", pure: true, body: { items: [SECRET], next_cursor: null } },
      { method: "GET", path: "/unifi/controllers", pure: true, body: [] },
    ],
  },
  {
    noun: "bundle",
    kind: "bundle",
    id: "blk-1",
    path: "/bundles/blk-1/settings",
    deletePath: "/bundles/blk-1",
    user: { kind: "profile", id: "default", name: "Default", field: "block" },
    listsUsers: false,
    routes: [
      { method: "GET", path: "/bundles", pure: true, body: { items: [{ id: "blk-1", name: "Main Block", purpose: "block", feeds: [] }], next_cursor: null } },
      { method: "GET", path: "/bundle-status", pure: true, body: [] },
      { method: "GET", path: "/bundles/blk-1/status", pure: true, body: { id: "blk-1", name: "Main Block", purpose: "block", status: "ok", feeds: [], dry_run: false } },
      { method: "GET", path: "/bundles/blk-1/versions", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feed-status", pure: true, body: { items: [], next_cursor: null } },
    ],
  },
  {
    noun: "provider",
    kind: "feed_provider",
    id: "prov-1",
    path: "/feed-providers/prov-1/settings",
    deletePath: "/feed-providers/prov-1",
    user: { kind: "feed", id: "prov-feed", name: "Provider Feed", field: "provider" },
    listsUsers: false,
    routes: [
      { method: "GET", path: "/feed-providers", pure: true, body: { items: [PROVIDER], next_cursor: null } },
      {
        method: "GET",
        path: "/feed-providers/prov-1/resolved",
        pure: true,
        body: { stored: PROVIDER, effective: PROVIDER, inherited: {}, sources: {}, applies: {} },
      },
      {
        method: "GET",
        path: "/feed-providers/prov-1/status",
        pure: true,
        body: { provider: "prov-1", name: "Used Provider", enabled: true, checking: false, failures_24h: 0 },
      },
      { method: "GET", path: "/feed-providers/prov-1/discoveries", pure: true, body: { pending: [] } },
      { method: "GET", path: "/download-modules", pure: true, body: [{ id: "http", lists_files: false, needs_secret: false }] },
      { method: "GET", path: "/feed-formats", pure: true, body: [] },
      { method: "GET", path: "/feeds", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feed-status", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", pure: true, body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", pure: true, body: { items: [], next_cursor: null } },
    ],
  },
];

/** The Delete section's own controls: the (unavailable) Delete button and, beside it, Retry. */
function deleteRow(noun: string): HTMLElement {
  const button = screen.getByRole("button", { name: `Delete ${noun}` });
  const row = button.closest(".delete-row");
  if (!(row instanceof HTMLElement)) throw new Error("Expected the Delete section's controls");
  return row;
}

function usedBy(): HTMLElement {
  const section = screen.getByRole("heading", { level: 3, name: "Related" }).closest("section");
  if (!(section instanceof HTMLElement)) throw new Error("Expected the Used by section");
  return section;
}

describe("Delete sections keep references current (#1512)", () => {
  for (const c of CASES) {
    it(`refetches ${c.noun} references after a refused delete and retries a failed refetch from the Delete section`, async () => {
      let refs: "free" | "fail" | "used" = "free";
      const api = mockApi([
        ...c.routes,
        {
          method: "GET",
          path: "/references",
          refuses: true,
          body: () => {
            if (refs === "fail") return reply(503, { error: { code: "unavailable", message: "references unavailable" } });
            return {
              kind: c.kind,
              id: c.id,
              complete: true,
              used_by: refs === "used" ? [{ ...c.user, role: "reference", exists: true }] : [],
              uses: [],
            };
          },
        },
        {
          method: "DELETE",
          path: c.deletePath,
          refuses: true,
          body: () => {
            // Something started using it between the read and the delete; the next read fails.
            refs = "fail";
            return reply(409, { error: { code: "in_use", message: `${c.noun} is now in use` } });
          },
        },
      ]);
      const refReads = () => api.calls.filter((call) => call.method === "GET" && call.path === "/references").length;

      renderLive(c.path);
      fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
      await waitFor(() => {
        expect(screen.getByRole("button", { name: `Delete ${c.noun}` })).not.toHaveAttribute("aria-disabled");
      });
      const readsBeforeDelete = refReads();

      fireEvent.click(screen.getByRole("button", { name: `Delete ${c.noun}` }));
      fireEvent.click(await screen.findByRole("button", { name: "Confirm delete" }));
      expect(await screen.findByText(new RegExp(`${c.noun} is now in use`, "i"))).toBeInTheDocument();

      // The refused delete refetches references; that read fails over the cached "not referenced"
      // answer, so Delete stays unavailable and its own Retry is offered.
      await waitFor(() => {
        expect(refReads()).toBeGreaterThan(readsBeforeDelete);
        expect(screen.getByRole("button", { name: `Delete ${c.noun}` })).toHaveAttribute("aria-disabled", "true");
      });
      expect(await within(deleteRow(c.noun)).findByRole("button", { name: "Retry" })).toBeInTheDocument();
      // "Used by" keeps its last list but says the refetch failed (#1585).
      if (c.listsUsers) {
        fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
        expect(await within(usedBy()).findByText("Showing last loaded references")).toBeInTheDocument();
        expect(within(usedBy()).getByText("Not referenced by any saved resource.")).toBeInTheDocument();
        fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
      }

      refs = "used";
      fireEvent.click(within(deleteRow(c.noun)).getByRole("button", { name: "Retry" }));
      if (c.listsUsers) {
        fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
        expect(await within(usedBy()).findByText(c.user.name)).toBeInTheDocument();
        expect(within(usedBy()).queryByText("Showing last loaded references")).toBeNull();
        fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
      }
      await waitFor(() => {
        expect(within(deleteRow(c.noun)).queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
      });
      expect(screen.getByRole("button", { name: `Delete ${c.noun}` })).toHaveAttribute("aria-disabled", "true");
      expect(api.calls.filter((call) => call.method === "DELETE" && call.path === c.deletePath)).toHaveLength(1);
    });
  }

  it("doesn't offer to delete a feed on an old answer, and says when its profiles can't be read", async () => {
    const unavailable = reply(503, { error: { code: "unavailable", message: "busy" } });
    let fails: "" | "references" | "profiles" = "";
    let used: unknown[] = [];
    mockApi([
      { path: "/feeds", pure: true, body: { items: [{ id: "ads", name: "Ads", format: "domains", enabled: true }], next_cursor: null } },
      { path: "/bundles", pure: true, body: { items: [{ id: "blk-1", name: "Main Block", purpose: "block", feeds: [{ feed: "ads" }] }], next_cursor: null } },
      {
        path: "/profiles",
        refuses: true,
        body: () => (fails === "profiles" ? unavailable : { items: [{ id: "home", name: "Home", block: ["blk-1"] }], next_cursor: null }),
      },
      {
        path: "/references",
        refuses: true,
        body: () => (fails === "references" ? unavailable : { kind: "feed", id: "ads", complete: true, used_by: used, uses: [] }),
      },
    ]);
    const { qc } = renderLive("/feeds/ads/settings");
    const button = () => screen.getByRole("button", { name: "Delete feed" });
    await waitFor(() => expect(button()).not.toHaveAttribute("aria-disabled"));

    // The feed is in a bundle by now, but the answer shown is the one from before.
    used = [{ kind: "bundle", id: "blk-1", name: "Main Block", field: "feeds", role: "reference", exists: true }];
    fails = "references";
    await act(() => qc.invalidateQueries({ queryKey: ["references"] }));
    expect(await screen.findByText("Could not check affected bundles")).toBeInTheDocument();
    expect(button()).toHaveAttribute("aria-disabled", "true");

    fails = "profiles";
    await act(() => qc.invalidateQueries({ queryKey: ["config", "profiles"] }));
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(button()).not.toHaveAttribute("aria-disabled"));
    fireEvent.click(button());
    expect(await screen.findByText(/It will be removed from 1 bundle: Main Block\. Could not check affected profiles\./)).toBeInTheDocument();
  });
});
