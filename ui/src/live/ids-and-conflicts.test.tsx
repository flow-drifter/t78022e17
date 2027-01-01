// Regression tests for stable hidden entity IDs (#1304) and concurrent feed / feed-provider
// settings conflict protection (#1303).
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import fixtures from "@/test/fixtures/core.json";
import { feedIntentView, providerIntentView } from "@/test/feed-core";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";
import { buildFinderResults } from "./finder-index";
import { findProviderConflicts, nextIntentConflict, resolveIntentChangedConflict } from "./intent-conflict";

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function chooseOption(label: string, optionName: string) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  const option = await screen.findByRole("option", { name: optionName });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

describe("stable hidden identifiers for new manual feeds, feed providers and bundles (#1304)", () => {
  it("creates manual feeds with non-Latin names, colliding slugs, blank validation, stable retry IDs, and Finder lookup", async () => {
    const feeds: Record<string, unknown>[] = [];
    let failFirstCreate = true;

    const api = mockApi([
      { method: "GET", path: "/feeds", body: () => ({ items: feeds, next_cursor: null }) },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/profiles", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: /^\/feeds\/[^/]+\/status$/,
        body: (c: Call) => {
          const id = decodeURIComponent(c.path.split("/")[2] ?? "");
          const found = feeds.find((f) => f.id === id);
          return { ...fixtures["/feeds/manual-block/status"], feed: id, name: found?.name ?? id };
        },
      },
      { method: "GET", path: /^\/feeds\/[^/]+\/summaries$/, body: [] },
      { method: "GET", path: /^\/feeds\/[^/]+\/entries$/, body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/feeds",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          if (failFirstCreate) {
            failFirstCreate = false;
            return reply(422, { error: { code: "validation", message: "transient validation error" } });
          }
          feeds.push(body);
          return { id: body.id, entity: body, warnings: [] };
        },
      },
    ]);

    const first = renderLive("/feeds");
    fireEvent.click(await screen.findByRole("link", { name: "New feed" }));

    // Blank and whitespace-only names keep submission disabled.
    const nameInput = screen.getByPlaceholderText("My manual list");
    expect(screen.getByRole("button", { name: "Create feed" })).toBeDisabled();
    fireEvent.change(nameInput, { target: { value: "   " } });
    expect(screen.getByRole("button", { name: "Create feed" })).toBeDisabled();

    // Non-Latin name enables submission and keeps the exact same ID across a failed attempt and retry.
    fireEvent.change(nameInput, { target: { value: "広告ブロック" } });
    expect(screen.getByRole("button", { name: "Create feed" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    expect(await screen.findByText("transient validation error")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    await waitFor(() => {
      expect(feeds).toHaveLength(1);
    });
    const postCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feeds");
    expect(postCalls).toHaveLength(2);
    const firstId = (postCalls[0]?.body as { id: string }).id;
    const retryId = (postCalls[1]?.body as { id: string }).id;
    expect(firstId).toMatch(UUID_V4_RE);
    expect(retryId).toBe(firstId);
    expect(window.location.pathname).toBe(`/feeds/${firstId}`);
    first.unmount();

    // Distinct display names that share a slug ("Ad List" vs "Ad-List") get unique IDs.
    const second = renderLive("/feeds");
    fireEvent.click(await screen.findByRole("link", { name: "New feed" }));
    fireEvent.change(screen.getByPlaceholderText("My manual list"), { target: { value: "Ad List" } });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    await waitFor(() => expect(feeds).toHaveLength(2));
    second.unmount();

    const third = renderLive("/feeds");
    fireEvent.click(await screen.findByRole("link", { name: "New feed" }));
    fireEvent.change(screen.getByPlaceholderText("My manual list"), { target: { value: "Ad-List" } });
    fireEvent.click(screen.getByRole("button", { name: "Create feed" }));
    await waitFor(() => expect(feeds).toHaveLength(3));
    third.unmount();

    const ids = feeds.map((f) => String(f.id));
    expect(new Set(ids).size).toBe(3);
    for (const id of ids) expect(id).toMatch(UUID_V4_RE);

    // Finder locates the created non-Latin feed by display name and by hidden UUID after reload.
    const byName = buildFinderResults("広告ブロック", { feeds });
    expect(byName.some((r) => r.page === "feeds" && r.id === firstId && r.name === "広告ブロック")).toBe(true);
    const byId = buildFinderResults(firstId, { feeds });
    expect(byId.some((r) => r.page === "feeds" && r.id === firstId)).toBe(true);
  });

  it("creates feed providers and bundles with non-Latin names, colliding slugs, stable retry IDs, and preserves explicit import IDs", async () => {
    const providers: Record<string, unknown>[] = [];
    const bundles: Record<string, unknown>[] = [];
    let failProviderOnce = true;
    let failBundleOnce = true;

    const api = mockApi([
      {
        method: "GET",
        path: "/download-modules",
        body: [{ id: "http", lists_files: false, needs_secret: false }],
      },
      { method: "GET", path: "/sqs-queues", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feed-providers", body: () => ({ items: providers, next_cursor: null }) },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/feed-providers",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          if (failProviderOnce) {
            failProviderOnce = false;
            return reply(422, { error: { code: "validation", message: "provider retry check" } });
          }
          providers.push(body);
          return { id: body.id, entity: body, warnings: [] };
        },
      },
      { method: "GET", path: "/bundles", body: () => ({ items: bundles, next_cursor: null }) },
      { method: "GET", path: "/bundle-status", body: [] },
      { method: "GET", path: "/feeds", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "POST",
        path: "/bundles",
        body: (c: Call) => {
          const body = c.body as Record<string, unknown>;
          if (failBundleOnce) {
            failBundleOnce = false;
            return reply(422, { error: { code: "validation", message: "bundle retry check" } });
          }
          bundles.push(body);
          return { id: body.id, entity: body, warnings: [] };
        },
      },
      {
        method: "POST",
        path: "/feeds/import",
        body: (c: Call) => ({
          feed: c.query.get("id") ?? "exported-explicit-id",
          created: true,
          mode: "replace",
          added: 1,
          removed: 0,
          unchanged: 0,
          errors: 0,
        }),
      },
    ]);

    // 1. Feed provider with non-Latin name + retry preserves ID.
    const pView = renderLive("/feed-providers");
    fireEvent.click(await screen.findByRole("link", { name: "New provider" }));
    expect(screen.getByRole("button", { name: "Create provider" })).toBeDisabled();
    fireEvent.change(screen.getByPlaceholderText("My feed source"), { target: { value: "外部ソース" } });
    fireEvent.change(screen.getByPlaceholderText("https://example.org/list.txt"), {
      target: { value: "https://lists.example/a.txt" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create provider" }));
    expect(await screen.findByText("provider retry check")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(providers).toHaveLength(1));

    const providerPosts = api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers");
    const provId = (providerPosts[0]?.body as { id: string }).id;
    expect(provId).toMatch(UUID_V4_RE);
    expect((providerPosts[1]?.body as { id: string }).id).toBe(provId);
    expect(window.location.pathname).toBe(`/feed-providers/${provId}`);
    pView.unmount();

    // 2. Bundle with non-Latin name + retry preserves ID + colliding slug gets fresh ID.
    const bView = renderLive("/bundles");
    fireEvent.click(await screen.findByRole("link", { name: "New bundle" }));
    expect(screen.getByRole("button", { name: "Create bundle" })).toBeDisabled();
    fireEvent.change(screen.getByPlaceholderText("My block bundle"), { target: { value: "ブロック束" } });
    fireEvent.click(screen.getByRole("button", { name: "Create bundle" }));
    expect(await screen.findByText("bundle retry check")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(bundles).toHaveLength(1));
    const bundlePosts = api.calls.filter((c) => c.method === "POST" && c.path === "/bundles");
    const bundleId = (bundlePosts[0]?.body as { id: string }).id;
    expect(bundleId).toMatch(UUID_V4_RE);
    expect((bundlePosts[1]?.body as { id: string }).id).toBe(bundleId);
    // An empty bundle opens where its feeds are added.
    expect(window.location.pathname).toBe(`/bundles/${bundleId}/feeds`);
    bView.unmount();

    const bView2 = renderLive("/bundles");
    fireEvent.click(await screen.findByRole("link", { name: "New bundle" }));
    fireEvent.change(screen.getByPlaceholderText("My block bundle"), { target: { value: "ブロック束" } });
    fireEvent.click(screen.getByRole("button", { name: "Create bundle" }));
    await waitFor(() => expect(bundles).toHaveLength(2));
    expect(bundles[1]?.id).toMatch(UUID_V4_RE);
    expect(bundles[1]?.id).not.toBe(bundleId);
    bView2.unmount();

    // Finder finds both non-Latin provider and bundle by name and UUID.
    expect(
      buildFinderResults(provId, { providers }).some(
        (r) => r.page === "providers" && r.id === provId,
      ),
    ).toBe(true);
    expect(
      buildFinderResults("ブロック束", { bundles }).some(
        (r) => r.page === "bundles" && r.id === bundleId,
      ),
    ).toBe(true);

    // 3. Import: plain list with non-Latin name gets hidden UUID; Picket export preserves its declared ID.
    const imp1 = renderLive("/feeds");
    fireEvent.click(await screen.findByRole("link", { name: "Import feed" }));
    fireEvent.change(screen.getByPlaceholderText("Imported list"), { target: { value: "インポート" } });
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: "||example.org^\n" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Import" }).at(-1)!);
    await waitFor(() => {
      const impCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(impCalls).toHaveLength(1);
      expect(impCalls[0]?.query.get("id")).toMatch(UUID_V4_RE);
      expect(impCalls[0]?.query.get("name")).toBe("インポート");
    });
    imp1.unmount();

    const imp2 = renderLive("/feeds");
    fireEvent.click(await screen.findByRole("link", { name: "Import feed" }));
    const exportJson = JSON.stringify({
      picket_feed_export: 1,
      feed: { id: "exported-explicit-id", name: "Exported Feed", format: "adblock", category: "security" },
      entries: [],
    });
    fireEvent.change(screen.getByLabelText("Import content"), { target: { value: exportJson } });
    fireEvent.click(screen.getAllByRole("button", { name: "Import" }).at(-1)!);
    await waitFor(() => {
      const impCalls = api.calls.filter((c) => c.method === "POST" && c.path === "/feeds/import");
      expect(impCalls).toHaveLength(2);
      expect(impCalls[1]?.query.get("id")).toBeNull();
    });
    imp2.unmount();
  });
});

function createRevisionedEntityServer(opts: {
  initialStored: Record<string, unknown>;
  entityPath: string;
  noun: string;
  toView: (stored: Record<string, unknown>) => Record<string, unknown> & { effective: unknown };
  extraRoutes: (helpers: {
    getStored: () => Record<string, unknown>;
    effective: () => Record<string, unknown>;
    view: () => Record<string, unknown>;
  }) => Route[];
}) {
  let stored = structuredClone(opts.initialStored);
  let revNum = 1;
  const revHex = () => revNum.toString(16).padStart(32, "0");
  let raceBeforePut: (() => void) | null = null;

  const view = () => ({ ...opts.toView(stored), revision: revHex() });
  const effective = () => opts.toView(stored).effective as Record<string, unknown>;
  const id = String(opts.initialStored.id);

  const routes: Route[] = [
    ...opts.extraRoutes({ getStored: () => stored, effective, view }),
    { method: "GET", path: `${opts.entityPath}/${id}/resolved`, body: () => view() },
    {
      method: "PUT",
      path: `${opts.entityPath}/${id}`,
      body: (c: Call) => {
        if (raceBeforePut) {
          const fn = raceBeforePut;
          raceBeforePut = null;
          fn();
        }
        const baseRev = c.query.get("base_revision");
        if (baseRev !== null && baseRev !== revHex()) {
          return reply(409, {
            error: {
              code: "intent_changed",
              message: `this ${opts.noun} changed since its settings were read`,
            },
          });
        }
        stored = structuredClone(c.body as Record<string, unknown>);
        revNum += 1;
        return { id: opts.initialStored.id, entity: effective(), warnings: [] };
      },
    },
  ];

  return {
    routes,
    getStored: () => stored,
    getRevision: () => revHex(),
    writeElsewhere: (mutate: (cur: Record<string, unknown>) => Record<string, unknown>) => {
      stored = mutate(structuredClone(stored));
      revNum += 1;
    },
    injectRaceBeforeNextPut: (mutate: (cur: Record<string, unknown>) => Record<string, unknown>) => {
      raceBeforePut = () => {
        stored = mutate(structuredClone(stored));
        revNum += 1;
      };
    },
  };
}

function createFeedServer(initialStored: Record<string, unknown>) {
  return createRevisionedEntityServer({
    initialStored,
    entityPath: "/feeds",
    noun: "feed",
    toView: feedIntentView,
    extraRoutes: ({ getStored, effective }) => [
      { method: "GET", path: "/feeds", body: () => ({ items: [effective()], next_cursor: null }) },
      { method: "GET", path: "/feed-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: `/feeds/${String(initialStored.id)}/status`,
        body: () => ({ ...fixtures["/feeds/manual-block/status"], feed: initialStored.id, name: getStored().name }),
      },
    ],
  });
}

function createProviderServer(initialStored: Record<string, unknown>) {
  return createRevisionedEntityServer({
    initialStored,
    entityPath: "/feed-providers",
    noun: "feed provider",
    toView: providerIntentView,
    extraRoutes: ({ getStored, effective }) => [
      { method: "GET", path: "/feed-providers", body: () => ({ items: [effective()], next_cursor: null }) },
      { method: "GET", path: "/feed-provider-status", body: { items: [], next_cursor: null } },
      {
        method: "GET",
        path: `/feed-providers/${String(initialStored.id)}/status`,
        body: () => ({
          provider: initialStored.id,
          name: getStored().name,
          module: getStored().module,
          enabled: getStored().enabled !== false,
          checking: false,
          checks_24h: 0,
          failures_24h: 0,
          feeds: [],
          lists_files: false,
          listing_incomplete: false,
          pending_review: 0,
          skipped: { provider_cap: 0, install_limit: 0, pending: 0 },
          trigger: "dynamic",
        }),
      },
      {
        method: "GET",
        path: "/secrets",
        body: { items: [{ name: "tok-a" }, { name: "tok-b" }, { name: "tok-c" }], next_cursor: null },
      },
      { method: "GET", path: "/proxies", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/trust-stores", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/sqs-queues", body: { items: [], next_cursor: null } },
    ],
  });
}

describe("concurrent feed and feed provider settings conflict protection (#1303)", () => {
  it("auto-merges disjoint feed gate edits with base_revision and preserves inheritance and explicit resets", async () => {
    const server = createFeedServer({
      id: "hagezi-pro",
      name: "HaGeZi Pro",
      format: "adblock",
      category: "privacy",
      enabled: true,
      provider: "hagezi",
      file: "pro.txt",
      update_gates: { max_change_ratio: 0.3 },
    });
    const api = mockApi(server.routes);

    renderLive("/feeds/hagezi-pro/settings");
    fireEvent.click(await screen.findByText("Update thresholds"));
    const changeLimitInput = await screen.findByLabelText<HTMLInputElement>("Change limit (%)");
    expect(changeLimitInput.value).toBe("30");

    // Writer A resets max_change_ratio back to inherited default.
    fireEvent.click(screen.getByRole("button", { name: "Reset Change limit (%) to default" }));

    // Writer B concurrently updates confirm_after (an unrelated field) right before PUT lands.
    server.injectRaceBeforeNextPut((cur) => ({
      ...cur,
      update_gates: { ...(cur.update_gates as Record<string, unknown>), confirm_after: "2h" },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    await waitFor(() => {
      expect(server.getStored().update_gates).toEqual({ confirm_after: "2h" });
    });

    // First PUT hit 409 intent_changed with stale base_revision; retry succeeded with updated base_revision.
    const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feeds/hagezi-pro");
    expect(puts).toHaveLength(2);
    expect(puts[0]?.query.get("base_revision")).toBe("00000000000000000000000000000001");
    expect(puts[1]?.query.get("base_revision")).toBe("00000000000000000000000000000002");
    expect(server.getStored().format_options).toBeUndefined();
  });

  it("detects competing edits on the same feed gate, keeps draft, reports repeated conflicts, and supports reviewed retry and reload", async () => {
    const server = createFeedServer({
      id: "hagezi-pro",
      name: "HaGeZi Pro",
      format: "adblock",
      category: "privacy",
      enabled: true,
      provider: "hagezi",
      file: "pro.txt",
      update_gates: { max_change_ratio: 0.3 },
    });
    mockApi(server.routes);

    renderLive("/feeds/hagezi-pro/settings");
    const changeLimitInput = await screen.findByLabelText<HTMLInputElement>("Change limit (%)");

    // Writer A edits Change limit (%) to 40.
    fireEvent.change(changeLimitInput, { target: { value: "40" } });

    // Writer B edits the same gate to 60 elsewhere.
    server.writeElsewhere((cur) => ({
      ...cur,
      update_gates: { max_change_ratio: 0.6 },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));

    // Conflict #1 surfaced; draft kept intact and server value unchanged.
    expect(await screen.findByText("Feed changed elsewhere")).toBeVisible();
    expect(screen.getByText(/Change limit \(%\)/)).toBeVisible();
    expect(changeLimitInput.value).toBe("40");
    expect(server.getStored().update_gates).toEqual({ max_change_ratio: 0.6 });

    // Writer C edits the same gate AGAIN to 75 before Writer A confirms overwrite.
    server.writeElsewhere((cur) => ({
      ...cur,
      update_gates: { max_change_ratio: 0.75 },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));

    // Repeated conflict reported accurately; Writer C's value is NOT overwritten without review.
    expect(await screen.findByText("Feed changed again elsewhere")).toBeVisible();
    expect(screen.getByText(/conflict #2/i)).toBeVisible();
    expect(changeLimitInput.value).toBe("40");
    expect(server.getStored().update_gates).toEqual({ max_change_ratio: 0.75 });

    // Now Writer A reviews conflict #2 and confirms Save mine over it -> succeeds.
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => {
      expect(server.getStored().update_gates).toEqual({ max_change_ratio: 0.4 });
    });

    // Reload path: start another edit, trigger conflict, click Reload -> discards draft & loads latest.
    fireEvent.change(changeLimitInput, { target: { value: "25" } });
    server.writeElsewhere((cur) => ({
      ...cur,
      update_gates: { max_change_ratio: 0.55 },
    }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Feed changed elsewhere")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    await waitFor(() => {
      expect(changeLimitInput.value).toBe("55");
      expect(screen.queryByText("Feed changed elsewhere")).not.toBeInTheDocument();
    });
  });

  it("protects concurrent feed provider credential and source edits across same-field, disjoint, cross-field, and repeated conflicts", async () => {
    const server = createProviderServer({
      id: "lists",
      name: "Lists",
      module: "http",
      enabled: true,
      config: {
        url: "https://lists.example/a.txt",
        headers: { Authorization: "Bearer ${secret:tok-a}" },
      },
    });
    const api = mockApi(server.routes);

    renderLive("/feed-providers/lists/settings");
    expect(await screen.findByLabelText("Download URL")).toHaveValue("https://lists.example/a.txt");

    // 1. Disjoint edits: Writer A switches Authorization secret to tok-b while Writer B renames provider.
    await chooseOption("Credential secret (optional)", "tok-b");
    expect(document.body.innerHTML).not.toContain("${secret:");
    server.writeElsewhere((cur) => ({ ...cur, name: "Renamed Elsewhere" }));

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => {
      expect(server.getStored()).toMatchObject({
        name: "Renamed Elsewhere",
        config: {
          url: "https://lists.example/a.txt",
          headers: { Authorization: "Bearer ${secret:tok-b}" },
        },
      });
    });

    // 2. Competing edits on Authorization secret + race into repeated conflict.
    await chooseOption("Credential secret (optional)", "tok-a");
    server.writeElsewhere((cur) => ({
      ...cur,
      config: {
        ...(cur.config as Record<string, unknown>),
        headers: { Authorization: "Bearer ${secret:tok-c}" },
      },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Feed provider changed elsewhere")).toBeVisible();
    expect(screen.getByText(/\(Authorization header\)/)).toBeVisible();
    expect(server.getStored().config).toMatchObject({
      headers: { Authorization: "Bearer ${secret:tok-c}" },
    });

    // Clicking Apply Changes again when the server revision has not changed does NOT claim "changed again".
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Feed provider changed elsewhere")).toBeVisible();
    expect(screen.queryByText("Feed provider changed again elsewhere")).not.toBeInTheDocument();

    // A competing URL change lands while Writer A is reviewing -> repeated conflict blocks silent send to new URL!
    server.injectRaceBeforeNextPut((cur) => ({
      ...cur,
      config: {
        ...(cur.config as Record<string, unknown>),
        url: "https://other-host.example/b.txt",
      },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    expect(await screen.findByText("Feed provider changed again elsewhere")).toBeVisible();
    expect(screen.getByText(/conflict #2/i)).toBeVisible();
    expect(server.getStored().config).toMatchObject({
      url: "https://other-host.example/b.txt",
      headers: { Authorization: "Bearer ${secret:tok-c}" },
    });

    // Reviewed retry against conflict #2 persists Writer A's secret reference alongside the reviewed URL.
    fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => {
      expect(server.getStored().config).toMatchObject({
        url: "https://other-host.example/b.txt",
        headers: { Authorization: "Bearer ${secret:tok-a}" },
      });
    });

    const puts = api.calls.filter((c) => c.method === "PUT" && c.path === "/feed-providers/lists");
    expect(puts.every((p) => p.query.get("base_revision") !== null)).toBe(true);
  });

  it("takes a new address by one and a credential by the other for a conflict, and a header's name in any case", () => {
    const provider = (config: object, over: object = {}) => ({
      id: "p",
      name: "P",
      module: "http",
      config: { url: "https://a.example/list", headers: { Authorization: "${secret:a}", Accept: "text/plain" }, ...config },
      ...over,
    });
    const headers = (h: object) => ({ headers: { Authorization: "${secret:a}", Accept: "text/plain", ...h } });
    const base = provider({});
    const moved = provider({ url: "https://b.example/list" });
    const rekeyed = provider(headers({ Authorization: "${secret:b}" }));
    const both = ["config.headers.Authorization", "config.url"];
    expect(findProviderConflicts(base, moved, rekeyed)).toEqual(both);
    expect(findProviderConflicts(base, rekeyed, moved)).toEqual(both);
    const github = (config: object) => ({ id: "p", name: "P", module: "github", config: { owner: "o", repo: "lists", ...config } });
    expect(findProviderConflicts(github({}), github({ repo: "other" }), github({ token: "${secret:t}" }))).toEqual(["config.repo", "config.token"]);
    const gitlab = (config: object) => ({ id: "p", name: "P", module: "gitlab", config: { project: "g/lists", ...config } });
    expect(findProviderConflicts(gitlab({}), gitlab({ project: "g/other" }), gitlab({ token: "${secret:t}" }))).toEqual(["config.project", "config.token"]);
    // A header that holds no secret goes to a new address without harm.
    expect(findProviderConflicts(base, moved, provider(headers({ Accept: "text/csv" })))).toEqual([]);
    expect(findProviderConflicts(base, moved, provider({}, { name: "Q" }))).toEqual([]);
    expect(findProviderConflicts(base, moved, moved)).toEqual([]);

    const added = (name: string, value: string) => provider(headers({ [name]: value }));
    expect(findProviderConflicts(base, added("X-Key", "${secret:k}"), added("x-key", "${secret:l}"))).toEqual(["config.headers.X-Key"]);
    expect(findProviderConflicts(base, added("X-Key", "${secret:k}"), added("X-Other", "${secret:l}"))).toEqual([]);
    // An empty set of headers isn't a value of its own that both would change.
    const only = (h: object) => provider({ headers: h });
    expect(findProviderConflicts(only({}), only({ "X-Key": "${secret:k}" }), only({ "X-Other": "${secret:l}" }))).toEqual([]);
  });

  it("computes overlapping fields on fallback 409 intent_changed and avoids incrementing count on unchanged revision", () => {
    const base = { stored: { id: "f1", name: "Base", category: "security" }, revision: "rev-1" };
    const mine = { id: "f1", name: "Mine", category: "security" };
    const theirs = { id: "f1", name: "Theirs", category: "security" };
    const latestView = { ...feedIntentView(theirs), revision: "rev-2" };

    const first = resolveIntentChangedConflict({
      kind: "feed",
      base,
      mine,
      latest: latestView,
      fallbackView: latestView,
      prev: null,
    });
    expect(first.fields).toEqual(["name"]);
    expect(first.count).toBe(1);

    // Repeating against the same revision keeps count at 1 instead of claiming "changed again".
    const repeatedSameRev = nextIntentConflict(first, {
      current: latestView,
      currentStored: theirs,
      currentRevision: "rev-2",
      fields: ["name"],
    });
    expect(repeatedSameRev.count).toBe(1);

    // Moving to a new revision increments count to 2.
    const third = { id: "f1", name: "Third", category: "security" };
    const movedRev = nextIntentConflict(first, {
      current: { ...feedIntentView(third), revision: "rev-3" },
      currentStored: third,
      currentRevision: "rev-3",
      fields: ["name"],
    });
    expect(movedRev.count).toBe(2);
  });
});
