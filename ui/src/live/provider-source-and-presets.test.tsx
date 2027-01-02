import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { qk } from "@/api/queries/keys";
import type { FeedProviderDef, PresetView, ResolvedView, SecretView } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { LiveApp } from "./app";
import { chooseComboboxOption, makeProviderStatus, makeProxy, makeSecret } from "./provider-test-helpers";

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

async function pickPreset(dialog: HTMLElement, name: string) {
  fireEvent.click(await within(dialog).findByRole("combobox", { name: "Preset" }));
  const option = await screen.findByRole("option", { name });
  fireEvent.pointerDown(option);
  fireEvent.mouseUp(option);
  fireEvent.click(option);
}

/**
 * Core for one provider installed from a preset that supplies `inheritedConfig`: its resolved
 * view (no preset layer once detached) and the routes its settings page reads. A save replaces
 * the stored provider.
 */
function mockPresetProvider(opts: {
  stored: FeedProviderDef & { id: string; name: string; module: string };
  inheritedConfig: Record<string, unknown>;
  provenance: (storedCfg: Record<string, unknown>) => ResolvedView["provenance"];
  presetProblem?: string;
  secrets?: unknown;
}) {
  const { id, name, module } = opts.stored;
  let stored: FeedProviderDef = opts.stored;
  const trigger: FeedProviderDef["trigger"] = { kind: "dynamic", min_interval: "15m" };
  const resolvedView = (): ResolvedView => {
    const hasPreset = Boolean(stored.preset);
    const storedCfg = (stored.config ?? {}) as Record<string, unknown>;
    return {
      stored,
      effective: {
        ...stored,
        config: hasPreset ? { ...opts.inheritedConfig, ...storedCfg } : { ...storedCfg },
        trigger: stored.trigger ?? trigger,
      },
      inherited: hasPreset ? { config: opts.inheritedConfig, trigger } : {},
      provenance: hasPreset ? opts.provenance(storedCfg) : {},
      chain: [],
      preset_problem: hasPreset ? (opts.presetProblem ?? null) : null,
      revision: "rev-p1",
    };
  };
  const api = mockApi(
    providerRoutes(
      { id, name, module },
      resolvedView,
      (body) => {
        stored = body;
      },
      opts.secrets,
    ),
  );
  return { api, stored: () => stored };
}

/** The routes a provider's settings page reads, answering from `resolvedView`; a save goes to `onPut`. */
function providerRoutes(
  provider: { id: string; name: string; module: string },
  resolvedView: () => ResolvedView,
  onPut: (body: FeedProviderDef) => void,
  secrets: unknown = { items: [] },
): Route[] {
  const { id, name, module } = provider;
  const status = () => makeProviderStatus({ provider: id, name, module });
  return [
    { path: "/feed-presets", body: [{ id: "hagezi-pro", title: "HaGeZi Pro", description: "", installed: true, pending: null }] },
    { path: "/feed-providers", method: "GET", body: () => ({ items: [resolvedView().effective] }) },
    { path: "/feed-provider-status", body: () => ({ items: [status()] }) },
    { path: `/feed-providers/${id}/status`, body: status },
    { path: `/feed-providers/${id}/resolved`, body: resolvedView },
    {
      method: "PUT",
      path: `/feed-providers/${id}`,
      body: (c: Call) => {
        onPut(c.body as FeedProviderDef);
        return c.body;
      },
    },
    { path: "/secrets", body: secrets },
    { path: "/proxies", body: { items: [] } },
    { path: "/trust-stores", body: { items: [] } },
    { path: "/sqs-queues", body: { items: [] } },
    { path: "/feeds", body: { items: [] } },
    { path: "/bundles", body: { items: [] } },
  ];
}

describe("HTTP auth schemes, MISP filters, gateway-only proxies, and required fields (#1283, Checklists D & F)", () => {
  it("supports raw and prefixed HTTP schemes on create and edit, cancellation, and secret masking", async () => {
    let stored: FeedProviderDef = {
      id: "http-auth",
      name: "Auth Lists",
      module: "http",
      enabled: true,
      config: {
        url: "https://lists.example/feed.txt",
        headers: {
          Authorization: "Bearer ${secret:key}",
          "X-Api": "${secret:key}",
          Accept: "text/plain",
        },
      },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const created: FeedProviderDef[] = [];

    const api = mockApi([
      { path: "/feed-providers", method: "GET", body: () => ({ items: [stored, ...created] }) },
      { path: "/feed-provider-status", body: () => ({ items: [makeProviderStatus({ provider: "http-auth", name: "Auth Lists", module: "http" })] }) },
      { path: "/feed-providers/http-auth/status", body: () => makeProviderStatus({ provider: "http-auth", name: "Auth Lists", module: "http" }) },
      { path: "/feed-providers/http-auth/resolved", body: () => ({ stored, effective: stored, inherited: {}, provenance: {}, chain: [], revision: "rev-1" }) },
      {
        method: "PUT",
        path: "/feed-providers/http-auth",
        body: (c: Call) => {
          stored = c.body as FeedProviderDef;
          return stored;
        },
      },
      {
        method: "POST",
        path: "/feed-providers",
        body: (c: Call) => {
          const item = c.body as FeedProviderDef;
          created.push(item);
          return item;
        },
      },
      { path: "/secrets", body: { items: [makeSecret({ name: "key", display_name: "Primary Key" }), makeSecret({ name: "new-key", display_name: "Rotated Key" })] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);

    renderLive("/feed-providers/http-auth/settings");

    // Existing Bearer scheme is visible and never exposes ${secret:...}.
    expect(await screen.findByRole("combobox", { name: "Authorization scheme" })).toHaveTextContent("Bearer");
    expect(document.body.innerHTML).not.toContain("${secret:");

    // Changing scheme and cancelling leaves the saved provider untouched.
    await chooseComboboxOption("Authorization scheme", "Token");
    expect(screen.getByRole("combobox", { name: "Authorization scheme" })).toHaveTextContent("Token");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("combobox", { name: "Authorization scheme" })).toHaveTextContent("Bearer");
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    // Switch Authorization to Basic + Rotated Key and custom header from Raw to Bearer, preserving Accept.
    await chooseComboboxOption("Authorization scheme", "Basic");
    await chooseComboboxOption("Credential secret (optional)", "Rotated Key");
    await chooseComboboxOption("Header 2 scheme", "Bearer");
    expect(document.body.innerHTML).not.toContain("${secret:");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect((stored.config as Record<string, unknown>).headers).toEqual({
      Authorization: "Basic ${secret:new-key}",
      "X-Api": "Bearer ${secret:key}",
      Accept: "text/plain",
    });

    // Create a new HTTP provider choosing Bearer before picking the secret.
    fireEvent.click(screen.getByRole("link", { name: "New provider" }));
    const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "New Auth Source" } });
    fireEvent.change(within(dialog).getByLabelText("Download URL"), { target: { value: "https://auth.example/list.txt" } });
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Authorization scheme" }));
    const bearerOpt = await screen.findByRole("option", { name: "Bearer" });
    fireEvent.pointerDown(bearerOpt);
    fireEvent.mouseUp(bearerOpt);
    fireEvent.click(bearerOpt);
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Credential secret (optional)" }));
    const keyOpt = await screen.findByRole("option", { name: "Primary Key" });
    fireEvent.pointerDown(keyOpt);
    fireEvent.mouseUp(keyOpt);
    fireEvent.click(keyOpt);
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(created).toHaveLength(1));
    expect((created[0]?.config as Record<string, unknown>).headers).toEqual({
      Authorization: "Bearer ${secret:key}",
    });
  });

  it("exposes MISP filters on create and edit with Core defaults and persists changes after reload", async () => {
    let savedMisp: FeedProviderDef = {
      id: "misp-1",
      name: "MISP Intel",
      module: "misp",
      enabled: true,
      config: { url: "https://misp.example.test" },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const created: FeedProviderDef[] = [];

    mockApi([
      { path: "/feed-providers", method: "GET", body: () => ({ items: [savedMisp, ...created] }) },
      { path: "/feed-provider-status", body: () => ({ items: [makeProviderStatus({ provider: "misp-1", name: "MISP Intel", module: "misp" })] }) },
      { path: "/feed-providers/misp-1/status", body: () => makeProviderStatus({ provider: "misp-1", name: "MISP Intel", module: "misp" }) },
      { path: "/feed-providers/misp-1/resolved", body: () => ({ stored: savedMisp, effective: savedMisp, inherited: {}, provenance: {}, chain: [], revision: "rev-m1" }) },
      {
        method: "PUT",
        path: "/feed-providers/misp-1",
        body: (c: Call) => {
          savedMisp = c.body as FeedProviderDef;
          return savedMisp;
        },
      },
      {
        method: "POST",
        path: "/feed-providers",
        body: (c: Call) => {
          const item = c.body as FeedProviderDef;
          created.push(item);
          return item;
        },
      },
      { path: "/secrets", body: { items: [] } },
      { path: "/proxies", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);

    const { unmount } = renderLive("/feed-providers/misp-1/settings");

    // Defaults: all 8 types chosen, IDS-only ON, Published-only OFF.
    const types = await screen.findByRole("combobox", { name: "Attribute types" });
    const toggle = async (...names: string[]) => {
      fireEvent.click(screen.getByRole("combobox", { name: "Attribute types" }));
      for (const name of names) fireEvent.click(await screen.findByRole("option", { name }));
      fireEvent.click(screen.getByRole("button", { name: "Done" }));
    };
    fireEvent.click(types);
    const names = (await screen.findAllByRole("option", { selected: true })).map((option) => option.textContent);
    expect(names).toHaveLength(8);
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.getByRole("switch", { name: "IDS-flagged attributes only" })).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("switch", { name: "Published events only" })).toHaveAttribute("aria-checked", "false");

    // Unchecking all types warns inline and blocks save.
    await toggle(...names);
    expect(screen.getByText("Select at least one MISP attribute type.")).toBeInTheDocument();

    // Select domain + ip-dst, toggle both switches, and save.
    await toggle("ip-dst", "domain");
    fireEvent.click(screen.getByRole("switch", { name: "IDS-flagged attributes only" }));
    fireEvent.click(screen.getByRole("switch", { name: "Published events only" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(savedMisp.config).toEqual({
      url: "https://misp.example.test",
      types: ["domain", "ip-dst"],
      to_ids_only: false,
      published_only: true,
    });

    // Reload verifies persisted MISP filters.
    unmount();
    renderLive("/feed-providers/misp-1/settings");
    expect(await screen.findByRole("combobox", { name: "Attribute types" })).toHaveTextContent(/^domainip-dst$/);
    expect(screen.getByRole("switch", { name: "IDS-flagged attributes only" })).toHaveAttribute("aria-checked", "false");
    expect(screen.getByRole("switch", { name: "Published events only" })).toHaveAttribute("aria-checked", "true");

    // Create flow exposes MISP controls too.
    fireEvent.click(screen.getByRole("link", { name: "New provider" }));
    const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Second MISP" } });
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Module" }));
    const mispOpt = await screen.findByRole("option", { name: "misp" });
    fireEvent.pointerDown(mispOpt);
    fireEvent.mouseUp(mispOpt);
    fireEvent.click(mispOpt);
    fireEvent.change(within(dialog).getByLabelText("MISP base URL"), { target: { value: "https://misp2.example" } });
    fireEvent.click(within(dialog).getByRole("switch", { name: "Published events only" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect((created[0]?.config as Record<string, unknown>).published_only).toBe(true);
  });

  it("shows no proxy or trust store that was removed after the list was read", async () => {
    const now: FeedProviderDef = {
      id: "http-p",
      name: "HTTP Provider",
      module: "http",
      enabled: true,
      config: { url: "https://lists.example/a.txt" },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const api = mockApi([
      { path: "/feed-providers", method: "GET", body: { items: [{ ...now, proxy: "gw", trust_store: "roots" }] } },
      { path: "/feed-provider-status", body: { items: [makeProviderStatus({ provider: "http-p", name: "HTTP Provider", module: "http" })] } },
      { path: "/feed-providers/http-p/status", body: makeProviderStatus({ provider: "http-p", name: "HTTP Provider", module: "http" }) },
      { path: "/feed-providers/http-p/resolved", body: { stored: now, effective: now, inherited: {}, provenance: {}, chain: [], revision: "r1" } },
      { path: "/proxies", body: { items: [makeProxy({ id: "gw", name: "Gateway proxy" })] } },
      { path: "/trust-stores", body: { items: [{ id: "roots", name: "Private roots" }] } },
      { path: "/secrets", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);

    renderLive("/feed-providers/http-p/settings");

    await waitFor(() => expect(api.calls.some((c) => c.path === "/proxies")).toBe(true));
    expect(await screen.findByRole("combobox", { name: "Proxy" })).toHaveTextContent("Direct HTTPS");
    expect(screen.queryByText("Private roots")).toBeNull();
  });

  it("shows gateway-only proxies as unavailable and validates source-specific required fields before provider creation", async () => {
    const provider: FeedProviderDef = {
      id: "proxy-prov",
      name: "Proxy Provider",
      module: "http",
      enabled: true,
      proxy: "edge-only",
      config: { url: "https://lists.example/a.txt" },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    const created: FeedProviderDef[] = [];

    const api = mockApi([
      { path: "/feed-providers", method: "GET", body: () => ({ items: [provider, ...created] }) },
      { path: "/feed-provider-status", body: () => ({ items: [makeProviderStatus({ provider: "proxy-prov", name: "Proxy Provider", module: "http" })] }) },
      { path: "/feed-providers/proxy-prov/status", body: () => makeProviderStatus({ provider: "proxy-prov", name: "Proxy Provider", module: "http" }) },
      { path: "/feed-providers/proxy-prov/resolved", body: () => ({ stored: provider, effective: provider, inherited: {}, provenance: {}, chain: [], revision: "r1" }) },
      {
        method: "POST",
        path: "/feed-providers",
        body: (c: Call) => {
          const item = c.body as FeedProviderDef;
          created.push(item);
          return item;
        },
      },
      {
        path: "/proxies",
        body: {
          items: [
            makeProxy({ id: "core-gw", name: "Core Gateway" }),
            makeProxy({ id: "edge-only", name: "Edge Only Proxy", reachable_from: { core: false, edges: "all" } }),
          ],
        },
      },
      { path: "/secrets", body: { items: [] } },
      { path: "/trust-stores", body: { items: [] } },
      { path: "/sqs-queues", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
    ]);

    renderLive("/feed-providers/proxy-prov/settings");

    // Unavailable saved gateway-only proxy stays identifiable and explains Core reachability.
    expect(await screen.findByText(/Core must be able to reach this proxy\. Choose a Core-reachable proxy/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("combobox", { name: "Proxy" }));
    const gwOption = await screen.findByRole("option", { name: /Edge Only Proxy/ });
    expect(gwOption).toHaveAttribute("aria-disabled", "true");
    expect(gwOption).toHaveTextContent("Core must be able to reach this proxy");

    // Checklist F: required fields checked per source module and rechecked after switching sources.
    fireEvent.click(screen.getByRole("link", { name: "New provider" }));
    const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Validated Source" } });

    // HTTP requires URL.
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    expect(await within(dialog).findByText("Enter a download URL.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers")).toHaveLength(0);

    // Switch to GitHub -> requires owner and repo; switch schedule to SQS -> requires queue.
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Module" }));
    const ghOpt = await screen.findByRole("option", { name: "github" });
    fireEvent.pointerDown(ghOpt);
    fireEvent.mouseUp(ghOpt);
    fireEvent.click(ghOpt);
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Check schedule" }));
    const sqsOpt = await screen.findByRole("option", { name: /When a queue says so/ });
    fireEvent.pointerDown(sqsOpt);
    fireEvent.mouseUp(sqsOpt);
    fireEvent.click(sqsOpt);

    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    expect(await within(dialog).findByText("Enter a repository owner.")).toBeInTheDocument();
    expect(within(dialog).getByText("Enter a repository name.")).toBeInTheDocument();
    expect(within(dialog).getByText("Select an SQS queue.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers")).toHaveLength(0);

    // Switch to GitLab -> requires a project; its server is gitlab.com unless another is entered.
    await chooseComboboxOption("Module", "gitlab");
    expect(within(dialog).queryByText("Enter a repository owner.")).toBeNull();
    expect(within(dialog).getByLabelText("GitLab server")).toHaveValue("https://gitlab.com");
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    expect(await within(dialog).findByText("Enter a project path.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST" && c.path === "/feed-providers")).toHaveLength(0);

    // Switch back to HTTP with valid URL and learned schedule -> corrected submission succeeds.
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Module" }));
    const httpOpt = await screen.findByRole("option", { name: "http" });
    fireEvent.pointerDown(httpOpt);
    fireEvent.mouseUp(httpOpt);
    fireEvent.click(httpOpt);
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Check schedule" }));
    const dynOpt = await screen.findByRole("option", { name: /Automatic/ });
    fireEvent.pointerDown(dynOpt);
    fireEvent.mouseUp(dynOpt);
    fireEvent.click(dynOpt);
    fireEvent.change(within(dialog).getByLabelText("Download URL"), { target: { value: "https://valid.example/list.txt" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));

    await waitFor(() => expect(created).toHaveLength(1));
    expect(created[0]?.name).toBe("Validated Source");
  });
});

describe("preset restoration, pending attachment reporting, Feeds discovery, override reset, and detach (#1284)", () => {
  it("restores installed presets, surfaces shared-preset 409 conflicts and pending failures, and offers manual presets on Feeds with feed links", async () => {
    const presets: PresetView[] = [
      {
        id: "hagezi-pro",
        title: "HaGeZi Pro",
        description: "Multi-purpose DNS blocklist.",
        provider: { module: "github" },
        bundle: "block-common",
        installed: true,
        pending: {
          bundle: "block-common",
          files: ["adblock/pro.txt"],
          state: "refused",
          detail: "Bundle purpose does not accept this feed format.",
        },
      },
      {
        id: "shared-conflict",
        title: "Shared Conflict Preset",
        description: "Shares a provider with an incompatible source.",
        provider: { module: "github" },
        bundle: "block-common",
        installed: true,
        pending: null,
      },
      {
        id: "local-allow",
        title: "Starter Allowlist",
        description: "Manual starter allowlist feed.",
        feed: { id: "starter-allow", format: "plain" },
        bundle: "allow-common",
        installed: false,
        pending: null,
      },
    ];

    mockApi([
      { path: "/feed-providers", body: { items: [] } },
      { path: "/feed-provider-status", body: { items: [] } },
      { path: "/feeds", body: { items: [] } },
      { path: "/feed-status", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/feed-presets", body: presets },
      {
        method: "POST",
        path: "/feed-presets/hagezi-pro",
        body: {
          provider: "hagezi",
          feeds: [],
          created: false,
          bundle_added: false,
          file_restored: true,
          pending: {
            bundle: "block-common",
            files: ["adblock/pro.txt"],
            state: "refused",
            detail: "Bundle purpose does not accept this feed format.",
          },
        },
      },
      {
        method: "POST",
        path: "/feed-presets/shared-conflict",
        body: () =>
          reply(409, {
            error: {
              code: "conflict",
              message: "Another preset already owns this provider source with conflicting settings.",
            },
          }),
      },
      {
        method: "POST",
        path: "/feed-presets/local-allow",
        body: {
          provider: null,
          feeds: ["starter-allow"],
          created: true,
          bundle_added: true,
          file_restored: false,
          pending: null,
        },
      },
    ]);

    // 1) New provider: restore an installed preset, see why its feeds wait, and a conflict on a shared provider.
    const { unmount } = renderLive("/feed-providers");
    fireEvent.click(await screen.findByRole("link", { name: "New provider" }));
    const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
    expect(window.location.pathname).toBe("/feed-providers/new");
    await pickPreset(dialog, "Shared Conflict Preset (installed)");
    expect(within(dialog).queryByLabelText("Name")).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Restore preset" }));
    expect(await within(dialog).findByText(/Another preset already owns this provider source/)).toBeInTheDocument();

    await pickPreset(dialog, "HaGeZi Pro (installed)");
    expect(within(dialog).getByText("Bundle refused preset feeds")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Restore preset" }));

    await waitFor(() => expect(window.location.pathname).toBe("/feed-providers/hagezi"));
    expect(await screen.findByText(/HaGeZi Pro installed with pending attachment issue/)).toBeInTheDocument();
    expect(screen.getByText("Bundle purpose does not accept this feed format.")).toBeInTheDocument();

    // 2) New feed, by its address: only presets that create a manual feed.
    unmount();
    renderLive("/feeds/new");
    const feedDialog = await screen.findByRole("dialog", { name: "New manual feed" });
    fireEvent.click(await within(feedDialog).findByRole("combobox", { name: "Preset" }));
    await screen.findByRole("option", { name: "Starter Allowlist" });
    expect(screen.queryByRole("option", { name: /HaGeZi Pro/ })).not.toBeInTheDocument();
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    await pickPreset(feedDialog, "Starter Allowlist");
    fireEvent.click(within(feedDialog).getByRole("button", { name: "Create feed" }));

    await waitFor(() => expect(window.location.pathname).toBe("/feeds/starter-allow"));
    expect(await screen.findByText("Installed preset Starter Allowlist")).toBeInTheDocument();
  });

  it("says that the feed of a restored preset is disabled, instead of ready", async () => {
    const preset: PresetView = {
      id: "local-allow", title: "Starter Allowlist", description: "Manual starter allowlist feed.",
      feed: { id: "starter-allow", format: "plain" }, bundle: "allow-common", installed: true, pending: null,
    };
    mockApi([
      { path: "/feed-providers", body: { items: [] } },
      { path: "/feeds", body: { items: [{ id: "starter-allow", name: "Starter allowlist", format: "plain", enabled: false }] } },
      { path: "/feed-status", body: { items: [] } },
      { path: "/bundles", body: { items: [] } },
      { path: "/feed-presets", body: [preset] },
      {
        method: "POST",
        path: "/feed-presets/local-allow",
        body: { provider: null, feeds: ["starter-allow"], created: false, bundle_added: false, file_restored: true, pending: null },
      },
    ]);
    renderLive("/feeds/new");
    const dialog = await screen.findByRole("dialog", { name: "New manual feed" });
    await pickPreset(dialog, "Starter Allowlist (installed)");
    fireEvent.click(within(dialog).getByRole("button", { name: "Restore preset" }));
    const note = (await screen.findByText("Restored preset Starter Allowlist", { selector: "strong" })).closest(".note");
    await waitFor(() => expect(note).toHaveTextContent("Manual preset feed is disabled. Its file is read once it is enabled."));
    expect(within(note as HTMLElement).getByRole("link", { name: "Open feed Starter allowlist Disabled" })).toBeInTheDocument();
    expect(note).not.toHaveTextContent("ready");
  });

  it("shows resolved overrides, resets overridden fields without pinning defaults, surfaces preset_problem, and detaches cleanly across save and reload", async () => {
    const mock = mockPresetProvider({
      stored: {
        id: "hagezi",
        name: "HaGeZi",
        module: "github",
        enabled: true,
        preset: { id: "hagezi-pro" },
        config: { repo: "custom-fork", token: "${secret:moved-token}" },
      },
      inheritedConfig: { owner: "hagezi", repo: "dns-blocklists", branch: "main" },
      provenance: (storedCfg) => ({
        "config.owner": { source: "preset" },
        "config.repo": Object.hasOwn(storedCfg, "repo")
          ? { source: "override", inherited: "dns-blocklists", inherited_from: "preset" }
          : { source: "preset" },
        "config.branch": { source: "preset" },
        "config.token": { source: "override", inherited: "${secret:preset-gh}", inherited_from: "preset" },
        trigger: { source: "preset" },
      }),
      presetProblem: 'preset "hagezi-pro": credential secret moved-token not found',
      secrets: { items: [makeSecret({ name: "other-secret" })] },
    });
    const { api } = mock;

    const { unmount } = renderLive("/feed-providers/hagezi/settings");

    // 1) preset_problem + inherited vs overridden labels shown from Core's resolved view.
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    expect(await screen.findByText("Using preset HaGeZi Pro")).toBeInTheDocument();
    expect(screen.getByText(/credential secret moved-token not found/)).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Repository owner · Preset" })).toBeInTheDocument();
    const repoFieldset = screen.getByRole("group", { name: "Repository name · Overridden" });
    expect(within(repoFieldset).getByLabelText<HTMLInputElement>("Repository name").value).toBe("custom-fork");
    expect(document.body.innerHTML).not.toContain("${secret:");

    // 2) Reset Repository name -> previews preset baseline, saves without pinning owner/branch.
    fireEvent.click(within(repoFieldset).getByRole("button", { name: /Reset/i }));
    expect(screen.getByLabelText<HTMLInputElement>("Repository name").value).toBe("dns-blocklists");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(mock.stored().config).toEqual({ token: "${secret:moved-token}" });
    expect(Object.hasOwn(mock.stored().config as Record<string, unknown>, "owner")).toBe(false);
    expect(Object.hasOwn(mock.stored().config as Record<string, unknown>, "branch")).toBe(false);

    // 3) Detach from preset shows unresolved dependencies, supports Cancel without altering saved provider.
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset HaGeZi Pro")).toBeInTheDocument();
    expect(screen.getByText("Unresolved dependencies")).toBeInTheDocument();
    expect(screen.getByText(/Secret "moved-token" is missing or was moved/)).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain("${secret:");

    const putsBeforeCancel = api.calls.filter((c) => c.method === "PUT").length;
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(putsBeforeCancel);
    expect(screen.getByText("Using preset HaGeZi Pro")).toBeInTheDocument();

    // 4) Detach and Save -> retains effective settings, overrides, and credential references across reload.
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(mock.stored().preset).toBeNull();
    expect(mock.stored().config).toEqual({
      owner: "hagezi",
      repo: "dns-blocklists",
      branch: "main",
      token: "${secret:moved-token}",
    });
    expect(mock.stored().trigger).toEqual({ kind: "dynamic", min_interval: "15m" });

    unmount();
    renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByLabelText<HTMLInputElement>("Repository owner")).toHaveValue("hagezi");
    expect(screen.getByLabelText<HTMLInputElement>("Repository name")).toHaveValue("dns-blocklists");
    expect(screen.queryByText(/Using preset/)).toBeNull();
  });

  it("creates a GitLab provider from the project and folder alone, and resets its inherited fields one by one", async () => {
    const created: FeedProviderDef[] = [];
    mockApi([
      { path: "/feed-providers", method: "GET", body: () => ({ items: created }) },
      { path: "/feed-providers", method: "POST", body: (c: Call) => { created.push(c.body as FeedProviderDef); return c.body; } },
      { path: "/download-modules", body: [{ id: "gitlab", lists_files: true }, { id: "http", lists_files: false }] },
    ]);
    const { unmount } = renderLive("/feed-providers/new");
    const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Lists" } });
    await chooseComboboxOption("Module", "gitlab");
    fireEvent.change(within(dialog).getByLabelText("Project path"), { target: { value: " group/sub/lists " } });
    fireEvent.change(within(dialog).getByLabelText("Folder (optional)"), { target: { value: "dns" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(created[0]).toMatchObject({ name: "Lists", module: "gitlab" });
    expect(created[0]?.config).toEqual({ project: "group/sub/lists", folder: "dns" });
    unmount();

    const inherited = { base_url: "https://gitlab.com", project: "hagezi/mirror", folder: "dns-blocklists" };
    const mock = mockPresetProvider({
      stored: {
        id: "hagezi", name: "HaGeZi", module: "gitlab", enabled: true, preset: { id: "hagezi" },
        config: { base_url: "https://gitlab.example", folder: "other" },
      },
      inheritedConfig: inherited,
      provenance: (storedCfg) => ({
        "config.base_url": Object.hasOwn(storedCfg, "base_url")
          ? { source: "override", inherited: inherited.base_url, inherited_from: "default" }
          : { source: "default" },
        "config.project": { source: "preset" },
        "config.folder": Object.hasOwn(storedCfg, "folder")
          ? { source: "override", inherited: inherited.folder, inherited_from: "preset" }
          : { source: "preset" },
      }),
    });
    renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByRole("group", { name: "Project path · Preset" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset Folder to preset" }));
    expect(screen.getByLabelText("Folder")).toHaveValue("dns-blocklists");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();
    expect(mock.stored().config).toEqual({ base_url: "https://gitlab.example" });

    fireEvent.click(within(screen.getByRole("group", { name: "GitLab server · Overridden" })).getByRole("button", { name: /Reset/ }));
    expect(screen.getByLabelText("GitLab server")).toHaveValue("https://gitlab.com");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    await waitFor(() => expect(mock.stored().config).toEqual({}));
  });

  it("labels Core defaults distinctly from preset fields, masks secret tooltips, and detaches without pinning defaults", async () => {
    const mock = mockPresetProvider({
      stored: {
        id: "misp-preset",
        name: "MISP Preset",
        module: "misp",
        enabled: true,
        preset: { id: "misp-starter", version: 1 },
        config: { url: "https://custom.misp.example" },
      },
      inheritedConfig: { url: "https://preset.misp.example", to_ids_only: true, published_only: false },
      provenance: () => ({
        "config.url": { source: "override", inherited: "https://preset.misp.example", inherited_from: "preset" },
        "config.to_ids_only": { source: "default" },
        "config.published_only": { source: "default" },
        trigger: { source: "default" },
      }),
    });

    renderLive("/feed-providers/misp-preset/settings");

    // Core defaults are labelled "Picket default", NOT "Preset".
    expect(await screen.findByRole("group", { name: "IDS-flagged attributes only · Picket default" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Published events only · Picket default" })).toBeInTheDocument();
    for (const name of ["IDS-flagged attributes only", "Published events only"]) {
      expect(screen.getByText(name)).toHaveAttribute("for");
      expect(screen.getByRole("switch", { name })).toBeEnabled();
    }

    // Reset overridden preset URL and detach in the same draft: preset URL is materialized, Core defaults are NOT pinned.
    const urlFieldset = screen.getByRole("group", { name: "MISP base URL · Overridden" });
    fireEvent.click(within(urlFieldset).getByRole("button", { name: "Reset MISP base URL to preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(mock.stored().preset).toBeNull();
    expect(mock.stored().config).toEqual({ url: "https://preset.misp.example" });
    expect(mock.stored().trigger).toBeUndefined();
  });
});

/** What Core lists for a referenced secret name that no source provides now. */
function placeholderSecret(name: string, sourceUnavailable = false): SecretView {
  return makeSecret({
    name,
    display_name: null,
    source: "",
    has_value: false,
    writable: false,
    updated_at: null,
    source_unavailable: sourceUnavailable,
  });
}

describe("detach warnings for Core's missing-secret placeholders (#1511)", () => {
  function mockHagezi(secrets: () => unknown) {
    return mockPresetProvider({
      stored: {
        id: "hagezi",
        name: "HaGeZi",
        module: "github",
        enabled: true,
        preset: { id: "hagezi-pro" },
        config: { token: "${secret:moved-token}" },
      },
      inheritedConfig: { owner: "hagezi", repo: "dns-blocklists", branch: "main" },
      provenance: () => ({
        "config.owner": { source: "preset" },
        "config.repo": { source: "preset" },
        "config.branch": { source: "preset" },
        "config.token": { source: "override", inherited: "${secret:preset-gh}", inherited_from: "preset" },
        trigger: { source: "preset" },
      }),
      secrets,
    });
  }

  async function detachAndSaveKeepsReference(mock: ReturnType<typeof mockHagezi>) {
    expect(mock.api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(mock.api.calls.filter((c) => c.method === "PUT")).toHaveLength(0);
    expect(screen.getByText("Using preset HaGeZi Pro")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();
    expect(mock.stored().preset).toBeNull();
    expect((mock.stored().config as Record<string, unknown>).token).toBe("${secret:moved-token}");
  }

  it("warns about a secret Core lists only as an empty-source placeholder, and still saves the reference", async () => {
    const mock = mockHagezi(() => ({
      items: [placeholderSecret("moved-token"), makeSecret({ name: "other-secret" })],
    }));
    renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByRole("group", { name: "Repository owner · Preset" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText(/Secret "moved-token" is missing or was moved/)).toBeInTheDocument();
    expect(screen.getByText("Unresolved dependencies")).toBeInTheDocument();
    expect(screen.queryByText(/source is unavailable/)).toBeNull();
    expect(document.body.innerHTML).not.toContain("${secret:");

    await detachAndSaveKeepsReference(mock);
  });

  it("says a placeholder's source is unavailable instead of calling the secret missing", async () => {
    const mock = mockHagezi(() => ({ items: [placeholderSecret("moved-token", true)] }));
    renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByRole("group", { name: "Repository owner · Preset" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(
      await screen.findByText(/Secret "moved-token" could not be checked: its source is unavailable/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/missing or was moved/)).toBeNull();

    await detachAndSaveKeepsReference(mock);
  });

  it("gives no missing-secret warning when the secrets read fails", async () => {
    const mock = mockHagezi(() => reply(503, { error: { code: "unavailable", message: "secrets list unavailable" } }));
    const { qc } = renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByRole("group", { name: "Repository owner · Preset" })).toBeInTheDocument();
    await waitFor(() => expect(qc.getQueryState(qk.secrets)?.status).toBe("error"));

    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset HaGeZi Pro")).toBeInTheDocument();
    expect(screen.queryByText(/Secret "moved-token"/)).toBeNull();
    expect(screen.queryByText("Unresolved dependencies")).toBeNull();

    await detachAndSaveKeepsReference(mock);
  });
});

describe("detaching after a reset to the preset shows what it saves (#1506)", () => {
  it("keeps showing a repository reset to the preset after detaching, saves it, and cancels cleanly", async () => {
    const mock = mockPresetProvider({
      stored: {
        id: "hagezi",
        name: "HaGeZi",
        module: "github",
        enabled: true,
        preset: { id: "hagezi-pro" },
        config: { repo: "custom-fork" },
      },
      inheritedConfig: { owner: "hagezi", repo: "dns-blocklists", branch: "main" },
      provenance: (storedCfg) => ({
        "config.owner": { source: "preset" },
        "config.repo": Object.hasOwn(storedCfg, "repo")
          ? { source: "override", inherited: "dns-blocklists", inherited_from: "preset" }
          : { source: "preset" },
        "config.branch": { source: "preset" },
        trigger: { source: "preset" },
      }),
    });
    const { api } = mock;
    const puts = () => api.calls.filter((c) => c.method === "PUT");

    const { unmount } = renderLive("/feed-providers/hagezi/settings");
    const repoFieldset = await screen.findByRole("group", { name: "Repository name · Overridden" });
    expect(within(repoFieldset).getByLabelText<HTMLInputElement>("Repository name").value).toBe("custom-fork");

    // Reset, then detach: the preset controls go away but the field still shows the preset value.
    fireEvent.click(within(repoFieldset).getByRole("button", { name: "Reset Repository name to preset" }));
    expect(screen.getByLabelText<HTMLInputElement>("Repository name").value).toBe("dns-blocklists");
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset HaGeZi Pro")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Repository name").value).toBe("dns-blocklists");
    expect(screen.queryByRole("group", { name: "Repository name · Overridden" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reset Repository name to preset" })).toBeNull();

    // Cancel drops both the reset and the detach.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByText("Using preset HaGeZi Pro")).toBeInTheDocument();
    const restored = screen.getByRole("group", { name: "Repository name · Overridden" });
    expect(within(restored).getByLabelText<HTMLInputElement>("Repository name").value).toBe("custom-fork");
    expect(puts()).toHaveLength(0);

    // Reset, detach and save: the PUT carries the value the form showed.
    fireEvent.click(within(restored).getByRole("button", { name: "Reset Repository name to preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset HaGeZi Pro")).toBeInTheDocument();
    expect(screen.getByLabelText<HTMLInputElement>("Repository name").value).toBe("dns-blocklists");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(puts()).toHaveLength(1);
    expect(mock.stored().preset).toBeNull();
    expect(mock.stored().config).toEqual({ owner: "hagezi", repo: "dns-blocklists", branch: "main" });

    unmount();
    renderLive("/feed-providers/hagezi/settings");
    expect(await screen.findByLabelText<HTMLInputElement>("Repository name")).toHaveValue("dns-blocklists");
    expect(screen.queryByText(/Using preset/)).toBeNull();
  });

  it("keeps header overrides removed by a reset out of the PUT when a header is edited after detaching", async () => {
    const inheritedHeaders = { Accept: "text/plain", "User-Agent": "picket-preset" };
    const inheritedConfig = { url: "https://preset.example/list.txt", headers: inheritedHeaders };
    let stored: FeedProviderDef = {
      id: "preset-lists",
      name: "Preset Lists",
      module: "http",
      enabled: true,
      preset: { id: "lists-preset" },
      config: { headers: { "User-Agent": "custom-agent", "Cache-Control": "no-cache" } },
    };
    const resolvedView = (): ResolvedView => {
      const hasPreset = Boolean(stored.preset);
      const storedCfg = (stored.config ?? {}) as Record<string, unknown>;
      const storedHeaders = (storedCfg.headers ?? {}) as Record<string, unknown>;
      return {
        stored,
        effective: {
          ...stored,
          config: hasPreset
            ? { ...inheritedConfig, ...storedCfg, headers: { ...inheritedHeaders, ...storedHeaders } }
            : { ...storedCfg },
          trigger: stored.trigger ?? { kind: "dynamic", min_interval: "15m" },
        },
        inherited: hasPreset ? { config: inheritedConfig, trigger: { kind: "dynamic", min_interval: "15m" } } : {},
        provenance: hasPreset
          ? {
              "config.url": { source: "preset" },
              "config.headers.Accept": { source: "preset" },
              "config.headers.User-Agent": { source: "override", inherited: "picket-preset", inherited_from: "preset" },
              "config.headers.Cache-Control": { source: "override" },
              trigger: { source: "preset" },
            }
          : {},
        chain: [],
        preset_problem: null,
        revision: "rev-h1",
      };
    };
    const api = mockApi(
      providerRoutes({ id: "preset-lists", name: "Preset Lists", module: "http" }, resolvedView, (body) => {
        stored = body;
      }),
    );
    const puts = () => api.calls.filter((c) => c.method === "PUT");
    const headerValue = (n: number) => screen.getByLabelText<HTMLInputElement>(`Header ${n} value`).value;

    const { unmount } = renderLive("/feed-providers/preset-lists/settings");
    expect(await screen.findByText("Headers · Overridden")).toBeInTheDocument();
    expect(headerValue(2)).toBe("custom-agent");
    expect(headerValue(3)).toBe("no-cache");

    // Reset the headers, then detach: the form keeps showing the preset headers only.
    fireEvent.click(screen.getByRole("button", { name: "Reset headers to preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset lists-preset")).toBeInTheDocument();
    expect(headerValue(1)).toBe("text/plain");
    expect(headerValue(2)).toBe("picket-preset");
    expect(screen.queryByLabelText("Header 3 value")).toBeNull();
    expect(screen.queryByRole("button", { name: "Reset headers to preset" })).toBeNull();
    expect(screen.queryByText("Headers · Overridden")).toBeNull();

    // Cancel restores the saved overrides without a PUT.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByText("Using preset lists-preset")).toBeInTheDocument();
    expect(headerValue(2)).toBe("custom-agent");
    expect(headerValue(3)).toBe("no-cache");
    expect(puts()).toHaveLength(0);

    // Reset, detach, edit a header and save: the removed overrides stay removed.
    fireEvent.click(screen.getByRole("button", { name: "Reset headers to preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset lists-preset")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Header 1 value"), { target: { value: "text/csv" } });
    expect(headerValue(1)).toBe("text/csv");
    expect(headerValue(2)).toBe("picket-preset");
    expect(screen.queryByLabelText("Header 3 value")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(puts()).toHaveLength(1);
    expect(stored.preset).toBeNull();
    expect(stored.config).toEqual({
      url: "https://preset.example/list.txt",
      headers: { Accept: "text/csv", "User-Agent": "picket-preset" },
    });

    unmount();
    renderLive("/feed-providers/preset-lists/settings");
    expect(await screen.findByLabelText<HTMLInputElement>("Header 1 value")).toHaveValue("text/csv");
    expect(headerValue(2)).toBe("picket-preset");
    expect(screen.queryByLabelText("Header 3 value")).toBeNull();
  });

  it("keeps preset headers whose names hold a dot or a tilde when detaching", async () => {
    const inherited = {
      config: { url: "https://preset.example/list.txt", headers: { "X.Api.Key": "dotted", "X~Trace": "tilde" } },
      trigger: { kind: "dynamic", min_interval: "15m" },
    };
    let stored: FeedProviderDef = {
      id: "preset-lists",
      name: "Preset Lists",
      module: "http",
      enabled: true,
      preset: { id: "lists-preset" },
    };
    const resolvedView = (): ResolvedView => ({
      stored,
      effective: { ...inherited, ...stored },
      inherited: stored.preset ? inherited : {},
      // Core writes a key in a provenance path with `~` as `~0` and `.` as `~1`.
      provenance: stored.preset
        ? {
            "config.url": { source: "preset" },
            "config.headers.X~1Api~1Key": { source: "preset" },
            "config.headers.X~0Trace": { source: "preset" },
            trigger: { source: "preset" },
          }
        : {},
      chain: [],
      preset_problem: null,
      revision: "rev-d1",
    });
    const api = mockApi(
      providerRoutes({ id: "preset-lists", name: "Preset Lists", module: "http" }, resolvedView, (body) => {
        stored = body;
      }),
    );

    renderLive("/feed-providers/preset-lists/settings");
    fireEvent.click(await screen.findByRole("button", { name: "Detach from preset" }));
    fireEvent.click(await screen.findByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(api.calls.filter((c) => c.method === "PUT")).toHaveLength(1);
    expect(stored.preset).toBeNull();
    expect(stored.config).toEqual(inherited.config);
  });

  it("shows and saves the same value for a reset field when preset provenance is unavailable", async () => {
    let stored: FeedProviderDef = {
      id: "am",
      name: "alphaMountain",
      module: "alphamountain_threat_1000",
      enabled: true,
      preset: { id: "am-preset" },
      config: { min_risk_score: 9 },
    };
    const resolvedView = (): ResolvedView => {
      const hasPreset = Boolean(stored.preset);
      const storedCfg = (stored.config ?? {}) as Record<string, unknown>;
      return {
        stored,
        effective: {
          ...stored,
          config: { min_risk_score: 7, ...storedCfg },
          trigger: stored.trigger ?? { kind: "dynamic", min_interval: "15m" },
        },
        inherited: {},
        provenance: hasPreset
          ? {
              "config.min_risk_score": Object.hasOwn(storedCfg, "min_risk_score")
                ? { source: "override", inherited: 7, inherited_from: "default" }
                : { source: "default" },
              trigger: { source: "default" },
            }
          : {},
        chain: [],
        preset_problem: hasPreset ? 'preset "am-preset" not found' : null,
        revision: "rev-a1",
      };
    };
    const api = mockApi(
      providerRoutes({ id: "am", name: "alphaMountain", module: "alphamountain_threat_1000" }, resolvedView, (body) => {
        stored = body;
      }),
    );
    const puts = () => api.calls.filter((c) => c.method === "PUT");
    const score = () => screen.getByRole<HTMLInputElement>("spinbutton", { name: /^Minimum risk score/ }).value;

    renderLive("/feed-providers/am/settings");
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    const scoreGroup = screen.getByRole("group", { name: /^Minimum risk score .* · Overridden$/ });
    expect(score()).toBe("9");

    fireEvent.click(within(scoreGroup).getByRole("button", { name: /^Reset Minimum risk score/ }));
    expect(score()).toBe("7");
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset am-preset")).toBeInTheDocument();
    expect(score()).toBe("7");

    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();
    expect(puts()).toHaveLength(1);
    expect(stored.preset).toBeNull();
    expect(stored.config).toEqual({});
  });
});

describe("detaching a provider whose preset is missing keeps a pending schedule reset (#1584)", () => {
  const coreDefaultTrigger: FeedProviderDef["trigger"] = { kind: "dynamic", min_interval: "15m" };
  const overrideTrigger: FeedProviderDef["trigger"] = { kind: "dynamic", min_interval: "1h" };

  /** A provider whose preset Core cannot find: no preset provenance, an overridden schedule and score. */
  function mockMissingPresetProvider() {
    let stored: FeedProviderDef = {
      id: "am",
      name: "alphaMountain",
      module: "alphamountain_threat_1000",
      enabled: true,
      preset: { id: "am-preset" },
      config: { min_risk_score: 9 },
      trigger: overrideTrigger,
    };
    const resolvedView = (): ResolvedView => {
      const hasPreset = Boolean(stored.preset);
      const storedCfg = (stored.config ?? {}) as Record<string, unknown>;
      return {
        stored,
        effective: {
          ...stored,
          config: { min_risk_score: 7, ...storedCfg },
          trigger: stored.trigger ?? coreDefaultTrigger,
        },
        inherited: {},
        provenance: hasPreset
          ? {
              "config.min_risk_score": { source: "override", inherited: 7, inherited_from: "default" },
              trigger: stored.trigger
                ? { source: "override", inherited: coreDefaultTrigger, inherited_from: "default" }
                : { source: "default" },
            }
          : {},
        chain: [],
        preset_problem: hasPreset ? 'preset "am-preset" not found' : null,
        revision: "rev-a1",
      };
    };
    const api = mockApi(
      providerRoutes({ id: "am", name: "alphaMountain", module: "alphamountain_threat_1000" }, resolvedView, (body) => {
        stored = body;
      }),
    );
    return { api, stored: () => stored, puts: () => api.calls.filter((c) => c.method === "PUT") };
  }

  const interval = () => screen.getByLabelText<HTMLInputElement>("Minimum interval").value;
  const score = () => screen.getByRole<HTMLInputElement>("spinbutton", { name: /^Minimum risk score/ }).value;

  it("drops the schedule to Core's default on save after reset then detach, and cancels cleanly", async () => {
    const mock = mockMissingPresetProvider();

    const { unmount } = renderLive("/feed-providers/am/settings");
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    expect(interval()).toBe("1h");

    // Reset the schedule, then detach: the pending reset is still announced.
    fireEvent.click(screen.getByRole("button", { name: "Reset schedule to preset" }));
    expect(screen.getByText("Schedule reset pending")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset am-preset")).toBeInTheDocument();
    expect(screen.getByText("Schedule reset pending")).toBeInTheDocument();

    // Cancel drops both the reset and the detach without a PUT.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Detaching from preset am-preset")).toBeNull();
    expect(screen.queryByText("Schedule reset pending")).toBeNull();
    expect(interval()).toBe("1h");
    expect(mock.puts()).toHaveLength(0);

    // Reset, detach and save: the PUT has no trigger, and the untouched score override stays.
    fireEvent.click(screen.getByRole("button", { name: "Reset schedule to preset" }));
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset am-preset")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(mock.puts()).toHaveLength(1);
    const body = mock.puts()[0]?.body as FeedProviderDef;
    expect(body).not.toHaveProperty("trigger");
    expect(body.preset).toBeNull();
    expect(body.config).toEqual({ min_risk_score: 9 });

    unmount();
    renderLive("/feed-providers/am/settings");
    expect(await screen.findByLabelText<HTMLInputElement>("Minimum interval")).toHaveValue("15m");
    expect(score()).toBe("9");
    expect(screen.queryByText("Schedule reset pending")).toBeNull();
    expect(screen.queryByText("Preset problem")).toBeNull();
  });

  it("keeps the schedule override when detached without a reset", async () => {
    const mock = mockMissingPresetProvider();

    const { unmount } = renderLive("/feed-providers/am/settings");
    expect(await screen.findByText("Preset problem")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Detach from preset" }));
    expect(await screen.findByText("Detaching from preset am-preset")).toBeInTheDocument();
    expect(interval()).toBe("1h");
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(await screen.findByText("Provider saved")).toBeInTheDocument();

    expect(mock.puts()).toHaveLength(1);
    const body = mock.puts()[0]?.body as FeedProviderDef;
    expect(body.trigger).toEqual(overrideTrigger);
    expect(body.preset).toBeNull();
    expect(body.config).toEqual({ min_risk_score: 9 });

    unmount();
    renderLive("/feed-providers/am/settings");
    expect(await screen.findByLabelText<HTMLInputElement>("Minimum interval")).toHaveValue("1h");
    expect(score()).toBe("9");
  });
});
