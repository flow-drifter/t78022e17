// Core's save warnings, shown by the shell for every page (api/save-warnings.ts).
import { act, fireEvent, renderHook, screen, waitFor, within } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { expect, it } from "vitest";
import { createEntity, deleteEntity, updateEntity } from "@/api/entities";
import { saveEdgeComposed, useApprovePendingEdge, useRegisterEdge } from "@/api/queries/edges";
import { useApplyProviderFiles } from "@/api/queries/lists";
import { saveWarnings } from "@/api/save-warnings";
import type { FeedProviderDef, ProxyDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { makeProviderStatus } from "./provider-test-helpers";
import { renderLive } from "./queries-test-helpers";

const warning = (entity: string, id: string, message: string) => ({ severity: "warning", entity, id, code: "test", message });
const saved = (id: string, name: string, ...messages: string[]) => ({
  id,
  entity: { id, name },
  warnings: messages.map((m) => warning("proxy", id, m)),
});
const proxy = (id: string, name: string): ProxyDef => ({ id, name, protocol: "https", address: "192.0.2.10:443" });
const region = () => document.querySelector(".save-warnings") as HTMLElement;

function deferred() {
  let resolve!: (v: unknown) => void;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

it("shows a feed provider's warnings after its creation and after a save, until the next save without any", async () => {
  let providers: FeedProviderDef[] = [];
  let messages = ["the provider reached feeds.max_per_provider (50); 3 selected files got no feed"];
  let refuse = false;
  const answer = (body: FeedProviderDef) => ({
    id: body.id,
    entity: body,
    warnings: messages.map((m) => warning("feed_provider", String(body.id), m)),
  });
  mockApi([
    { method: "GET", path: "/feed-providers", pure: true, body: () => ({ items: providers, next_cursor: null }) },
    { path: "/feed-provider-status", body: { items: [] } },
    { path: /^\/feed-providers\/[^/]+\/status$/, body: () => makeProviderStatus({ provider: String(providers[0]?.id), name: "Lists", module: "http" }) },
    {
      method: "GET",
      path: /^\/feed-providers\/[^/]+\/resolved$/,
      body: () => ({ stored: providers[0], effective: providers[0], inherited: {}, provenance: {}, chain: [], revision: "rev-1" }),
    },
    {
      method: "POST",
      path: "/feed-providers",
      body: (c: Call) => {
        providers = [c.body as FeedProviderDef];
        return reply(201, answer(c.body as FeedProviderDef));
      },
    },
    {
      method: "PUT",
      path: /^\/feed-providers\/[^/]+$/,
      refuses: true,
      body: (c: Call) => {
        if (refuse) return reply(422, { error: { code: "invalid", message: "the name is taken" } });
        providers = [c.body as FeedProviderDef];
        return answer(c.body as FeedProviderDef);
      },
    },
  ]);
  renderLive("/feed-providers");
  // The live region is there before any warning, so screen readers announce what is added to it.
  await screen.findByRole("link", { name: "New provider" });
  expect(region()).toHaveAttribute("aria-live", "polite");
  expect(region()).toBeEmptyDOMElement();

  fireEvent.click(screen.getByRole("link", { name: "New provider" }));
  const dialog = await screen.findByRole("dialog", { name: "New feed provider" });
  fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Lists" } });
  fireEvent.change(within(dialog).getByLabelText("Download URL"), { target: { value: "https://lists.example/a.txt" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Create provider" }));
  await waitFor(() => expect(window.location.pathname).toMatch(/^\/feed-providers\/.+/));
  expect(await within(region()).findByText('Feed provider "Lists" saved with a warning')).toBeInTheDocument();
  expect(screen.getAllByText(/3 selected files got no feed/)).toHaveLength(1);

  const rename = async (name: string) => {
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
  };
  fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
  messages = ["first", "second"];
  await rename("Lists 2");
  expect(await screen.findByText('Feed provider "Lists 2" saved with 2 warnings')).toBeInTheDocument();
  expect(screen.queryByText(/3 selected files got no feed/)).not.toBeInTheDocument();

  // A refused save changed nothing: what was warned about is still so.
  refuse = true;
  await rename("Lists 3");
  expect(await screen.findByText("the name is taken")).toBeInTheDocument();
  expect(screen.getByText('Feed provider "Lists 2" saved with 2 warnings')).toBeInTheDocument();

  refuse = false;
  messages = [];
  await rename("Lists 4");
  await waitFor(() => expect(region()).toBeEmptyDOMElement());
});

it("keeps each entity's warnings when two saves finish in reverse order, until Dismiss or deletion", async () => {
  const first = deferred();
  mockApi([
    { method: "PUT", path: "/proxies/a", body: () => first.promise },
    { method: "PUT", path: "/proxies/b", body: saved("b", "Beta", "late secret") },
    { method: "DELETE", path: "/proxies/b", body: { id: "b", entity: null, warnings: [] } },
  ]);
  renderLive("/proxies");
  await screen.findByRole("heading", { name: "Proxies", level: 1 });

  const a = updateEntity("proxies", "a", proxy("a", "Alpha"));
  await act(async () => { await updateEntity("proxies", "b", proxy("b", "Beta")); });
  expect(screen.getByText('Proxy "Beta" saved with a warning')).toBeInTheDocument();
  await act(async () => {
    first.resolve(saved("a", "Alpha", "unknown gateway"));
    await a;
  });
  expect(screen.getByText('Proxy "Alpha" saved with a warning')).toBeInTheDocument();
  expect(screen.getByText('Proxy "Beta" saved with a warning')).toBeInTheDocument();

  await act(async () => { await deleteEntity("proxies", "b"); });
  expect(screen.queryByText('Proxy "Beta" saved with a warning')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(region()).toBeEmptyDOMElement();
});

it("shows no warning to the next user: neither one from before the sign-out nor one that arrives after it", async () => {
  let user: string | null = "admin";
  const view = () => ({
    user,
    provider: "local",
    created_at: "2026-11-24T01:00:00Z",
    expires_at: "2026-11-24T13:00:00Z",
    idle_timeout_s: 3600,
    id: `sess-${user}`,
  });
  const late = deferred();
  mockApi([
    { method: "GET", path: "/session", refuses: true, body: () => (user ? view() : reply(401, { error: { code: "unauthenticated", message: "sign in first" } })) },
    { method: "DELETE", path: "/session", body: () => { user = null; return reply(204, undefined); } },
    { method: "POST", path: "/session", refuses: true, body: () => { user = "operator"; return view(); } },
    { method: "GET", path: "/account", body: () => ({ user, provider: "local", initial_password: false, password_changed_at: "2026-11-24T01:00:00Z", theme: null, compact_rows: false }) },
    { method: "POST", path: "/proxies", status: 201, body: saved("a", "Alpha", "unknown gateway") },
    { method: "PUT", path: "/proxies/b", body: () => late.promise },
  ]);
  renderLive("/proxies");
  await screen.findByRole("heading", { name: "Proxies", level: 1 });
  await act(async () => { await createEntity("proxies", proxy("a", "Alpha")); });
  expect(screen.getByText('Proxy "Alpha" saved with a warning')).toBeInTheDocument();
  const held = updateEntity("proxies", "b", proxy("b", "Beta"));

  fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
  fireEvent.click(await screen.findByRole("menuitem", { name: "Log out" }));
  fireEvent.change(await screen.findByLabelText("Password"), { target: { value: "op-pass" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await screen.findByRole("heading", { name: "Overview" });
  await act(async () => {
    late.resolve(saved("b", "Beta", "late secret"));
    await held;
  });
  expect(region()).toBeEmptyDOMElement();
});

it("keeps the warnings of gateway writes and of applied provider files too", async () => {
  const outcome = (id: string) => ({ id, entity: { id, name: id }, warnings: [warning("edge", id, "check this")] });
  const applied = {
    id: "p",
    entity: { id: "p", name: "Lists" },
    warnings: [warning("bundle", "ads", "too large"), warning("feed_provider", "p", "no secret"), warning("bundle", "ads", "too large")],
  };
  mockApi([
    { method: "POST", path: "/edges", status: 201, refuses: true, body: outcome("registered") },
    { method: "POST", path: /^\/edges\/pending\/[^/]+\/approve$/, refuses: true, body: outcome("approved") },
    { method: "PUT", path: "/edges/changed", refuses: true, body: outcome("changed") },
    {
      method: "POST",
      path: "/feed-providers/p/files/apply",
      refuses: true,
      body: { added: [], removed: [], ignored: [], unignored: [], bundles_updated: ["ads"], outcome: applied },
    },
  ]);
  const qc = makeQueryClient({ retry: false });
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  const { result } = renderHook(
    () => ({ register: useRegisterEdge(), approve: useApprovePendingEdge(), apply: useApplyProviderFiles() }),
    { wrapper },
  );
  await act(async () => {
    await result.current.register.mutateAsync({ id: "registered", name: "registered" });
    await result.current.approve.mutateAsync({ fp: "fp1", key: "SHA256:fp1", name: "approved" });
    await result.current.apply.mutateAsync({ id: "p", body: {} });
    await saveEdgeComposed("changed", () => Promise.resolve({ body: { id: "changed", name: "changed" } as never }));
  });
  // Applied files change bundles too: each warning goes under the entity it is about.
  expect(saveWarnings.get().map((w) => [w.key, w.name, w.messages])).toEqual([
    ["edge/registered", "registered", ["check this"]],
    ["edge/approved", "approved", ["check this"]],
    ["bundle/ads", "ads", ["too large"]],
    ["feed_provider/p", "Lists", ["no secret"]],
    ["edge/changed", "changed", ["check this"]],
  ]);
});
