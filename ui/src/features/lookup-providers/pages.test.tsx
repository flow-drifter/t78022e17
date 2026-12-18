// Lookup providers as rebuilt (DESIGN §11 area 3), against core's captured answers
// (test/core-w5.ts): the collection says which work and who asks them; the object page shows
// core's state, runs Test now and Flush with the outcome kept on the page, edits settings in one
// form across tabs, and says why a provider cannot be deleted while a profile asks it. Creating
// one is a page. Ported from pages/wave5-ops, review-fixes (UI8), ui-c58 (P4) and
// review-fixes-e9a (X5).
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearFollows } from "@/features/rollout/follow";
import { TEST_NOW_RELOADING } from "@/test/contract";
import { W5, captured } from "@/test/core-w5";
import { T, card, entityStore, presetItem, tab, type Rec } from "@/test/helpers";
import { lookupCore } from "@/test/lookup-core";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { netCore } from "@/test/net-core";
import { SYSTEM_GROUP } from "@/test/net-model";
import { renderApp } from "@/test/render";
import { formatTime } from "@/lib/format";
import { bundleUses, lookupProviderUses } from "@/features/lists/delete";
import { scopeRefusal } from "./settings";
import { forProvider, providerWarnings, type LookupModule } from "./data";
import { selfTestWords } from "./overview";
import type { BundleDef, FeedProviderDef, ProfileDef } from "@/api/types";

afterEach(() => clearFollows());

const PROVIDER = W5["/lookup-providers/q9"] as Rec;
const STATUS = W5["/lookup-providers/q9/status (after)"] as Rec;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const coreError = (status: number, code: string, message: string) => reply(status, { error: { code, message } });

/** The upstream group the captured q9 names (a `dns` provider's servers are a group: #11, #12): Quad9's, from its preset. */
const QUAD9_GROUP = { id: "quad9", name: "Quad9", preset: { id: "quad9", params: {} } };
/** What q9 stores in its module settings: the group, and only that. */
const GROUP = { config: { servers: { group: "quad9" } } };
const ROUTER = { id: "router", name: "Router", protocol: "udp", ip: "192.168.1.1", port: 53, tls_host: null, path: null, operator: "lan", trust_store: null };
const MANY = Array.from({ length: 9 }, (_, i) => ({ id: `many-${i}`, name: `Many ${i}`, protocol: "dot", ip: `9.9.9.${20 + i}`, port: 853, tls_host: "dns.example", path: null, operator: "many", trust_store: null }));
/** Upstreams and groups kept as intents (test/net-core.ts): the system Cloudflare group, Quad9's, a plain one and one too big for a provider. */
const net = () =>
  netCore(
    [ROUTER, ...MANY],
    [SYSTEM_GROUP, QUAD9_GROUP, { id: "home", name: "Home router", strategy: "failover", upstreams: ["router"] }, { id: "many", name: "Many", upstreams: MANY.map((u) => u.id) }],
  );

/** Core with the captured provider kept as its intent (#12: test/lookup-core.ts), the captured profiles, and upstream groups. */
function core(extra: Route[] = [], intents?: Rec[]) {
  const base = mockApi().fixtures;
  const providers = lookupCore(intents);
  const profiles = entityStore("profiles", (base["/profiles"] as { items: Rec[] }).items);
  const groups = net();
  const api = mockApi([...extra, ...providers.routes, ...profiles.routes, ...groups.routes, { method: "GET", path: "/lookup-providers/q9/status", body: STATUS }]);
  return { ...api, providers, profiles, net: groups.store };
}
/** The provider's own name: the module's connection settings have a field called Name too (the self-test's). */
const name = (form: HTMLElement) => within(form).getAllByLabelText("Name")[0]!;
const attach = (profiles: ReturnType<typeof core>["profiles"], timing: "before_answer" | "after_answer") => profiles.elsewhere("default", (p) => ({ ...p, lookup_providers: [{ provider: "q9", timing }] }));

describe("the lookup provider collection", () => {
  it("says whether each provider works and which profiles ask it, and when", async () => {
    const { profiles } = core();
    attach(profiles, "after_answer");
    renderApp("/lookup-providers");
    const table = await screen.findByRole("table", { name: "Lookup providers" }, T);
    const row = within(table).getByRole("link", { name: String(PROVIDER.name) }).closest("tr")!;
    expect(within(row).getByRole("link", { name: String(PROVIDER.name) })).toHaveAttribute("href", "/lookup-providers/q9");
    expect(row).toHaveTextContent("Not run yet");
    await waitFor(() => expect(within(row).getByRole("link", { name: "default" })).toHaveAttribute("href", "/profiles/default/settings/lookups"), T);
    expect(row).toHaveTextContent("default after answering");
    expect(screen.getByRole("link", { name: /New lookup provider/ })).toHaveAttribute("href", "/new/lookup-provider");
  });

  it("a failed call after a wrong verdict says the wrong verdict may be cached, and what clears it (unit)", () => {
    expect(selfTestWords({ result: "error" })).toBe("The self-test failed.");
    expect(selfTestWords({ result: "error", why: "timed out", wrong_since_pass: true })).toBe(
      "The self-test failed (timed out). A test since the last pass got a wrong verdict, which may be cached: Flush cached verdicts has every name asked again.",
    );
    expect(selfTestWords({ result: "inconclusive", why: "circuit breaker open", wrong_since_pass: true })).toBe(
      "The self-test got no verdict: circuit breaker open. A test since the last pass got a wrong verdict, which may be cached: Flush cached verdicts has every name asked again.",
    );
    // A wrong verdict says so itself.
    expect(selfTestWords({ result: "wrong", verdict: "allow", expect: "block", wrong_since_pass: true })).toBe("The self-test got a wrong verdict: allow where block was expected.");
  });

  it("says a provider no profile asks checks no query", async () => {
    core();
    renderApp("/lookup-providers");
    expect(await screen.findByText("No profile: checks no query", undefined, T)).toBeInTheDocument();
  });

  it("picks up a scheduled error while the provider list stays open", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      const { providers } = core();
      renderApp("/lookup-providers");
      const table = within(await screen.findByRole("table", { name: "Lookup providers" }, T));
      expect(table.getByText("Not run yet")).toBeInTheDocument();
      providers.elsewhere("q9", (p) => ({ ...p, last_self_test: { result: "error", why: "timed out" } }));
      await act(() => vi.advanceTimersByTimeAsync(30_000));
      expect(await table.findByText("Error", undefined, T)).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("a lookup provider's overview (status, Test now, Flush)", () => {
  it("shows a call error and its reason in the list and explains the pending confirmation on the overview", async () => {
    const user = userEvent.setup();
    const last = {
      at: "2026-11-25T01:20:00Z",
      name: "isitblocked.org",
      expect: "block",
      trigger: "schedule",
      result: "error",
      why: "Network is unreachable",
      state: "suspect",
      next_at: "2026-11-25T01:25:00Z",
    };
    const { providers } = core([{ method: "GET", path: "/lookup-providers/q9/status", body: { ...STATUS, last_self_test: last } }]);
    providers.elsewhere("q9", (p) => ({ ...p, last_self_test: last }));
    renderApp("/lookup-providers");
    const table = await screen.findByRole("table", { name: "Lookup providers" }, T);
    const provider = within(table).getByRole("link", { name: String(PROVIDER.name) });
    const row = within(provider.closest("tr")!);
    expect(row.getByText("Error").closest("[data-tone]")).toHaveAttribute("data-tone", "critical");
    expect(row.getByText(last.why)).toHaveAttribute("title", last.why);
    await user.click(provider);
    const callout = (await screen.findByText("The last self-test failed", undefined, T)).closest('[role="status"]');
    expect(callout).toHaveAttribute("data-tone", "critical");
    expect(callout).toHaveTextContent(last.why);
    expect(callout).toHaveTextContent(`The five-minute confirmation is due ${formatTime(last.next_at)}. Use Test now to check sooner.`);
    expect(await screen.findByText("One failed test. A second failure raises an alert.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("Error")).toHaveAttribute("data-tone", "critical");
    expect(screen.getByText("Why the call failed")).toBeInTheDocument();
    expect(screen.getByText(last.why)).toBeInTheDocument();
  });

  it("shows no verdict when the provider rate-limits a self-test", async () => {
    const last = { result: "inconclusive", state: "ok", why: "rate-limited by the provider" };
    core([{ method: "GET", path: "/lookup-providers/q9/status", body: { ...STATUS, last_self_test: last } }]);
    renderApp("/lookup-providers/q9");
    const callout = (await screen.findByText("The last self-test got no verdict", undefined, T)).closest('[role="status"]');
    expect(callout).toHaveAttribute("data-tone", "attention");
    expect(callout).toHaveTextContent(last.why);
    expect(screen.getByText("No verdict")).toHaveAttribute("data-tone", "attention");
    expect(screen.getByText("Why there was none")).toBeInTheDocument();
  });

  it("shows core's status in words: calls, failures, latency, verdicts, the published set and the last self-test", async () => {
    // Latencies of its own, so the words don't depend on how fast quad9 answered the capture.
    core([{ method: "GET", path: "/lookup-providers/q9/status", body: { ...STATUS, latency_ms: { p50: 163.84, p99: 1843.2 } } }]);
    renderApp("/lookup-providers/q9");
    // Captured after Test now and its self-test at the create, both passed (quad9 answered with
    // its filter's NXDOMAIN).
    expect(await screen.findByText("2, of which 0 failed (0 of those timed out) and 0 were rejected", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("Closed: the provider is asked")).toBeInTheDocument();
    expect(screen.getByText("0.0 %")).toBeInTheDocument();
    expect(screen.getByText("Half within 164 ms, 99 % within 1,843 ms")).toBeInTheDocument();
    expect(screen.getByText(/None published/)).toBeInTheDocument();
    expect(screen.getByText("Passed")).toBeInTheDocument();
    expect(screen.getByText("filtered")).toBeInTheDocument();
    expect(screen.getByText("isitblocked.org, expects block, schedule 0 * * * *")).toBeInTheDocument();
    expect(screen.getByText(String(STATUS.cache_generation))).toBeInTheDocument();
    // Nobody asks it: said as a state, with where to change that.
    expect(await screen.findByText("No profile asks this provider", undefined, T)).toBeInTheDocument();
  });

  it("names the profiles that ask it, before or after answering", async () => {
    const { profiles } = core();
    attach(profiles, "before_answer");
    renderApp("/lookup-providers/q9");
    const asked = await screen.findByRole("link", { name: /Before answering for.*default/ }, T);
    expect(asked).toHaveAttribute("href", "/profiles/default/settings/lookups");
  });

  it("runs Test now and keeps the result on the page; shows core's refusal when the module has no self-test", async () => {
    const user = userEvent.setup();
    const passed = captured("POST /lookup-providers/q9/test").body as Rec;
    expect(passed.result).toBe("pass");
    const error = { ...passed, result: "error", verdict: null, reason: null, detail: null, why: "timed out", state: "suspect", next_at: "2026-11-25T01:24:12.259313Z" };
    const confirmed = { ...error, at: "2026-11-25T01:20:00Z", state: "failing", next_at: "2026-11-25T02:00:00Z" };
    const answers = [error, confirmed, { ...passed, at: "2026-11-25T01:21:00Z" }];
    let latest = passed;
    const { calls } = core([
      { method: "GET", path: "/lookup-providers/q9/status", body: () => ({ ...STATUS, last_self_test: latest }) },
      {
        method: "POST",
        path: "/lookup-providers/q9/test",
        refuses: true,
        body: () => {
          const answer = answers.shift();
          if (!answer) return coreError(422, "invalid", "this provider's module names no self-test for its config");
          latest = answer;
          return latest;
        },
      },
    ]);
    renderApp("/lookup-providers/q9");
    const actions = within((await screen.findByRole("heading", { name: "Actions" }, T)).closest("section")!);
    const testNow = actions.getByRole("button", { name: /Test now/ });
    await user.click(testNow);
    const result = await actions.findByText(/The self-test of isitblocked\.org failed \(timed out\)/, undefined, T);
    expect(result.closest("[data-tone]")).toHaveAttribute("data-tone", "critical");
    expect(result).toHaveTextContent(`The five-minute confirmation is due ${formatTime(error.next_at)}.`);
    expect(mutations(calls).find((c) => c.path === "/lookup-providers/q9/test")!.body).toEqual({});
    await user.click(testNow);
    expect(await actions.findByText(/The failure was confirmed/, undefined, T)).toHaveTextContent("A passing self-test clears the alert.");
    await user.click(testNow);
    expect(await actions.findByText(/The self-test of isitblocked\.org passed/, undefined, T)).toHaveTextContent("A pass clears any self-test alert");
    await waitFor(() => expect(screen.queryByText("The last self-test failed")).toBeNull(), T);
    await user.click(testNow);
    expect(await screen.findByText(/this provider's module names no self-test for its config/, undefined, T)).toBeInTheDocument();
  });

  it("says core is still loading the saved settings (409), and Retry runs the test once it has", async () => {
    const user = userEvent.setup();
    let reloading = true;
    const { calls } = core([
      { method: "POST", path: "/lookup-providers/q9/test", refuses: true, body: () => (reloading ? reply(TEST_NOW_RELOADING.status, TEST_NOW_RELOADING.body) : captured("POST /lookup-providers/q9/test").body) },
    ]);
    renderApp("/lookup-providers/q9");
    await user.click(await screen.findByRole("button", { name: /Test now/ }, T));
    const alert = await screen.findByTestId("test-now-reloading", undefined, T);
    expect(alert).toHaveTextContent("Core is still loading this provider's saved settings");
    expect(alert).toHaveTextContent("provider is being reloaded");
    expect(alert).toHaveTextContent(/did not run/);
    // Said once, not as a second message too.
    expect(screen.getAllByText(/provider is being reloaded/)).toHaveLength(1);
    reloading = false;
    await user.click(within(alert).getByRole("button", { name: /Retry/ }));
    expect(await screen.findByText(/The self-test of isitblocked\.org passed/, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId("test-now-reloading")).toBeNull(), T);
    expect(mutations(calls).filter((c) => c.path === "/lookup-providers/q9/test")).toHaveLength(2);
  });

  it("flushes on every edge and core and names the new generation of verdicts", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "POST", path: "/lookup-providers/q9/flush", body: captured("POST /lookup-providers/q9/flush").body }]);
    renderApp("/lookup-providers/q9");
    await user.click(await screen.findByRole("button", { name: /Flush on every edge and core/ }, T));
    const gen = (captured("POST /lookup-providers/q9/flush").body as { cache_generation: string }).cache_generation;
    expect(await screen.findByText(new RegExp(`new generation of verdicts \\(${gen}\\)`), undefined, T)).toBeInTheDocument();
    expect(mutations(calls).filter((c) => c.path === "/lookup-providers/q9/flush")).toHaveLength(1);
  });
});

describe("a lookup provider's activity", () => {
  it("charts core's own per-provider series beside the edges' ones, at the old address too", async () => {
    const { calls } = core();
    renderApp("/lookup-providers/q9?tab=charts");
    await screen.findByText("Core's calls", undefined, T);
    expect(tab(/^Activity/)).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(gets(calls, "/metrics").length).toBeGreaterThanOrEqual(13), T);
    const asked = gets(calls, "/metrics").map((c) => c.query.get("series"));
    for (const s of ["lookup_calls,lookup_timeouts,lookup_errors,lookup_rejected", "lookup_call_ms.p50,lookup_call_ms.p99", "lookup_verdicts", "lookup_queue,lookup_dropped", "rechecks,recheck_blocks", "verdict_set_records,verdict_set_overlay_bytes", "lookup_breaker_open,lookup_paused"]) {
      expect(asked).toContain(s);
    }
    expect(screen.queryAllByTestId("not-available")).toHaveLength(0);
    const line = (provider: string) => ({ name: "lookup_calls", labels: { provider }, edge: null, points: [] as [number, number | null][] });
    expect(forProvider("q9")([line("q9"), line("other"), line("q9x")]).map((l) => l.labels.provider)).toEqual(["q9"]);
  });
});

describe("a lookup provider's settings", () => {
  it("says where each limit counts, saves one change, and sends Clear cached verdicts only when ticked (off by default: a save keeps them)", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core();
    renderApp("/lookup-providers/q9/settings");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    await user.click(card(/^Limits/));
    expect(form).toHaveTextContent("Per provider, on each running edge and on core separately.");
    await user.click(card(/^When it cannot answer/));
    const wait = within(form).getByLabelText(/^Time to wait before answering/);
    await user.clear(wait);
    await user.type(wait, "90");
    expect(tab(/^Settings/)).toHaveTextContent("unsaved");
    // Off unless ticked, and the page does not say core would clear them by itself (#189).
    expect(within(form).getByRole("checkbox", { name: /Clear cached verdicts on save/ })).not.toBeChecked();
    expect(form.querySelector("[data-slot=clear-hint]")).toHaveTextContent("(without this, a save keeps them)");
    expect(form).not.toHaveTextContent(/clears them by itself/);
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.query.get("clear_cached_verdicts")).toBeNull();
    // What is set here and the managed fields: nothing it inherits (#12).
    expect(mutations(calls)[0]!.body).toEqual({ id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} }, ...GROUP, before_answer_timeout_ms: 90 });
    expect(providers.get("q9")).toMatchObject({ before_answer_timeout_ms: 90 });
    await waitFor(() => expect(tab(/^Settings/)).not.toHaveTextContent("unsaved"), T);
    await user.click(within(form).getByRole("checkbox", { name: /Clear cached verdicts on save/ }));
    expect(form).toHaveTextContent("Cached verdicts are cleared");
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]!.query.get("clear_cached_verdicts")).toBe("true");
    // The tick is for one save: off again afterwards.
    await waitFor(() => expect(within(form).getByRole("checkbox", { name: /Clear cached verdicts on save/ })).not.toBeChecked(), T);
  });

  it("keeps the save bar on the other tabs while a change is unsaved", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/lookup-providers/q9/settings");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    await user.clear(name(form));
    await user.type(name(form), "Quad9 renamed");
    await user.click(tab(/^Overview/));
    await waitFor(() => expect(tab(/^Overview/)).toHaveAttribute("aria-selected", "true"), T);
    expect(screen.getByRole("button", { name: "Save lookup provider" })).toBeInTheDocument();
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save lookup provider" })).toBeNull(), T);
  });
});

describe("X5: text a control holds that is not in the form's value yet counts as unsaved (Codex r08 X5)", () => {
  const PRETTY = JSON.stringify(PROVIDER.config, null, 2);
  const BAD = '{"qtype": "A",';
  /** A lookup provider whose module core does not list: its connection settings are edited as JSON text. */
  const unlisted = () => core([{ method: "GET", path: "/lookup-modules", body: [] }]);
  const json = () => document.getElementById("lcfg-json-root") as HTMLTextAreaElement | null;

  it("unparsed JSON stays, out of sight, while another tab shows, is not saved, and Discard changes drops it", async () => {
    const user = userEvent.setup();
    const { calls } = unlisted();
    renderApp("/lookup-providers/q9/settings/connection");
    await waitFor(() => expect(json()).not.toBeNull(), T);
    expect(json()).toHaveValue(PRETTY);
    fireEvent.change(json()!, { target: { value: BAD } });
    expect(screen.getByText(/^Not valid JSON/)).toBeInTheDocument();
    await waitFor(() => expect(tab(/^Settings/)).toHaveTextContent("unsaved"), T);
    // Its card says where the text is, with another part open too.
    await user.click(card(/^Basics/));
    expect(json()).not.toBeVisible();
    expect(card(/^Connection/)).toHaveTextContent("Unfinished entry");
    await user.click(card(/^Connection/));
    await user.click(tab(/^Overview/));
    await waitFor(() => expect(tab(/^Overview/)).toHaveAttribute("aria-selected", "true"), T);
    // Kept, out of sight.
    expect(json()).not.toBeNull();
    expect(json()).not.toBeVisible();
    await user.click(tab(/^Settings/));
    await waitFor(() => expect(json()).toBeVisible(), T);
    expect(json()).toHaveValue(BAD);
    // A save would send the settings without that text: it is refused on the page, with why.
    await user.click(screen.getByRole("button", { name: "Save lookup provider" }));
    expect(await screen.findByText(/a field holds text that is not part of the form yet/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(json()).toHaveValue(PRETTY), T);
    expect(screen.queryByText(/^Not valid JSON/)).toBeNull();
    // Clean again: the fields are not kept.
    await user.click(tab(/^Overview/));
    await waitFor(() => expect(json()).toBeNull(), T);
  });

  it("a change to the connection settings says cached verdicts are kept unless the save is asked to clear them (#189)", async () => {
    const user = userEvent.setup();
    const { calls } = unlisted();
    renderApp("/lookup-providers/q9/settings");
    await waitFor(() => expect(json()).not.toBeNull(), T);
    const form = screen.getByRole("form", { name: "Edit lookup provider" });
    fireEvent.change(json()!, { target: { value: JSON.stringify({ ...(PROVIDER.config as object), test_name: "other.example" }) } });
    await waitFor(() => expect(form.querySelector("[data-slot=clear-hint]")).toHaveTextContent("the connection settings changed: without this, verdicts cached with the saved ones stay"), T);
    expect(form).toHaveTextContent("Cached verdicts are kept: a name already checked keeps the verdict the saved connection settings gave, until that verdict expires.");
    // Proposed, not ticked for the reader.
    const tick = within(form).getByRole("checkbox", { name: /Clear cached verdicts on save/ });
    expect(tick).not.toBeChecked();
    await user.click(tick);
    expect(form).toHaveTextContent("Cached verdicts are cleared");
    expect(form).not.toHaveTextContent("Cached verdicts are kept");
    await user.click(tick);
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.query.get("clear_cached_verdicts")).toBeNull();
    expect((mutations(calls)[0]!.body as { config: { test_name: string } }).config.test_name).toBe("other.example");
  });

  it("a change saved elsewhere does not replace unparsed JSON: the text stays and the other fields follow core", async () => {
    const { providers } = unlisted();
    const { queryClient } = renderApp("/lookup-providers/q9/settings");
    await waitFor(() => expect(json()).not.toBeNull(), T);
    fireEvent.change(json()!, { target: { value: BAD } });
    providers.elsewhere("q9", (p) => ({ ...p, before_answer_timeout_ms: 200 }));
    await act(() => queryClient.invalidateQueries());
    await waitFor(() => expect(screen.getByLabelText(/^Time to wait before answering/)).toHaveValue("200"), T);
    expect(json()).toHaveValue(BAD);
  });

  it("a change saved elsewhere while a setting is edited asks: Load the latest or Save mine over it", async () => {
    const user = userEvent.setup();
    const { providers, calls } = core();
    const { queryClient } = renderApp("/lookup-providers/q9/settings");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    await user.clear(name(form));
    await user.type(name(form), "Mine");
    providers.elsewhere("q9", (p) => ({ ...p, before_answer_timeout_ms: 200 }));
    await act(() => queryClient.invalidateQueries());
    expect(await screen.findByText("This was changed elsewhere while you were editing.", undefined, T)).toBeInTheDocument();
    expect(name(form)).toHaveValue("Mine");
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // Mine on top of what core had by then, as intents: the other admin's timeout stays set there.
    expect(mutations(calls)[0]!.body).toEqual({ id: "q9", name: "Mine", module: "dns", preset: { id: "quad9", params: {} }, ...GROUP, before_answer_timeout_ms: 200 });
    expect(providers.get("q9")).toMatchObject({ name: "Mine", before_answer_timeout_ms: 200 });
  });
});

describe("deleting a lookup provider", () => {
  it("is not offered while a profile asks it: core would refuse, so the profile is named with where to change it", async () => {
    const { profiles, calls } = core();
    attach(profiles, "before_answer");
    renderApp("/lookup-providers/q9/settings");
    const why = await screen.findByText(/Core refuses to delete a lookup provider that something still names/, undefined, T);
    expect(within(why.parentElement!).getByRole("link", { name: "Default" })).toHaveAttribute("href", "/profiles/default/settings/lookups");
    expect(why.parentElement!).toHaveTextContent("Profile Default asks it before answering.");
    expect(screen.queryByRole("button", { name: /Delete lookup provider/ })).toBeNull();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("deletes one nothing names after a confirmation, and returns to the collection", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/lookup-providers/q9/settings");
    await user.click(await screen.findByRole("button", { name: /Delete lookup provider/ }, T));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("cached verdicts are removed");
    await user.click(within(dialog).getByRole("button", { name: "Delete lookup provider" }));
    await waitFor(() => expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /lookup-providers/q9"]), T);
    expect(await screen.findByRole("heading", { name: "Lookup providers" }, T)).toBeInTheDocument();
  });

  it("counts a profile that only alerts on its verdicts as naming it (unit)", () => {
    const p = (over: Partial<ProfileDef>): ProfileDef => ({ id: "kids", name: "Kids", ...over });
    expect(lookupProviderUses("q9", [p({ traffic_alerts: { lookup_providers: ["q9"] } }), p({ id: "other", name: "Other" })]).map((u) => `${u.label} ${u.how}`)).toEqual(["Kids alerts on its verdicts"]);
    expect(lookupProviderUses("q9", [p({ lookup_providers: [{ provider: "q9", timing: "after_answer" }] as ProfileDef["lookup_providers"] })]).map((u) => u.how)).toEqual(["asks it after answering"]);
  });
});

describe("bundles in a lookup scope, and what names a bundle (unit)", () => {
  const b = (over: Partial<BundleDef>): BundleDef => ({ id: "b", name: "B", purpose: "block", feeds: [], ...over });

  it("does not offer a bundle core refuses in a scope: a safety-check bundle, or a block bundle that can have a part on disk", () => {
    expect(scopeRefusal(b({ purpose: "lookup_scope" }))).toBeNull();
    expect(scopeRefusal(b({ purpose: "allow", feeds: [{ feed: "f", tier: "cold" }] as BundleDef["feeds"] }))).toBeNull();
    expect(scopeRefusal(b({ feeds: [{ feed: "f", tier: "hot" }] as BundleDef["feeds"] }))).toBeNull();
    expect(scopeRefusal(b({ purpose: "reference" }))).toMatch(/safety-check bundle/);
    expect(scopeRefusal(b({ purpose: "ids" }))).toMatch(/IDS bundle/);
    expect(scopeRefusal(b({ feeds: [{ feed: "f", tier: "cold" }] as BundleDef["feeds"] }))).toMatch(/part on disk/);
    expect(scopeRefusal(b({ hot_max_mib: 64, feeds: [{ feed: "f", tier: "auto" }] as BundleDef["feeds"] }))).toMatch(/part on disk/);
    expect(scopeRefusal(b({ hot_max_mib: null, feeds: [{ feed: "f", tier: "auto" }] as BundleDef["feeds"] }))).toBeNull();
  });

  it("counts a feed provider whose file settings check the feeds it adds against the bundle", () => {
    const provider = { id: "hagezi", name: "HaGeZi", files: [{ match: "a/*.txt", feed: { format: "adblock" } }, { match: "b/*.txt", feed: { format: "adblock", safety_check_against: ["warn-common"] } }] } as FeedProviderDef;
    expect(bundleUses("warn-common", [], [], [], [provider]).map((u) => `${u.kind} ${u.label} ${u.how}`)).toEqual(["Feed provider HaGeZi checks the feeds it adds against it"]);
    expect(bundleUses("other", [], [], [], [provider])).toEqual([]);
  });
});

describe("a new lookup provider", () => {
  const created = { method: "POST", path: "/lookup-providers", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, entity: c.body, warnings: [] }) };

  /** Chooses an upstream group in the provider's servers picker. */
  async function chooseGroup(user: ReturnType<typeof userEvent.setup>, form: HTMLElement, group: RegExp) {
    await user.click(await within(form).findByRole("button", { name: "Upstream group" }, T));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    await waitFor(() => expect(dialog.getByRole("button", { name: group })).toBeEnabled(), T);
    await user.click(dialog.getByRole("button", { name: group }));
  }

  it("is created from a name, a module core lists and the upstream group it asks, and takes its id from the name", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created, ...net().routes]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(name(form), "Quad9 Threats");
    expect(within(form).getByLabelText("Id")).toHaveValue("quad9-threats");
    // Core lists its lookup modules: the module is picked from them.
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "dns" }));
    // A dns provider asks an upstream group, and only that (#11, #12).
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    expect(await screen.findAllByText("Choose the upstream group the provider asks.", undefined, T)).not.toHaveLength(0);
    expect(mutations(calls)).toHaveLength(0);
    await chooseGroup(user, form, /^Cloudflare cloudflare/);
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/lookup-providers")).toBe(true), T);
    // Nothing else set here: the module's own defaults and Picket's apply (#12).
    expect(mutations(calls).find((c) => c.path === "/lookup-providers")!.body).toEqual({ id: "quad9-threats", name: "Quad9 Threats", module: "dns", preset: null, config: { servers: { group: "cloudflare" } } });
  });

  it("inherits from a preset: shows what it gives, makes its group from the same service's group preset, and saves only the reference with what is set here (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created, ...net().routes]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(name(form), "Quad9 check");
    // The preset says which module it is of: there is no module to choose.
    await user.click(within(form).getByRole("radio", { name: "Quad9 (quad9)" }));
    expect(within(form).queryByRole("combobox", { name: "Module" })).toBeNull();
    // Core says what the draft inherits; what the preset gives shows as the preset's.
    await waitFor(() => expect(calls.some((c) => c.path === "/lookup-modules/dns/resolve" && (c.body as Rec).preset !== null)).toBe(true), T);
    expect(calls.filter((c) => c.path === "/lookup-modules/dns/resolve").at(-1)!.body).toEqual({ preset: { id: "quad9", params: {} } });
    await waitFor(() => expect(form.querySelector('[data-slot=origin][data-path="config.rules"]')).toHaveTextContent("Inherited from preset Quad9"), T);
    expect(within(form).getByLabelText(/^Category/).closest("[data-slot=field]")).toHaveTextContent("Inherited from preset Quad9");
    // No server list and no transport: the servers are a group.
    expect(document.getElementById("lcfg-dns-transport")).toBeNull();
    expect(within(form).queryByRole("group", { name: "Where the questions go" })).toBeNull();
    // A new group made here starts on Quad9's group preset.
    await user.click(within(form).getByRole("button", { name: "Upstream group" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T)).getByRole("button", { name: "New upstream group" }));
    const make = within(within(await screen.findByRole("dialog", { name: "New upstream group" }, T)).getByRole("form", { name: "New upstream group" }));
    expect(await make.findByRole("radio", { name: "Quad9 (quad9)" }, T)).toBeChecked();
    await waitFor(() => expect(make.getByLabelText(/^Name/)).toHaveValue("Quad9"), T);
    await user.clear(make.getByLabelText(/^Name/));
    await user.type(make.getByLabelText(/^Name/), "Quad9 DoH");
    await user.click(make.getByRole("radio", { name: "DNS over HTTPS" }));
    const members = await make.findByRole("list", { name: "Members from the preset" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")).toHaveLength(4), T);
    await user.click(make.getByRole("button", { name: "Create and choose" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(mutations(calls).find((c) => c.path === "/upstream-groups")!.body).toEqual({ id: "quad9-doh", name: "Quad9 DoH", preset: { id: "quad9", params: { transport: "doh" } } });
    await waitFor(() => expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveAccessibleDescription(/^Quad9 DoH quad9-doh\s*4 upstreams, encrypted/), T);
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/lookup-providers")).toBe(true), T);
    expect(mutations(calls).find((c) => c.path === "/lookup-providers")!.body).toEqual({ id: "quad9-check", name: "Quad9 check", module: "dns", preset: { id: "quad9", params: {} }, config: { servers: { group: "quad9-doh" } } });
    expect(mutations(calls).some((c) => c.path.startsWith("/lookup-modules/"))).toBe(false);
  });

  it("keeps a setting set here when the preset changes under it, and says when the preset does not build (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created, ...net().routes]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(name(form), "Mine");
    // The preset says which module it is of: there is no module to choose.
    await user.click(within(form).getByRole("radio", { name: "Quad9 (quad9)" }));
    expect(within(form).queryByRole("combobox", { name: "Module" })).toBeNull();
    await waitFor(() => expect(form.querySelector('[data-slot=origin][data-path="config.qtype"]')).toHaveTextContent("Inherited from preset Quad9"), T);
    await chooseGroup(user, form, /^Cloudflare cloudflare/);
    const wait = within(form).getByLabelText(/^Time to wait before answering/);
    await user.clear(wait);
    await user.type(wait, "90");
    // A preset this core does not build: core says why, and the draft keeps its own settings.
    await user.click(within(form).getByRole("radio", { name: "NextDNS (nextdns)" }));
    expect(await within(form).findByText(/Core cannot apply this preset/, undefined, T)).toBeInTheDocument();
    expect(within(form).getByLabelText(/^Time to wait before answering/)).toHaveValue("90");
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/lookup-providers")).toBe(true), T);
    expect(mutations(calls).find((c) => c.path === "/lookup-providers")!.body).toEqual({ id: "mine", name: "Mine", module: "dns", preset: { id: "nextdns", params: {} }, before_answer_timeout_ms: 90, config: { servers: { group: "cloudflare" } } });
  });

  it("puts the module and the preset back on Discard changes, and asks core again without them", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created, ...net().routes]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(name(form), "Quad9");
    // The preset says which module it is of: there is no module to choose.
    await user.click(within(form).getByRole("radio", { name: "Quad9 (quad9)" }));
    expect(within(form).queryByRole("combobox", { name: "Module" })).toBeNull();
    await waitFor(() => expect(form.querySelector('[data-slot=origin][data-path="config.qtype"]')).toHaveTextContent("Inherited from preset Quad9"), T);
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(within(form).getByRole("radio", { name: "No preset" })).toBeChecked(), T);
    expect(within(form).getByRole("combobox", { name: "Module" })).toHaveTextContent("Choose a module");
    // What it inherits is no longer the preset's either.
    const category = within(form).getByLabelText(/^Category/).closest("[data-slot=field]") as HTMLElement;
    await waitFor(() => expect(category).not.toHaveTextContent("Inherited from preset Quad9"), T);
    expect(within(category).getByText("Picket default")).toBeInTheDocument();
    // The same module again: no preset is chosen, and nothing is the preset's.
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "dns" }));
    expect(within(form).getByRole("radio", { name: "No preset" })).toBeChecked();
    expect(calls.filter((c) => c.path === "/lookup-modules/dns/resolve").map((c) => c.body)).toContainEqual({ preset: null });
    // The module's own default (a dns query for A records), as core resolves it.
    await waitFor(() => expect(form.querySelector('[data-slot=origin][data-path="config.qtype"]')).toHaveTextContent("Picket default"), T);
  });

  it("starts on the preset the address names, its module included", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created, ...net().routes]);
    renderApp("/new/lookup-provider?module=dns&preset=quad9");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    expect(within(form).getByRole("radio", { name: "Quad9 (quad9)" })).toBeChecked();
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    await waitFor(() => expect(form.querySelector('[data-slot=origin][data-path="config.rules"]')).toHaveTextContent("Inherited from preset Quad9"), T);
    await user.type(name(form), "Quad9");
    await chooseGroup(user, form, /^Cloudflare cloudflare/);
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "quad9", name: "Quad9", module: "dns", preset: { id: "quad9", params: {} }, config: { servers: { group: "cloudflare" } } });
  });

  it("names what is missing before sending anything", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.click(within(form).getByRole("button", { name: "Create lookup provider" }));
    await waitFor(() => expect(document.querySelector("[data-slot=error-summary]")).not.toBeNull(), T);
    expect(document.querySelector("[data-slot=error-summary]")).toHaveTextContent("Choose the module.");
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("live defaults: a lookup provider stores what is set here (#12)", () => {
  const STORED = (W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored;
  const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} }, ...GROUP };
  const field = (form: HTMLElement, label: RegExp) => within(form).getByLabelText(label).closest("[data-slot=field]") as HTMLElement;
  const origin = (form: HTMLElement, path: string) => form.querySelector(`[data-slot=origin][data-path="${path}"]`);

  it("says where each setting comes from, sends only what is set here, and Reset brings back what is inherited", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core([], [{ ...STORED, cache: { block_ttl_s: 3600 } }]);
    renderApp("/lookup-providers/q9/settings");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    // The category and the connection come from the preset; the rest is Picket's defaults.
    expect(within(field(form, /^Category/)).getByText("Inherited from preset Quad9")).toBeInTheDocument();
    expect(origin(form, "config.qtype")).toHaveTextContent("Inherited from preset Quad9");
    expect(origin(form, "config.rules")).toHaveTextContent("Inherited from preset Quad9");
    // The servers are the provider's own group: no source to tell, no Reset.
    expect(origin(form, "config.servers")).toBeNull();
    expect(within(field(form, /^Time to wait before answering/)).getByText("Picket default")).toBeInTheDocument();
    // Inherited values read muted; each section says what is set here at a glance.
    expect(field(form, /^Time to wait before answering/)).toHaveAttribute("data-live", "inherited");
    expect(within(form).getByText("1 from preset")).toHaveAttribute("data-slot", "section-tally");
    // A card says what is in effect, and how much of it is set here.
    expect(card(/^Verdict lifetimes and memory/)).toHaveTextContent(/A Block verdict is reused for 60 min.*1 overridden/);
    expect(card(/^Limits/)).not.toHaveTextContent("overridden");
    await user.click(card(/^Verdict lifetimes and memory/));
    expect(within(field(form, /^Keep a Block verdict for/)).getByText("Overridden")).toBeInTheDocument();
    // Set here, it is marked, and Reset says what it brings back.
    expect(field(form, /^Keep a Block verdict for/)).toHaveAttribute("data-live", "override");
    expect(within(field(form, /^Keep a Block verdict for/)).getByRole("button", { name: "Inherit Keep a Block verdict for: 86,400 seconds, Picket default" })).toHaveTextContent("Inherit");
    expect(within(field(form, /^Keep a Clean verdict for/)).getByText("Picket default")).toBeInTheDocument();
    // An edit sets that setting here; the save sends it, what was set here already and the managed fields.
    await user.click(card(/^When it cannot answer/));
    const wait = within(form).getByLabelText(/^Time to wait before answering/);
    await user.clear(wait);
    await user.type(wait, "90");
    expect(within(field(form, /^Time to wait before answering/)).getByText("Overridden")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, before_answer_timeout_ms: 90, cache: { block_ttl_s: 3600 } });
    await waitFor(() => expect(tab(/^Settings/)).not.toHaveTextContent("unsaved"), T);
    // Reset puts the inherited value back, and the save leaves the setting out: it inherits again.
    await user.click(card(/^Verdict lifetimes and memory/));
    await user.click(within(form).getByRole("button", { name: /^Inherit Keep a Block verdict for/ }));
    expect(within(form).getByLabelText(/^Keep a Block verdict for/)).toHaveValue("86400");
    expect(within(field(form, /^Keep a Block verdict for/)).getByText("Picket default")).toBeInTheDocument();
    expect(tab(/^Settings/)).toHaveTextContent("unsaved");
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]!.body).toEqual({ ...MANAGED, before_answer_timeout_ms: 90 });
    expect(providers.get("q9")).not.toHaveProperty("cache");
  });

  it("sets one module setting here when one is edited, and Reset gives the setting back to the preset", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/lookup-providers/q9/settings/connection");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    // The self-test's name, inside the module's settings: the form hands over all of them, the save sends that one.
    const testName = within(form).getAllByLabelText("Name")[1]!;
    expect(testName).toHaveValue("isitblocked.org");
    await user.clear(testName);
    await user.type(testName, "blocked.example");
    expect(origin(form, "config.self_test")).toHaveTextContent(/Overridden.*\(name\)/);
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, config: { servers: { group: "quad9" }, self_test: { name: "blocked.example" } } });
    await waitFor(() => expect(tab(/^Settings/)).not.toHaveTextContent("unsaved"), T);
    await user.click(within(form).getByRole("button", { name: /^Inherit Self test/ }));
    expect(within(form).getAllByLabelText("Name")[1]).toHaveValue("isitblocked.org");
    expect(origin(form, "config.self_test")).toHaveTextContent("Inherited from preset Quad9");
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(2), T);
    expect(mutations(calls)[1]!.body).toEqual(MANAGED);
  });

  it("turns the preset's self test off with its switch, as a setting of its own with Reset (null over the preset's)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/lookup-providers/q9/settings/connection");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    const toggle = within(form).getByRole("switch", { name: "Self test" });
    expect(toggle).toBeChecked();
    expect(toggle).toHaveAccessibleDescription("On: with the settings below");
    expect(origin(form, "config.self_test")).toHaveTextContent("Inherited from preset Quad9");
    await user.click(toggle);
    expect(toggle).toHaveAccessibleDescription("Off");
    expect(origin(form, "config.self_test")).toHaveTextContent(/Overridden/);
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, config: { servers: { group: "quad9" }, self_test: null } });
    await waitFor(() => expect(tab(/^Settings/)).not.toHaveTextContent("unsaved"), T);
    await user.click(within(form).getByRole("button", { name: /^Inherit Self test/ }));
    expect(within(form).getByRole("switch", { name: "Self test" })).toBeChecked();
    expect(origin(form, "config.self_test")).toHaveTextContent("Inherited from preset Quad9");
  });

  it("shows the chain it inherits from, and resets the connection to the preset with a save of its own", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core([], [{ ...STORED, category: "privacy", config: { servers: { group: "quad9" }, qtype: "AAAA", self_test: null } }]);
    renderApp("/lookup-providers/q9/settings");
    const chain = await screen.findByRole("list", { name: "Where its settings come from" }, T);
    expect(chain).toHaveTextContent(/Picket's defaults\s*Preset: Quad9 \(quad9\)\s*This provider \(3 overridden\)/);
    expect(within(chain).getByRole("link", { name: "Preset: Quad9 (quad9)" })).toHaveAttribute("href", "/lookup-providers?presets=lookup-dns-quad9");
    const form = screen.getByRole("form", { name: "Edit lookup provider" });
    // `null` is a value set here: the preset's self-test is off.
    expect(origin(form, "config.self_test")).toHaveTextContent(/Overridden.*cron 0 \* \* \* \*, expect block, name isitblocked\.org, from preset Quad9/);
    const reset = () => presetItem(user, /^Inherit the whole connection/);
    expect(await reset()).toHaveTextContent("Saves at once: the 2 connection settings overridden here go");
    await user.keyboard("{Escape}");
    // Not under a draft: it saves the provider itself.
    await user.clear(name(form));
    await user.type(name(form), "Draft");
    const locked = await reset();
    expect(locked).toHaveAttribute("aria-disabled", "true");
    expect(locked).toHaveTextContent("Save or discard your settings changes first: this saves the provider too.");
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    await user.click(await reset());
    expect(await screen.findByText("The connection follows the preset Quad9 again", undefined, T)).toBeInTheDocument();
    // The connection goes but for its group, which is the provider's own; the category set here stays set here.
    expect(mutations(calls).map((c) => [c.method, c.path, c.body])).toEqual([["PUT", "/lookup-providers/q9", { ...MANAGED, category: "privacy" }]]);
    expect(providers.get("q9")?.config).toEqual({ servers: { group: "quad9" } });
    await waitFor(() => expect(screen.getByRole("list", { name: "Where its settings come from" })).toHaveTextContent("This provider (1 overridden)"), T);
    expect(await reset()).toHaveTextContent("Nothing in the connection is overridden.");
  });

  it("says why a preset it names is not applied", async () => {
    core([], [{ ...STORED, preset: { id: "gone", params: {} } }]);
    renderApp("/lookup-providers/q9/settings");
    const problem = await screen.findByText("The preset gone is not applied", undefined, T);
    expect(problem.closest("[data-slot=attention]")).toHaveTextContent("the module has no preset gone");
  });

  it("asks before saving over intents changed elsewhere, and keeps a setting the other admin reset as reset", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core([], [{ ...STORED, limits: { rps: 10 } }]);
    const { queryClient } = renderApp("/lookup-providers/q9/settings/failure");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    const wait = within(form).getByLabelText(/^Time to wait before answering/);
    await user.clear(wait);
    await user.type(wait, "90");
    // Another admin resets the rate (back to what it inherits) and sets the attempts.
    providers.elsewhere("q9", (p) => ({ ...MANAGED, cache_generation: p.cache_generation, last_self_test: null, after_answer_max_attempts: 3 }));
    await act(() => queryClient.invalidateQueries());
    expect(await screen.findByText("This was changed elsewhere while you were editing.", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, before_answer_timeout_ms: 90, after_answer_max_attempts: 3 });
  });
});

describe("live defaults: the preset, null and what a save checks (#12, PR review)", () => {
  const STORED = (W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored;
  const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} }, ...GROUP };
  const origin = (form: HTMLElement, path: string) => form.querySelector(`[data-slot=origin][data-path="${path}"]`);
  const save = () => screen.getByRole("button", { name: "Save lookup provider" });

  it("takes an explicit null set elsewhere as a change: a save from before it asks first", async () => {
    const user = userEvent.setup();
    const { calls, providers } = core([], [{ ...STORED, recheck: { max_per_day: null } }]);
    renderApp("/lookup-providers/q9/settings/failure");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    const wait = within(form).getByLabelText(/^Time to wait before answering/);
    await user.clear(wait);
    await user.type(wait, "90");
    // Another admin resets "no daily cap": it inherits null again, so what it runs with is the same.
    providers.elsewhere("q9", (p) => {
      const { recheck: _, ...rest } = p;
      return rest;
    });
    await user.click(save());
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The reset elsewhere stays: the draft never touched the cap.
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, before_answer_timeout_ms: 90 });
  });

  it("changes or removes the preset of a saved provider, previewing what changes, and follows what the draft would inherit (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/lookup-providers/q9/settings");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    expect(origin(form, "config.qtype")).toHaveTextContent("Inherited from preset Quad9");
    // Change preset…: another preset is previewed through core first; one core cannot build is not taken.
    await user.click(await presetItem(user, /^Change preset/));
    const change = within(await screen.findByRole("dialog", { name: "Change preset" }, T));
    await user.click(change.getByRole("radio", { name: "Preset: NextDNS (nextdns)" }));
    expect(await change.findByText(/Core cannot apply it: the module has no preset nextdns/, undefined, T)).toBeInTheDocument();
    expect(change.getByRole("button", { name: "Use this preset" })).toBeDisabled();
    await user.click(change.getByRole("button", { name: "Cancel" }));
    // Remove preset: what stops being inherited, from core's view of the draft without it.
    await user.click(await presetItem(user, /^Remove preset/));
    const remove = within(await screen.findByRole("dialog", { name: "Remove the preset?" }, T));
    const gone = await remove.findByRole("region", { name: "What stops being inherited" }, T);
    await waitFor(() => expect(gone).toHaveTextContent("Connection: rules: 4 entries → none"), T);
    expect(gone).toHaveTextContent("Connection: self test:");
    await user.click(remove.getByRole("button", { name: "Remove preset" }));
    // Core is asked what the draft inherits without it, and the form follows.
    await waitFor(() => expect(calls.filter((c) => c.path === "/lookup-modules/dns/resolve").map((c) => c.body)).toContainEqual({ preset: null }), T);
    await waitFor(() => expect(origin(form, "config.rules")).toHaveTextContent("Picket default"), T);
    expect(document.querySelector("[data-slot=preset-note]")).toHaveTextContent("Without a preset, the settings it gave are no longer inherited");
    expect(form).toHaveTextContent("Once saved, it inherits from no preset (Picket's defaults only)");
    await user.click(save());
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, preset: null });
  });

  it("names a preset core cannot apply by its reference, and offers to remove it", async () => {
    const user = userEvent.setup();
    const { calls } = core([], [{ ...STORED, preset: { id: "gone", params: {} } }]);
    renderApp("/lookup-providers/q9/settings");
    const banner = (await screen.findByText("The preset gone is not applied", undefined, T)).closest("[data-slot=attention]") as HTMLElement;
    expect(banner).toHaveTextContent("Choose its parameters again, or another preset, with Change preset…, or remove it.");
    await user.click(await presetItem(user, /^Remove preset/));
    await user.click(within(await screen.findByRole("dialog", { name: "Remove the preset?" }, T)).getByRole("button", { name: "Remove preset" }));
    await waitFor(() => expect(banner).toHaveTextContent("Removed in the draft: save to run without a preset."), T);
    await user.click(save());
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, preset: null });
  });
});

describe("a dns provider's servers: an upstream group, and only that (#11, #12)", () => {
  const PLAIN = "Plain DNS is unencrypted. Every name this provider looks up is sent in clear text, and anyone on the network path can read it or change the answer, letting a blocked name through or blocking any name. Use DoT or DoH unless the resolver offers neither.";
  const MANAGED = { id: "q9", name: "q9", module: "dns", preset: { id: "quad9", params: {} } };
  const STORED = (W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored;

  it("asks for one upstream group, with no server list and no transport, and saves the group by reference", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/lookup-providers/q9/settings/connection");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    // One picker: no choice of where the questions go, no list, no transport, no ${secret:…} words.
    expect(within(form).queryByRole("group", { name: "Where the questions go" })).toBeNull();
    expect(document.getElementById("lcfg-dns-transport")).toBeNull();
    expect(form).not.toHaveTextContent("${secret:");
    const picker = () => within(form).getByRole("button", { name: "Upstream group" });
    await waitFor(() => expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveAccessibleDescription(/^Quad9 quad9\s*4 upstreams, encrypted\s*Preset: Quad9 \(quad9\)/), T);
    // The chosen group is shown, with Change; never a dropdown.
    expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveTextContent("Change");
    expect(within(form).queryByRole("combobox", { name: "Upstream group" })).toBeNull();
    // The chosen group's preset by title and id, linking to its entry on the Presets page.
    expect(within(form.querySelector("[data-slot=group-picker]") as HTMLElement).getByRole("link", { name: "Preset: Quad9 (quad9)" })).toHaveAttribute("href", "/upstreams?presets=group-quad9");
    await user.click(picker());
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    // Each group by name and id, how many upstreams of which kind, and its preset.
    await waitFor(() => expect(dialog.getByRole("button", { name: /^Many many 9 upstreams, encrypted · not taken: it has 9 upstreams; at most 8 are taken/ })).toBeDisabled(), T);
    expect(dialog.getByRole("button", { name: /^Home router home 1 upstream, plain DNS$/ })).toBeEnabled();
    const cloudflare = dialog.getByRole("button", { name: /^Cloudflare cloudflare 5 upstreams, encrypted/ });
    expect(within(cloudflare.closest("li") as HTMLElement).getByRole("link", { name: "Preset: Cloudflare (cloudflare)" })).toHaveAttribute("href", "/upstreams?presets=group-cloudflare");
    await user.click(cloudflare);
    expect(within(form).getByRole("list", { name: "Upstreams of Cloudflare" })).toHaveTextContent("Cloudflare DoH 1.1.1.1 · DNS over HTTPS · 1.1.1.1:443");
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ ...MANAGED, config: { servers: { group: "cloudflare" } } });
  });

  it("warns with the plain-DNS words when the group is plain, and the provider says it is unencrypted", async () => {
    core([], [{ ...STORED, config: { servers: { group: "home" } } }]);
    renderApp("/lookup-providers/q9/settings/connection");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    const warning = (await within(form).findByText("This group is plain DNS", undefined, T)).closest("[data-slot=attention]");
    expect(warning).toHaveTextContent(PLAIN);
    expect(within(form).getByRole("list", { name: "Upstreams of Home router" })).toHaveTextContent("Router · Plain DNS (UDP) · 192.168.1.1:53");
    expect(await screen.findByText("Unencrypted", undefined, T)).toBeInTheDocument();
  });

  it("makes a new group from the NextDNS group preset for a provider from the NextDNS preset, asking for the profile (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core([], [{ ...STORED, preset: { id: "nextdns", params: {} } }]);
    renderApp("/lookup-providers/q9/settings/connection");
    const form = await screen.findByRole("form", { name: "Edit lookup provider" }, T);
    await user.click(await within(form).findByRole("button", { name: "Upstream group" }, T));
    await user.click(within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T)).getByRole("button", { name: "New upstream group" }));
    const make = within(within(await screen.findByRole("dialog", { name: "New upstream group" }, T)).getByRole("form", { name: "New upstream group" }));
    expect(await make.findByRole("radio", { name: "NextDNS (nextdns)" }, T)).toBeChecked();
    // No members until the profile is typed: core cannot build them without it.
    await user.click(make.getByRole("button", { name: "Create and choose" }));
    expect(await make.findByText("NextDNS profile ID is needed.", undefined, T)).toBeInTheDocument();
    await user.type(make.getByLabelText(/^NextDNS profile ID/), "abc123");
    await waitFor(() => expect(make.getByLabelText(/^Name/)).toHaveValue("NextDNS abc123"), T);
    await user.click(make.getByRole("button", { name: "Create and choose" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(mutations(calls).find((c) => c.path === "/upstream-groups")!.body).toEqual({ id: "nextdns-abc123", name: "NextDNS abc123", preset: { id: "nextdns", params: { profile: "abc123" } } });
    await waitFor(() => expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveAccessibleDescription(/^NextDNS abc123 nextdns-abc123\s*4 upstreams, encrypted/), T);
    await user.click(within(form).getByRole("button", { name: "Save lookup provider" }));
    await waitFor(() => expect(mutations(calls).filter((c) => c.path === "/lookup-providers/q9")).toHaveLength(1), T);
    expect(mutations(calls).find((c) => c.path === "/lookup-providers/q9")!.body).toEqual({ ...MANAGED, preset: { id: "nextdns", params: {} }, config: { servers: { group: "nextdns-abc123" } } });
  });

  it("takes a plain group's warning from the module and leaves out a transport that doesn't apply (unit)", () => {
    const modules = W5["/lookup-modules"] as LookupModule[];
    const groups = [{ id: "home", upstreams: ["router"] }, { id: "enc", upstreams: ["cloudflare--doh-v4a"] }];
    const upstreams = [ROUTER, { id: "cloudflare--doh-v4a", protocol: "doh" }] as never[];
    const p = (config: Rec) => ({ id: "x", module: "dns", config });
    expect(providerWarnings(p({ transport: "udp", servers: [{ ip: "192.168.1.1" }] }), modules)).toEqual([PLAIN]);
    expect(providerWarnings(p({ transport: "udp", servers: { group: "enc" } }), modules, { groups, upstreams })).toEqual([]);
    expect(providerWarnings(p({ servers: { group: "home" } }), modules, { groups, upstreams })).toEqual([PLAIN]);
    // While the groups are not read, nothing is claimed.
    expect(providerWarnings(p({ servers: { group: "home" } }), modules)).toEqual([]);
  });
});
