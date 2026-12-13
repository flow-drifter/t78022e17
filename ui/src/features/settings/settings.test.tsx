// Settings: one draft across the tabs, a save that names stored keys, what happens when the
// settings changed elsewhere or core refuses, and the tabs' own rules.
import { describe, expect, it } from "vitest";
import { act, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StaleSettings, qk, useSaveSettings } from "@/api/queries";
import { applyEvent } from "@/api/events";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import fixtures from "@/test/fixtures/core.json";

const T = { timeout: 8000 };
type View = { settings: Record<string, Record<string, unknown>> & { default_profile?: string | null }; version: string } & Record<string, unknown>;
const VIEW = fixtures["/settings"] as unknown as View;
const withSettings = (patch: Record<string, unknown>) => ({ ...VIEW, settings: { ...VIEW.settings, ...patch } });

/**
 * A core that keeps what it is sent and checks a write's base as core does (A-50): every change
 * gives the settings a new version, and a write naming another `base_version` is refused with
 * `409 settings_changed`. `elsewhere` is another tab's or admin's change.
 */
function settingsCore() {
  let view = VIEW;
  let n = 0;
  let stored = VIEW.stored as string[];
  const put = (patch: Record<string, unknown>) => {
    const settings = { ...view.settings } as Record<string, unknown>;
    // Every key the patch names is stored, or with `null` no longer is (#249).
    const keys = Object.entries(patch).flatMap(([k, v]): [string, unknown][] => (v !== null && typeof v === "object" ? Object.entries(v).map(([f, x]): [string, unknown] => [`${k}.${f}`, x]) : [[k, v]]));
    for (const [k, v] of keys) stored = [...stored.filter((x) => x !== k && !x.startsWith(`${k}.`)), ...(v === null ? [] : [k])].sort();
    // A section's fields merge into it; `null` at a field, or at the cross-check for each of its fields, resets it (#71).
    const captured = VIEW.settings as Record<string, unknown>;
    const merged = (k: string, v: object) => ({ ...(settings[k] as object), ...Object.fromEntries(Object.entries(v).map(([f, x]) => [f, x === null ? (captured[k] as Record<string, unknown>)[f] : x])) });
    for (const [k, v] of Object.entries(patch)) settings[k] = v === null ? structuredClone(captured[k]) : typeof v === "object" && !Array.isArray(v) ? merged(k, v) : v;
    view = { ...view, settings: settings as View["settings"], stored, version: (++n).toString(16).padStart(16, "0") };
  };
  const routes: Route[] = [
    { method: "GET", path: "/settings", body: () => view, pure: true },
    {
      method: "PUT",
      path: "/settings",
      refuses: true,
      body: (c: Call) => {
        const base = c.query.get("base_version");
        if (base !== null && base !== view.version) {
          return reply(409, { error: { code: "settings_changed", message: `the settings changed since they were read (version ${base}, now ${view.version}); load them again and make the change on the current values. Nothing changed` } });
        }
        put(c.body as Record<string, unknown>);
        return view;
      },
    },
  ];
  return {
    routes,
    elsewhere: put,
    get view() {
      return view;
    },
  };
}
const puts = (calls: ReturnType<typeof mockApi>["calls"]) => mutations(calls).filter((c) => c.path === "/settings");

/**
 * Upstream groups beside the captured `cloudflare` (which every profile forwards through): an
 * independent DoT group, a group of plain DNS, and one with more upstreams than core's resolver
 * and the cross-check take (#11).
 */
const Q9_DOT = { id: "q9-dot", name: "Quad9 DoT", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", path: null, operator: "quad9", trust_store: null };
const ROUTER = { id: "router", name: "Router", protocol: "udp", ip: "192.168.1.1", port: 53, tls_host: null, path: null, operator: "lan", trust_store: null };
const MANY = Array.from({ length: 9 }, (_, i) => ({ ...Q9_DOT, id: `many-${i}`, name: `Many ${i}`, ip: `9.9.9.${20 + i}`, operator: "many" }));
const GROUPS = [
  { id: "quad9", name: "Quad9", strategy: "failover", optimistic: true, upstreams: ["q9-dot"] },
  { id: "home", name: "Home router", strategy: "failover", optimistic: true, upstreams: ["router"] },
  { id: "many", name: "Many", strategy: "fastest", optimistic: true, upstreams: MANY.map((u) => u.id) },
];
const NET: Route[] = [
  { method: "GET", path: "/upstream-groups", body: { items: [...(fixtures["/upstream-groups"] as { items: unknown[] }).items, ...GROUPS], next_cursor: null } },
  { method: "GET", path: "/upstreams", body: { items: [...(fixtures["/upstreams"] as { items: unknown[] }).items, Q9_DOT, ROUTER, ...MANY], next_cursor: null } },
];

/** Picks an upstream group in a group picker (`features/upstreams/group-picker.tsx`) by its label's start. */
async function pickGroup(user: ReturnType<typeof userEvent.setup>, picker: string, group: RegExp) {
  await user.click(screen.getByRole("button", { name: picker }));
  const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
  await user.click(dialog.getByRole("button", { name: group }));
}

async function retype(user: ReturnType<typeof userEvent.setup>, label: string, text: string) {
  const input = await screen.findByLabelText(label, undefined, T);
  await user.clear(input);
  await user.type(input, text);
}

/** The save bar's button; a change to how the page is reached is confirmed in a dialog first. */
async function save(user: ReturnType<typeof userEvent.setup>, confirm = false) {
  await user.click(screen.getByRole("button", { name: "Save settings" }));
  if (confirm) await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Save settings" }));
}

describe("the settings draft", () => {
  it("is one draft across the tabs: a tab says it holds changes, and one save sends every changed key", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=web");
    await retype(user, "Web port", "9443");
    await user.click(screen.getByRole("tab", { name: "Retention" }));
    await retype(user, "Charts", "5");
    expect(screen.getByRole("tab", { name: "Access · changed" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Retention · changed" })).toBeInTheDocument();
    // What is about to be saved, by tab, and what of it takes effect later.
    const impact = screen.getByText("Unsaved changes", { selector: "p" }).closest("[data-slot=impact]") as HTMLElement;
    expect(impact).toHaveTextContent("Access: Web port");
    expect(impact).toHaveTextContent("Retention: Charts");
    expect(impact).toHaveTextContent("Web port: takes effect when picket-core is restarted");
    // A tab without settings says the draft is elsewhere.
    await user.click(screen.getByRole("tab", { name: "Password" }));
    expect(await screen.findByText(/Unsaved changes to settings on Access, Retention/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Retention · changed" }));
    await save(user, true);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ web: { port: 9443 }, retention: { metrics: "5d" } });
  });

  it("asks before saving a change that can cut this browser off, and saves nothing when declined", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=web");
    await retype(user, "Web port", "9443");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent("You changed: Web port.");
    expect(dialog).toHaveTextContent("this browser can lose access");
    await user.click(within(dialog).getByRole("button", { name: "Keep editing" }));
    expect(puts(calls)).toHaveLength(0);
    expect(screen.getByLabelText("Web port")).toHaveValue(9443);
  });

  it("Reset removes the stored value: the key is sent as null", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=web");
    // The fixture's port differs from core's default: Set here, with what the default would be.
    const field = (await screen.findByLabelText("Web port", undefined, T)).closest("[data-slot=field]") as HTMLElement;
    expect(within(field).getByText("Set here")).toBeInTheDocument();
    expect(field).toHaveTextContent("Default would be 8443.");
    await user.click(within(field).getByRole("button", { name: "Reset Web port" }));
    expect(screen.getByLabelText("Web port")).toHaveValue(8443);
    expect(within(field).getByText("Default")).toBeInTheDocument();
    await save(user, true);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ web: { port: null } });
  });

  it("marks a setting core stores Set here even at its default, and its Reset sends null (#71)", async () => {
    const user = userEvent.setup();
    // The cross-check is stored per field: here `enabled`, explicitly false, which is its default.
    const stored = { ...VIEW, stored: ["crosscheck.enabled"] };
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: stored }, { method: "PUT", path: "/settings", body: VIEW }, ...NET]);
    renderApp("/settings?tab=dnssec");
    const field = (await screen.findByLabelText("Cross-check", undefined, T)).closest("[data-slot=field]") as HTMLElement;
    expect(within(field).getByText("Set here")).toBeInTheDocument();
    await user.click(within(field).getByRole("button", { name: /^Reset/ }));
    expect(within(field).getByText("Default")).toBeInTheDocument();
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ crosscheck: null });
  });

  it("resets one cross-check field alone, and keeps a field edited to its default set here (#71)", async () => {
    const user = userEvent.setup();
    const cc = { ...VIEW.settings.crosscheck, enabled: true, group: "quad9", max_per_minute: 120, negative: false };
    const view = { ...VIEW, settings: { ...VIEW.settings, crosscheck: cc }, stored: ["crosscheck.enabled", "crosscheck.group", "crosscheck.max_per_minute", "crosscheck.negative"] };
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: view }, { method: "PUT", path: "/settings", body: view }, ...NET]);
    renderApp("/settings?tab=dnssec");
    const field = (label: string) => screen.getByLabelText(label).closest("[data-slot=field]") as HTMLElement;
    await screen.findByLabelText("Cross-check lookup limit", undefined, T);
    await user.click(within(field("Cross-check lookup limit")).getByRole("button", { name: /^Reset/ }));
    expect(within(field("Cross-check lookup limit")).getByText("Default")).toBeInTheDocument();
    // The other field set here stays so; edited to what it inherits, it is still set here.
    const negative = "Check answers that say a name does not exist";
    await user.click(screen.getByLabelText(negative));
    expect(within(field(negative)).getByText("Set here")).toBeInTheDocument();
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ crosscheck: { max_per_minute: null, negative: true } });
  });

  it("sends the version the draft was edited from; when the settings moved, reads them again, keeps the draft and says what changed", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    const { calls } = mockApi(core.routes);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    // Someone else changes another setting. Core checks the settings as a whole: this save is refused.
    core.elsewhere({ feeds: { max_download_mib: 512 } });
    await save(user);
    const conflict = (await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).closest("[data-slot=form-conflict]") as HTMLElement;
    expect(puts(calls)).toHaveLength(1);
    expect(puts(calls)[0]!.query.get("base_version")).toBe(VIEW.version);
    expect(core.view.settings.retention!.metrics).toBe("3d");
    // What changed, what it holds now, and that the draft does not touch it. The draft is kept.
    const moved = document.querySelector("[data-slot=settings-moved]") as HTMLElement;
    expect(moved).toHaveTextContent("Changed elsewhere since you started editing");
    expect(moved).toHaveTextContent("Downloads and lookups: Largest feed download, now 512 MiB");
    expect(moved).toHaveTextContent("None of these is a setting you changed. Save mine over it sends only what you changed (Charts) and keeps these as they are now.");
    expect(screen.getByLabelText("Charts")).toHaveValue("5");
    await user.click(within(conflict).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(2), T);
    // Mine over it: only what this draft changed, without a base, so the other change stays.
    expect(puts(calls)[1]!.body).toEqual({ retention: { metrics: "5d" } });
    expect(puts(calls)[1]!.query.get("base_version")).toBeNull();
    expect(core.view.settings.feeds!.max_download_mib).toBe(512);
    await waitFor(() => expect(document.querySelector("[data-slot=settings-moved]")).toBeNull(), T);
    // The next save stands on the version core answered with.
    await retype(user, "Charts", "6");
    const before = core.view.version;
    // Now the very setting this draft changes was changed elsewhere.
    core.elsewhere({ retention: { metrics: "10d" } });
    await save(user);
    await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T);
    expect(puts(calls)).toHaveLength(3);
    expect(puts(calls)[2]!.query.get("base_version")).toBe(before);
    const clash = document.querySelector("[data-slot=settings-moved]") as HTMLElement;
    expect(clash).toHaveTextContent("Retention: Charts, now 10 d. You changed it too: saving yours replaces this value");
    expect(clash).toHaveTextContent("Save mine over it sends only what you changed (Charts): Charts gets your value.");
    expect(screen.getByLabelText("Charts")).toHaveValue("6");
    // Load the latest: the value core has now, and nothing more is sent.
    await user.click(screen.getByRole("button", { name: "Load the latest" }));
    await waitFor(() => expect(screen.getByLabelText("Charts")).toHaveValue("10"), T);
    expect(document.querySelector("[data-slot=settings-moved]")).toBeNull();
    expect(puts(calls)).toHaveLength(3);
    expect(core.view.settings.retention!.metrics).toBe("10d");
  });

  it("shows a pin or unpin made elsewhere at the same value, and saves over it only when told to (#249)", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    core.elsewhere({ crosscheck: { enabled: false } });
    const { calls } = mockApi([...core.routes, ...NET]);
    renderApp("/settings?tab=dnssec");
    const field = (await screen.findByLabelText("Cross-check", undefined, T)).closest("[data-slot=field]") as HTMLElement;
    await user.click(within(field).getByRole("button", { name: /^Reset/ }));
    // Another admin pins a field of it at its default: no value changes.
    core.elsewhere({ crosscheck: { max_per_minute: 60 } });
    await save(user);
    const conflict = (await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).closest("[data-slot=form-conflict]") as HTMLElement;
    expect(puts(calls)).toHaveLength(1);
    expect(core.view.stored).toContain("crosscheck.max_per_minute");
    const moved = () => document.querySelector("[data-slot=settings-moved]") as HTMLElement;
    expect(moved()).toHaveTextContent("Audits: Cross-check, the same values, but more of them are now set here and no longer follow the default. You changed it too: saving yours replaces this");
    expect(moved()).toHaveTextContent("Save mine over it sends only what you changed (Cross-check): Cross-check gets your value.");
    await user.click(within(conflict).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(puts(calls)).toHaveLength(2), T);
    expect(puts(calls)[1]!.body).toEqual({ crosscheck: null });
    expect(puts(calls)[1]!.query.get("base_version")).toBeNull();
    await waitFor(() => expect(moved()).toBeNull(), T);
    expect((core.view.stored as string[]).filter((k) => k.startsWith("crosscheck"))).toEqual([]);
  });

  it("says a pin was removed elsewhere as soon as the settings are read again, and Load the latest follows it (#249)", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    core.elsewhere({ retention: { query_logs: "3d" } });
    const { calls } = mockApi(core.routes);
    const { queryClient } = renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    core.elsewhere({ retention: { query_logs: null } });
    await act(() => queryClient.refetchQueries({ queryKey: qk.settings }));
    const conflict = (await screen.findByText("This was changed elsewhere while you were editing.", undefined, T)).closest("[data-slot=form-conflict]") as HTMLElement;
    const moved = document.querySelector("[data-slot=settings-moved]");
    expect(moved).toHaveTextContent("Retention: Query log, the same value, but no longer set here: it follows the default");
    expect(moved).toHaveTextContent("None of these is a setting you changed. Save mine over it sends only what you changed (Charts) and keeps these as they are now.");
    await user.click(within(conflict).getByRole("button", { name: "Load the latest" }));
    await waitFor(() => expect(document.querySelector("[data-slot=settings-moved]")).toBeNull(), T);
    expect(screen.getByLabelText("Charts")).toHaveValue("3");
    expect(puts(calls)).toHaveLength(0);
  });

  it("follows a change to a setting the form does not hold: the save goes again on the settings' new version, unasked", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    const { calls } = mockApi(core.routes);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    // The default profile is changed on Devices: no setting of this form moved.
    core.elsewhere({ default_profile: "kids" });
    const moved = core.view.version;
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(2), T);
    expect(puts(calls).map((c) => c.query.get("base_version"))).toEqual([VIEW.version, moved]);
    expect(puts(calls)[1]!.body).toEqual({ retention: { metrics: "5d" } });
    await waitFor(() => expect(core.view.settings.retention!.metrics).toBe("5d"), T);
    expect(core.view.settings.default_profile).toBe("kids");
    expect(screen.queryByText(/changed elsewhere/i)).toBeNull();
  });

  it("moves the draft's base forward when the settings are read again under it and none it holds moved; not when one did", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    const { calls } = mockApi(core.routes);
    const { queryClient } = renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    // An event reads the settings again while the draft is open (a session's start or end: the LAN CA view).
    core.elsewhere({ default_profile: "kids" });
    const moved = core.view.version;
    act(() => applyEvent(queryClient, { type: "lanca_served", data: {} }));
    await waitFor(() => expect(queryClient.getQueryData<View>(qk.settings)?.version).toBe(moved), T);
    await save(user);
    // One write, on the version read: nothing this form holds had moved.
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.query.get("base_version")).toBe(moved);
    await waitFor(() => expect(core.view.settings.retention!.metrics).toBe("5d"), T);
    // A setting the form holds moves and is read: the base stays, and the save is refused as changed elsewhere.
    await retype(user, "Charts", "6");
    core.elsewhere({ feeds: { max_download_mib: 512 } });
    act(() => applyEvent(queryClient, { type: "lanca_served", data: {} }));
    await waitFor(() => expect(queryClient.getQueryData<View>(qk.settings)?.settings.feeds?.max_download_mib).toBe(512), T);
    await save(user);
    expect(await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(core.view.settings.retention!.metrics).toBe("5d");
  });

  it("stops following after three moves of settings the form does not hold, and says the settings kept changing; nothing was saved", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    // Another tab changes the default profile again before each of this form's writes lands.
    let n = 0;
    const routes = core.routes.map((r) =>
      r.method === "PUT"
        ? {
            ...r,
            body: (c: Call) => {
              core.elsewhere({ default_profile: `p${++n}` });
              return (r.body as (c: Call) => unknown)(c);
            },
          }
        : r,
    );
    const { calls } = mockApi(routes);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    await save(user);
    expect(await screen.findByText(/The settings kept changing while this was saved \(3 times\), though none on this page did\. Nothing was saved; save again\./, undefined, T)).toBeInTheDocument();
    expect(puts(calls)).toHaveLength(3);
    expect(core.view.settings.retention!.metrics).not.toBe("5d");
    // Nothing is listed as changed elsewhere: nothing this page holds moved.
    expect(screen.queryByText(/changed elsewhere/i)).toBeNull();
  });

  it("says so when core refuses for changed settings and they cannot be read again; the draft stays", async () => {
    const user = userEvent.setup();
    const core = settingsCore();
    let fail = false;
    mockApi([{ method: "GET", path: "/settings", refuses: true, body: () => (fail ? reply(500, { error: { code: "internal", message: "store unavailable" } }) : core.view) }, core.routes[1]!]);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    core.elsewhere({ feeds: { max_download_mib: 512 } });
    fail = true;
    await save(user);
    await screen.findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T);
    expect(document.querySelector("[data-slot=settings-moved]")).toHaveTextContent("they could not be read again to show what changed. Your changes are still in the form.");
    expect(screen.getByLabelText("Charts")).toHaveValue("5");
  });

  it("keeps the draft when a later read of the settings fails", async () => {
    const user = userEvent.setup();
    let fail = false;
    mockApi([{ method: "GET", path: "/settings", refuses: true, body: () => (fail ? reply(500, { error: { code: "internal", message: "store unavailable" } }) : VIEW) }]);
    const { queryClient } = renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    fail = true;
    await queryClient.refetchQueries({ queryKey: ["settings"] }).catch(() => undefined);
    expect(await screen.findByText(/store unavailable/, undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("Charts")).toHaveValue("5");
  });

  it("shows core's refusal at the setting it names, and its link opens the setting's tab", async () => {
    const user = userEvent.setup();
    const refusal = { error: { code: "validation", message: "invalid settings", issues: [{ severity: "error", entity: "settings", id: "retention.metrics", field: null, code: "bad_setting", message: "a retention window must be between 1h and 366d" }] } };
    mockApi([{ method: "PUT", path: "/settings", refuses: true, body: () => reply(422, refusal) }]);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    await save(user);
    const summary = (await screen.findByText("1 problem keeps this from being saved", undefined, T)).closest("[data-slot=error-summary]") as HTMLElement;
    expect(summary).toHaveTextContent("Charts: a retention window must be between 1h and 366d");
    expect(screen.getByRole("tab", { name: "Retention · 1 problem" })).toBeInTheDocument();
    expect(screen.getByLabelText("Charts")).toHaveAccessibleDescription(/must be between 1h and 366d/);
    await user.click(screen.getByRole("tab", { name: "Alerts" }));
    await user.click(within(await screen.findByText("1 problem keeps this from being saved", undefined, T).then((el) => el.closest("[data-slot=error-summary]") as HTMLElement)).getByRole("link", { name: "Charts" }));
    await waitFor(() => expect(screen.getByLabelText("Charts")).toHaveFocus(), T);
  });

  it("queues settings saves: the second, decided on the same version, is refused by core once the first landed, with the settings as they are now", async () => {
    const core = settingsCore();
    const { calls } = mockApi(core.routes);
    const qc = new QueryClient();
    const { result } = renderHook(() => useSaveSettings(), { wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> });
    const first = result.current.mutateAsync({ patch: { retention: { metrics: "6h" } }, baseVersion: VIEW.version });
    const second = result.current.mutateAsync({ patch: { retention: { metrics: "12h" } }, baseVersion: VIEW.version });
    // Core's answer is the settings after the write: shown without another read.
    expect((await first)?.settings.retention?.metrics).toBe("6h");
    const stale = await second.then(
      () => null,
      (e: unknown) => e,
    );
    expect(stale).toBeInstanceOf(StaleSettings);
    expect((stale as StaleSettings).current?.settings.retention?.metrics).toBe("6h");
    expect((stale as StaleSettings).refusal.code).toBe("settings_changed");
    expect(puts(calls)).toHaveLength(2);
    expect(core.view.settings.retention!.metrics).toBe("6h");
    expect(qc.getQueryData<typeof VIEW>(["settings"])?.version).toBe(core.view.version);
  });

  it("checks a value before sending it, in words", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=feeds");
    await retype(user, "Largest feed download", "0");
    await save(user);
    expect(await screen.findByText("Enter a whole number from 1 to 4,096.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(puts(calls)).toHaveLength(0);
    // A wrong value in a setting that can cut the browser off is said at once, not after the confirmation.
    await user.click(screen.getByRole("tab", { name: /^Access/ }));
    await retype(user, "Web port", "70000");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("Enter a port from 1 to 65535.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(puts(calls)).toHaveLength(0);
  });
});

describe("a problem in a setting the page does not show now", () => {
  it("is said with why it is not shown, and the switch that shows it says to turn it on", async () => {
    const user = userEvent.setup();
    // The audit is off, and a value of it is one core refuses: its field is not on the page.
    const refusal = { error: { code: "validation", message: "invalid settings", issues: [{ severity: "error", entity: "settings", id: "dnssec.max_per_minute", field: null, code: "bad_setting", message: "must be between 1 and 100000" }] } };
    mockApi([
      { method: "GET", path: "/settings", body: withSettings({ dnssec: { ...VIEW.settings.dnssec, audit: { enabled: false } } }) },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(422, refusal) },
    ]);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    await save(user);
    const summary = (await screen.findByText("1 problem keeps this from being saved", undefined, T)).closest("[data-slot=error-summary]") as HTMLElement;
    const item = summary.querySelector("[data-slot=unshown-problem]") as HTMLElement;
    expect(item).toHaveTextContent("Audit lookup limit (under Audits, shown while the DNSSEC audit is on): must be between 1 and 100000");
    // Nothing to bring into view: not a link.
    expect(within(summary).queryByRole("link")).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Audits · 1 problem" }));
    expect(await screen.findByText(/A value of the audit keeps the settings from being saved \(Audit lookup limit\)\. It is shown while the audit is on: turn it on to see and correct it/, undefined, T)).toBeInTheDocument();
    await user.click(screen.getByLabelText("DNSSEC audit"));
    expect(screen.getByLabelText("Audit lookup limit")).toHaveAccessibleDescription(/must be between 1 and 100000/);
  });

  it("says at the cross-check's switch that its values are shown while it is on", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }, ...NET]);
    renderApp("/settings?tab=dnssec");
    await user.click(await screen.findByLabelText("Cross-check", undefined, T));
    await pickGroup(user, "Upstream group that answers the cross-check", /^Quad9/);
    await retype(user, "Cross-check lookup limit", "0");
    // Off again, with a value core would refuse left behind.
    await user.click(screen.getByLabelText("Cross-check"));
    expect(screen.queryByLabelText("Cross-check lookup limit")).toBeNull();
    await save(user);
    expect(await screen.findByText(/The lookup limit must be from 1 to 100,000 per minute/, { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(document.querySelector("[data-slot=hidden-problem]")).toHaveTextContent("The values this is about are shown while the cross-check is on: turn it on to see and correct them");
    expect(puts(calls)).toHaveLength(0);
  });
});

describe("the tabs", () => {
  it("each tab names the panel it controls only while that panel is on the page", async () => {
    mockApi();
    renderApp("/settings?tab=retention");
    const open = await screen.findByRole("tab", { name: "Retention" }, T);
    expect(open).toHaveAttribute("aria-selected", "true");
    expect(document.getElementById(open.getAttribute("aria-controls")!)).toBe(screen.getByRole("tabpanel"));
    for (const tab of screen.getAllByRole("tab").filter((t) => t !== open)) expect(tab).not.toHaveAttribute("aria-controls");
  });

  it("reads this browser's session again after a save: the sign-in limits are settings", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=retention");
    await retype(user, "Charts", "5");
    await waitFor(() => expect(calls.some((c) => c.path === "/session")).toBe(true), T);
    const before = calls.filter((c) => c.method === "GET" && c.path === "/session").length;
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    await waitFor(() => expect(calls.filter((c) => c.method === "GET" && c.path === "/session").length).toBeGreaterThan(before), T);
  });

  it("Access has no control for the LAN CA's zones: a change there would be a new root, made on the LAN CA page", async () => {
    mockApi();
    renderApp("/settings?tab=web");
    const panel = await screen.findByRole("tabpanel", { name: "Access" }, T);
    await within(panel).findByLabelText("Names of this server", undefined, T);
    expect(within(panel).queryByLabelText(/zones/i)).toBeNull();
    expect(within(panel).getByRole("link", { name: "LAN CA" })).toHaveAttribute("href", "/lan-ca");
  });

  it("can bind only the edge API without changing other audiences", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=web");
    await user.type(await screen.findByLabelText("Edge API bind address", undefined, T), "2001:db8::2");
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ edge_api: { bind: "2001:db8::2" } });
  });

  it("Access edits the extra addresses of this server, and sends the list whole", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }]);
    renderApp("/settings?tab=web");
    await user.type(await screen.findByLabelText("Extra addresses of this server", undefined, T), "192.168.42.5{Enter}");
    await save(user, true);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ web: { addresses: [...((VIEW.settings.web!.addresses as string[] | undefined) ?? []), "192.168.42.5"] } });
  });

  it("shows the certificate files only for a certificate from files, and warns when encryption is off", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/settings?tab=web");
    const tls = await screen.findByLabelText("HTTPS certificate", undefined, T);
    expect(screen.queryByLabelText("Certificate file")).toBeNull();
    await user.click(tls);
    await user.click(await screen.findByRole("option", { name: "Certificate from files" }));
    expect(screen.getByLabelText("Certificate file")).toBeInTheDocument();
    expect(screen.getByLabelText("Private key file")).toBeInTheDocument();
    await user.click(tls);
    await user.click(await screen.findByRole("option", { name: "No encryption (HTTP)" }));
    expect(screen.queryByLabelText("Certificate file")).toBeNull();
    expect(screen.getByText("Without encryption, anyone on the network path can read the admin password")).toBeInTheDocument();
  });

  it("Alerts offers a delay before alerting for the kinds core states one for, and Reset sends the map without the kind", async () => {
    const user = userEvent.setup();
    let delays: unknown = { edge_offline: "10m", core_disk_low: "5m" };
    const view = () => withSettings({ alerts: { ...VIEW.settings.alerts, delays } });
    const { calls } = mockApi([
      { method: "GET", path: "/settings", body: view, pure: true },
      { method: "PUT", path: "/settings", body: (c: Call) => ((delays = (c.body as { alerts: { delays: unknown } }).alerts.delays), view()) },
    ]);
    renderApp("/settings?tab=alerts");
    const offline = (await screen.findByLabelText("An edge is offline", undefined, T)).closest("[data-slot=field]") as HTMLElement;
    expect(screen.getByLabelText("An edge is offline")).toHaveValue("10");
    expect(within(offline).getByText("Set here")).toBeInTheDocument();
    expect(offline).toHaveTextContent("The alert opens once the condition has held for 10 min");
    // A kind at its default says so; no kind of temporary allow is offered (an allow is history).
    const feed = screen.getByLabelText("A feed cannot be downloaded").closest("[data-slot=field]") as HTMLElement;
    expect(within(feed).getByText("Default")).toBeInTheDocument();
    expect(screen.queryByLabelText(/allow/i)).toBeNull();
    // A row whose number was cleared says so by the row's name, and nothing is sent.
    await user.clear(screen.getByLabelText("A feed cannot be downloaded"));
    await save(user);
    expect(await screen.findByText('"A feed cannot be downloaded" has no time: enter one, or Reset it to its default.', { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(puts(calls)).toHaveLength(0);
    await user.click(within(feed).getByRole("button", { name: "Reset A feed cannot be downloaded" }));
    // A delay stored for a kind the page cannot say honours one: shown, with Remove.
    const others = document.querySelector("[data-slot=other-delays]") as HTMLElement;
    expect(others).toHaveTextContent("core_disk_low");
    await user.click(within(offline).getByRole("button", { name: "Reset An edge is offline" }));
    expect(screen.getByLabelText("An edge is offline")).toHaveValue("5");
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ alerts: { delays: { core_disk_low: "5m" } } });
    await user.click(within(others).getByRole("button", { name: "Remove the delay for core_disk_low" }));
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(2), T);
    expect(puts(calls)[1]!.body).toEqual({ alerts: { delays: {} } });
  });

  it("Audits shows the cross-check's details only while it is on, and sends the cross-check whole with its upstream group (#11)", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }, ...NET]);
    renderApp("/settings?tab=dnssec");
    const on = await screen.findByLabelText("Cross-check", undefined, T);
    expect(screen.queryByRole("button", { name: "Upstream group that answers the cross-check" })).toBeNull();
    await user.click(on);
    expect(screen.getByText("The cross-check's upstreams see every name it checks")).toBeInTheDocument();
    // The independence rule, in words: core refuses a group that breaks it.
    expect(screen.getByText(/must be independent of the upstreams that forward your devices' queries/)).toBeInTheDocument();
    await save(user);
    expect(await screen.findByText("The cross-check needs an upstream group.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(puts(calls)).toHaveLength(0);
    // Plain DNS and more than 8 upstreams are listed, not offered.
    // The summary's link for the cross-check lands on its group while it is on.
    expect(within(document.querySelector("[data-slot=error-summary]") as HTMLElement).getByRole("link", { name: /Cross-check/ })).toHaveAttribute("href", `#${screen.getByRole("button", { name: "Upstream group that answers the cross-check" }).id}`);
    await user.click(screen.getByRole("button", { name: "Upstream group that answers the cross-check" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(dialog.getByRole("button", { name: /^Home router home 1 upstream, plain DNS · not taken: it holds plain DNS upstreams/ })).toBeDisabled();
    expect(dialog.getByRole("button", { name: /^Many many 9 upstreams, encrypted · not taken: it has 9 upstreams; at most 8/ })).toBeDisabled();
    // Searched by an upstream's address, too.
    await user.type(dialog.getByLabelText("Search upstream groups"), "9.9.9.9");
    expect(dialog.queryByRole("button", { name: /^Home router/ })).toBeNull();
    await user.click(dialog.getByRole("button", { name: /^Quad9/ }));
    // Its upstreams, with who runs each, and where to open it.
    expect(screen.getByRole("list", { name: "Upstreams of Quad9" })).toHaveTextContent("Quad9 DoT · DNS over TLS · 9.9.9.9:853 · dns.quad9.net · run by quad9");
    expect(screen.getByRole("link", { name: "Open the group Quad9" })).toHaveAttribute("href", "/upstream-groups/quad9");
    expect(screen.queryByText("Core refuses this group for the cross-check")).toBeNull();
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    // #71: the cross-check's fields are stored one by one; the ones that changed are sent.
    expect(puts(calls)[0]!.body).toEqual({ crosscheck: { enabled: true, group: "quad9" } });
  });

  it("Audits names the DNSSEC audit's upstream group: Cloudflare's by default, any encrypted group, with no listener or source addresses (#72)", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }, ...NET]);
    renderApp("/settings?tab=dnssec");
    expect(await screen.findByRole("list", { name: "Upstreams of Cloudflare" }, T)).toBeInTheDocument();
    expect(screen.getByText("The audit's upstreams see every name it checks")).toBeInTheDocument();
    expect(screen.queryByText(/Listener used for audit lookups|Addresses core's lookups come from/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Use the default" })).toBeNull();
    // No independence rule: the group that forwards queries is offered too; plain DNS is not.
    await user.click(screen.getByRole("button", { name: "Upstream group that answers the audit" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(dialog.getByRole("button", { name: /^Home router home 1 upstream, plain DNS · not taken: it holds plain DNS upstreams/ })).toBeDisabled();
    await user.click(dialog.getByRole("button", { name: /^Quad9/ }));
    expect(screen.getByRole("button", { name: "Use the default" })).toBeInTheDocument();
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ dnssec: { group: "quad9" } });
  });

  it("says a cross-check group whose upstreams forward queries, or share their operator, is refused (#11)", async () => {
    const user = userEvent.setup();
    mockApi(NET);
    renderApp("/settings?tab=dnssec");
    await user.click(await screen.findByLabelText("Cross-check", undefined, T));
    // The captured profiles forward through cloudflare: its own upstreams can't check its answers.
    await pickGroup(user, "Upstream group that answers the cross-check", /^Cloudflare/);
    const refused = await screen.findByText("Core refuses this group for the cross-check", undefined, T);
    expect(refused.closest("[data-slot=attention]")).toHaveTextContent("Cloudflare DoH 1.1.1.1 also forwards your devices' queries (group cloudflare)");
  });

  it("Edges shows the default profile read-only, with where it is changed", async () => {
    mockApi();
    renderApp("/settings?tab=edges");
    const group = await screen.findByRole("group", { name: "Default profile" }, T);
    expect(group).toHaveTextContent("default");
    expect(within(group).getByRole("link", { name: "Change under Devices" })).toHaveAttribute("href", "/devices?tab=clients");
  });

  it("shows core's resolver as a shared upstream group with its upstreams, and offers only encrypted groups of up to 8 (#11)", async () => {
    mockApi([{ method: "GET", path: "/settings", body: withSettings({ resolver: { group: "quad9" } }) }, ...NET]);
    renderApp("/settings?tab=feeds");
    const choice = await screen.findByLabelText("Resolver for Picket's own lookups", undefined, T);
    expect(choice).toHaveTextContent("A shared upstream group");
    expect(await screen.findByRole("list", { name: "Upstreams of Quad9" }, T)).toHaveTextContent("Quad9 DoT · DNS over TLS · 9.9.9.9:853");
    expect(screen.getByRole("link", { name: "Open the group Quad9" })).toHaveAttribute("href", "/upstream-groups/quad9");
    expect(screen.getByRole("button", { name: "Upstream group core asks" })).toHaveAccessibleDescription(/^Quad9 quad9\s*1 upstream, encrypted/);
    // No endpoint is typed here any more: the group holds it.
    expect(screen.queryByLabelText("IP address")).toBeNull();
    expect(screen.queryByLabelText("Certificate authorities")).toBeNull();
  });

  it("sends core's resolver as a group reference, after asking for the group (#11)", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "PUT", path: "/settings", body: VIEW }, ...NET]);
    renderApp("/settings?tab=feeds");
    await user.click(await screen.findByLabelText("Resolver for Picket's own lookups", undefined, T));
    await user.click(await screen.findByRole("option", { name: "A shared upstream group" }, T));
    await save(user);
    expect(await screen.findByText("Choose the upstream group core asks, or use the host's resolver.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Upstream group core asks" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(dialog.getByRole("button", { name: /^Home router.*not taken: it holds plain DNS upstreams/ })).toBeDisabled();
    await user.click(dialog.getByRole("button", { name: /^Quad9/ }));
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ resolver: { group: "quad9" } });
  });

  it("makes a new group from the picker but does not choose one this use refuses, and says why (CodeRabbit)", async () => {
    const user = userEvent.setup();
    let groups = [...(fixtures["/upstream-groups"] as { items: Record<string, unknown>[] }).items, ...GROUPS];
    const { calls } = mockApi([
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      {
        method: "POST",
        path: "/upstream-groups",
        status: 201,
        body: (c: Call) => {
          groups = [...groups, c.body as Record<string, unknown>];
          return { id: (c.body as { id: string }).id, entity: c.body, warnings: [] };
        },
      },
      NET[1]!,
    ]);
    renderApp("/settings?tab=feeds");
    await user.click(await screen.findByLabelText("Resolver for Picket's own lookups", undefined, T));
    await user.click(await screen.findByRole("option", { name: "A shared upstream group" }, T));
    await user.click(screen.getByRole("button", { name: "Upstream group core asks" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T)).getByRole("button", { name: "New upstream group" }));
    const form = within(await screen.findByRole("dialog", { name: "New upstream group" }, T)).getByRole("form", { name: "New upstream group" });
    await user.type(within(form).getByLabelText(/^Name/), "LAN router");
    await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
    await user.click(await screen.findByRole("option", { name: /^Router/ }, T));
    // Of the admin's own upstreams: "Start empty" is where a new group starts without a suggested preset.
    expect(within(form).getByRole("radio", { name: "Start empty" })).toBeChecked();
    await user.click(within(form).getByRole("button", { name: "Create and choose" }));
    // Made, but core's resolver takes no plain group: back in the list, not chosen, with why.
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(await dialog.findByText(/The group LAN router was made, but it is not taken here: it holds plain DNS upstreams/, undefined, T)).toBeInTheDocument();
    expect(mutations(calls).filter((c) => c.path === "/upstream-groups")).toHaveLength(1);
    await waitFor(() => expect(dialog.getByRole("button", { name: /^LAN router/ })).toBeDisabled(), T);
    await user.keyboard("{Escape}");
    expect(screen.getByRole("button", { name: "Upstream group core asks" })).toHaveTextContent("Choose an upstream group…");
  });

  it("offers no group until the upstreams are read, and says when they could not be, with Retry (CodeRabbit)", async () => {
    const user = userEvent.setup();
    let failing = true;
    mockApi([
      NET[0]!,
      { method: "GET", path: "/upstreams", refuses: true, body: () => (failing ? reply(503, { error: { code: "busy", message: "core is busy" } }) : NET[1]!.body) },
    ]);
    renderApp("/settings?tab=feeds");
    await user.click(await screen.findByLabelText("Resolver for Picket's own lookups", undefined, T));
    await user.click(await screen.findByRole("option", { name: "A shared upstream group" }, T));
    await user.click(screen.getByRole("button", { name: "Upstream group core asks" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    // Not even the plain group is offered while whether a group is taken is not known.
    await waitFor(() => expect(dialog.getByRole("button", { name: /^Home router/ })).toBeDisabled(), T);
    expect(dialog.getByRole("button", { name: /^Quad9/ })).toBeDisabled();
    expect(await dialog.findByText(/core is busy/, undefined, T)).toBeInTheDocument();
    failing = false;
    await user.click(dialog.getByRole("button", { name: /Retry/ }));
    await waitFor(() => expect(dialog.getByRole("button", { name: /^Quad9/ })).toBeEnabled(), T);
    expect(dialog.getByRole("button", { name: /^Home router/ })).toBeDisabled();
  });

  it("makes a new upstream group from the picker without leaving the page, and chooses it (#11)", async () => {
    const user = userEvent.setup();
    let groups = [...(fixtures["/upstream-groups"] as { items: Record<string, unknown>[] }).items, ...GROUPS];
    const { calls } = mockApi([
      { method: "PUT", path: "/settings", body: VIEW },
      { method: "GET", path: "/upstream-groups", pure: true, body: () => ({ items: groups, next_cursor: null }) },
      {
        method: "POST",
        path: "/upstream-groups",
        status: 201,
        body: (c: Call) => {
          groups = [...groups, c.body as Record<string, unknown>];
          return { id: (c.body as { id: string }).id, entity: c.body, warnings: [] };
        },
      },
      NET[1]!,
    ]);
    renderApp("/settings?tab=feeds");
    await user.click(await screen.findByLabelText("Resolver for Picket's own lookups", undefined, T));
    await user.click(await screen.findByRole("option", { name: "A shared upstream group" }, T));
    await user.click(screen.getByRole("button", { name: "Upstream group core asks" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T)).getByRole("button", { name: "New upstream group" }));
    const dialog = await screen.findByRole("dialog", { name: "New upstream group" }, T);
    const form = within(dialog).getByRole("form", { name: "New upstream group" });
    await user.type(within(form).getByLabelText(/^Name/), "Quad9 again");
    await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
    await user.click(await screen.findByRole("option", { name: /^Quad9 DoT/ }, T));
    await user.click(within(form).getByRole("button", { name: "Create and choose" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    // The stored form: no preset, its own upstreams.
    expect(mutations(calls).find((c) => c.path === "/upstream-groups")!.body).toEqual({ id: "quad9-again", name: "Quad9 again", preset: null, upstreams: ["q9-dot"] });
    // Chosen, still on Settings, with the draft as it was.
    await waitFor(() => expect(screen.getByRole("button", { name: "Upstream group core asks" })).toHaveAccessibleDescription(/^Quad9 again quad9-again\s*1 upstream, encrypted/), T);
    await save(user);
    await waitFor(() => expect(puts(calls)).toHaveLength(1), T);
    expect(puts(calls)[0]!.body).toEqual({ resolver: { group: "quad9-again" } });
  });

  it("leads the old page's tabs on to where they are now", async () => {
    mockApi();
    const { router } = renderApp("/settings?tab=secrets");
    await waitFor(() => expect(router.state.location.pathname).toBe("/secrets"), T);
    await router.navigate({ to: "/settings", search: { tab: "changes" } });
    await waitFor(() => expect(router.state.location.pathname).toBe("/history"), T);
    await router.navigate({ to: "/settings", search: { tab: "resolver" } });
    expect(await screen.findByRole("tabpanel", { name: "Downloads and lookups" }, T)).toBeInTheDocument();
    await router.navigate({ to: "/settings", search: { tab: "crosscheck" } });
    expect(await screen.findByRole("tabpanel", { name: "Audits" }, T)).toBeInTheDocument();
  });

  it("ignores Object.prototype keys in the tab query parameter", async () => {
    mockApi();
    for (const key of ["constructor", "toString", "__proto__"]) {
      const { router, unmount } = renderApp(`/settings?tab=${key}`);
      expect(await screen.findByRole("tabpanel", { name: "Identity" }, T)).toBeInTheDocument();
      expect(router.state.location.pathname).toBe("/settings");
      unmount();
    }
  });
});
