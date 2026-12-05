// Upstreams (DESIGN §11 area 4): upstream groups with their upstreams in place, single upstreams
// and forward zones on one page, each saying what uses it; object pages with forms that only show
// what applies to the protocol; deletes that say what still uses the object instead of asking and
// then failing. Against core's captured answers, with a little state of its own.
import { afterEach, describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { crosscheckConflicts, encryptedGroupProblem, forwardingUpstreams, groupTransport, groupUsers, listenerUsers, lookupGroupProblem, upstreamUsers, zoneUsers } from "@/features/network/references";
import { isIpAddress, isUnspecified, joinBind, nameInZones, parsePort, splitBind } from "@/features/network/addresses";
import type { EdgeView, ListenerDef, ProfileDef, UpstreamDef } from "@/api/types";

const T = { timeout: 8000 };
afterEach(() => clearFollows());

type Rec = Record<string, unknown>;
const fx = fixtures as unknown as Record<string, { items: Rec[] }>;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const mutations = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

const LOCAL = { id: "router", name: "Router", protocol: "udp", ip: "192.168.1.1", port: 53, tls_host: null, path: null, operator: "lan", trust_store: null };
const ZONE = { id: "lan", zone: "lan.example", group: "cloudflare", fallback: "none" };

/** Core with the captured upstreams plus `router` (in no group) and a forward zone no profile lists. */
function core(extra: Route[] = []) {
  let upstreams: Rec[] = [...fx["/upstreams"]!.items, LOCAL];
  let groups: Rec[] = [...fx["/upstream-groups"]!.items];
  let zones: Rec[] = [ZONE];
  const crud = (base: string, get: () => Rec[], set: (next: Rec[]) => void): Route[] => [
    { method: "GET", path: base, pure: true, body: () => page(get()) },
    { method: "GET", path: new RegExp(`^${base}/[^/]+$`), body: (c: Call) => get().find((x) => x.id === c.path.split("/")[2]) },
    {
      method: "PUT",
      path: new RegExp(`^${base}/[^/]+$`),
      body: (c: Call) => {
        set(get().map((x) => (x.id === c.path.split("/")[2] ? (c.body as Rec) : x)));
        return { id: c.path.split("/")[2], entity: c.body, warnings: [] };
      },
    },
    {
      method: "POST",
      path: base,
      body: (c: Call) => {
        set([...get(), c.body as Rec]);
        return { id: (c.body as Rec).id, entity: c.body, warnings: [] };
      },
    },
    {
      method: "DELETE",
      path: new RegExp(`^${base}/[^/]+$`),
      body: (c: Call) => {
        set(get().filter((x) => x.id !== c.path.split("/")[2]));
        return { id: c.path.split("/")[2], entity: null, warnings: [] };
      },
    },
  ];
  const api = mockApi([
    ...extra,
    ...crud("/upstreams", () => upstreams, (n) => (upstreams = n)),
    ...crud("/upstream-groups", () => groups, (n) => (groups = n)),
    ...crud("/forward-zones", () => zones, (n) => (zones = n)),
  ]);
  const change = (list: Rec[], id: string, to: Rec) => list.map((x) => (x.id === id ? { ...x, ...to } : x));
  return {
    ...api,
    /** Changes an object behind the page's back, as another admin's save would. */
    elsewhere: (kind: "upstreams" | "upstream-groups" | "forward-zones", id: string, to: Rec) => {
      if (kind === "upstreams") upstreams = change(upstreams, id, to);
      else if (kind === "upstream-groups") groups = change(groups, id, to);
      else zones = change(zones, id, to);
    },
  };
}

describe("the Upstreams page", () => {
  it("leads with the groups, their upstreams in place, and says what uses each object", async () => {
    core();
    renderApp("/upstreams");
    const groups = await screen.findByRole("table", { name: "Upstream groups" }, T);
    const row = within(groups).getByRole("link", { name: "Cloudflare" }).closest("tr") as HTMLElement;
    // The members are there without opening the group, each a link to its upstream.
    expect(within(row).getByRole("link", { name: "Cloudflare DoT 1.1.1.1" })).toHaveAttribute("href", "/upstreams/cf-dot-1");
    expect(within(row).getByText(/Encrypted · picks: Fastest/)).toBeInTheDocument();
    await waitFor(() => expect(within(row).getByRole("link", { name: "Default" })).toHaveAttribute("href", "/profiles/default"), T);
    const upstreams = screen.getByRole("table", { name: "Upstreams" });
    const router = within(upstreams).getByRole("link", { name: "Router" }).closest("tr") as HTMLElement;
    expect(within(router).getByText("In no group: not asked")).toBeInTheDocument();
    const zones = screen.getByRole("table", { name: "Forward zones" });
    // A zone no profile lists has no effect: that is its state, not a blank.
    expect(within(zones).getByText("No profile lists it: it routes nothing")).toBeInTheDocument();
    // Three create actions, each named for what it creates.
    for (const name of ["New upstream group", "New upstream", "New forward zone"]) expect(screen.getByRole("link", { name })).toBeInTheDocument();
    expect(screen.getByText(/Core's own lookups .* use the system resolver of core's host/)).toBeInTheDocument();
  });

  it("the old tab addresses and the bare collections land on the one page", async () => {
    core();
    const { router, unmount } = renderApp("/upstreams?tab=groups");
    await screen.findByRole("table", { name: "Upstream groups" }, T);
    expect(router.state.location.pathname).toBe("/upstreams");
    unmount();
    const again = renderApp("/forward-zones");
    await screen.findByRole("table", { name: "Forward zones" }, T);
    expect(again.router.state.location.pathname).toBe("/upstreams");
  });
});

describe("an upstream", () => {
  it("shows only what applies to its protocol, and sends none of what does not", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams/cf-doh");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    expect(within(form).getByLabelText("TLS name")).toHaveValue("cloudflare-dns.com");
    expect(within(form).getByLabelText("DNS-over-HTTPS path")).toHaveValue("/dns-query");
    // DNS over TLS has no path; the port follows the protocol while it was the protocol's own.
    await user.click(within(form).getByRole("radio", { name: "DNS over TLS" }));
    expect(within(form).queryByLabelText("DNS-over-HTTPS path")).toBeNull();
    expect(within(form).getByLabelText("Port")).toHaveValue("853");
    // Plain DNS has no TLS name either, and says where it may point.
    await user.click(within(form).getByRole("radio", { name: "Plain DNS (UDP)" }));
    expect(within(form).queryByLabelText("TLS name")).toBeNull();
    expect(within(form).getByLabelText("Port")).toHaveValue("53");
    expect(within(form).getByText(/core accepts a plain upstream only on a private or loopback address/)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText("IP address"));
    await user.type(within(form).getByLabelText("IP address"), "192.168.1.9");
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/upstreams/cf-doh", body: { id: "cf-doh", protocol: "udp", ip: "192.168.1.9", port: 53, tls_host: null, path: null, operator: "cloudflare" } });
    // The change is followed to the edges on the object's own page.
    expect(await screen.findByRole("region", { name: "This upstream's way to the edges" }, T)).toBeInTheDocument();
  });

  it("names its problems by field before sending anything", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/upstream");
    const form = await screen.findByRole("form", { name: "New upstream" }, T);
    await user.type(within(form).getByLabelText("Name"), "Quad9 TLS");
    // The id follows the name until it is typed.
    expect(within(form).getByLabelText("Id")).toHaveValue("quad9-tls");
    await user.type(within(form).getByLabelText("IP address"), "dns.quad9.net");
    await user.click(within(form).getByRole("button", { name: "Create upstream" }));
    expect(await screen.findByText(/3 problems keep this from being saved/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/An upstream is never looked up by name\./, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(screen.getByText(/need the name on the upstream's certificate/, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(screen.getByText(/Say who runs this resolver/, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(within(form).getByLabelText("IP address"));
    await user.type(within(form).getByLabelText("IP address"), "9.9.9.9");
    await user.type(within(form).getByLabelText("TLS name"), "dns.quad9.net");
    await user.type(within(form).getByLabelText("Operator"), "quad9");
    await user.click(within(form).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/upstreams", body: { id: "quad9-tls", name: "Quad9 TLS", protocol: "dot", ip: "9.9.9.9", port: 853, tls_host: "dns.quad9.net", operator: "quad9", path: null, trust_store: null } });
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Upstream Quad9 TLS"), T);
  });

  it("a half-typed port is a draft: leaving asks, Keep editing keeps it, Discard leaves; a clean form leaves at once", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/upstreams/cf-doh");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    const port = within(form).getByLabelText("Port");
    await user.clear(port);
    await user.type(port, "44x");
    const crumb = () => within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Upstreams" });
    await user.click(crumb());
    const ask = await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(within(screen.getByRole("form", { name: "Edit upstream" })).getByLabelText("Port")).toHaveValue("44x");
    await user.click(crumb());
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstreams"), T);
    // Clean: no question.
    await user.click(within(await screen.findByRole("table", { name: "Upstreams" }, T)).getByRole("link", { name: "Cloudflare DoH 1.1.1.1" }));
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(crumb());
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstreams"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("in a group it cannot be deleted: the page says which groups to change first and sends nothing", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams/cf-doh");
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    // Where it is used is on the page without asking.
    expect(within(await screen.findByRole("list", { name: "Upstream groups that list it" }, T)).getByRole("link", { name: "Cloudflare" })).toHaveAttribute("href", "/upstream-groups/cloudflare");
    await user.click(screen.getByRole("button", { name: "Delete upstream" }));
    const dialog = await screen.findByRole("alertdialog", { name: /is in use and cannot be deleted yet/ }, T);
    expect(within(dialog).getByRole("link", { name: "Cloudflare" })).toBeInTheDocument();
    // No confirm to press: only Close.
    expect(within(dialog).queryByRole("button", { name: /Delete/ })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(mutations(calls)).toHaveLength(0);
  });

  it("in no group it is deleted after a confirm that says nothing uses it", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/upstreams/router");
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(screen.getByRole("button", { name: "Delete upstream" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the upstream Router?" }, T);
    expect(within(dialog).getByText("No upstream group lists it, so nothing changes for any device.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Delete upstream" }));
    await waitFor(() => expect(mutations(calls)).toMatchObject([{ method: "DELETE", path: "/upstreams/router" }]), T);
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstreams"), T);
  });

  it("a delete core refuses stays on the page with core's reason", async () => {
    const user = userEvent.setup();
    core([{ method: "DELETE", path: "/upstreams/router", status: 422, body: { error: { code: "validation", message: "no upstream \"router\"", issues: [] } } }]);
    renderApp("/upstreams/router");
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(screen.getByRole("button", { name: "Delete upstream" }));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Delete upstream" }));
    const failed = await screen.findByText("The upstream was not deleted", undefined, T);
    expect(failed.closest("[role=alert]")).toHaveTextContent('no upstream "router"');
  });
});

describe("an upstream group", () => {
  it("the built-in group can be changed but offers no delete; its users are on the page", async () => {
    core();
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    expect(within(form).queryByRole("button", { name: /Delete/ })).toBeNull();
    expect(within(form).getByText("Built in: it can be changed, not deleted.")).toBeInTheDocument();
    const users = await screen.findByRole("list", { name: "What uses it" }, T);
    expect(within(users).getByRole("link", { name: "Default" })).toBeInTheDocument();
    expect(within(users).getByRole("link", { name: "lan.example" })).toHaveAttribute("href", "/forward-zones/lan");
    // What a change reaches, before saving.
    expect(within(form).getByText(/get their answers through it\./)).toBeInTheDocument();
  });

  it("lists core's resolver, the cross-check and the dns lookup providers that name it, and what a change does to them (#11)", async () => {
    const settings = fixtures["/settings"] as { settings: Rec };
    core([
      { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, resolver: { group: "cloudflare" }, crosscheck: { ...(settings.settings.crosscheck as Rec), enabled: true, group: "cloudflare" } } } },
      { method: "GET", path: "/lookup-providers", body: page([{ id: "cf-check", name: "Cloudflare check", module: "dns", config: { servers: { group: "cloudflare" } } }, { id: "other", name: "Other", module: "dns", config: { servers: [{ ip: "9.9.9.9" }] } }]) },
    ]);
    renderApp("/upstream-groups/cloudflare");
    const users = await screen.findByRole("list", { name: "What uses it" }, T);
    await waitFor(() => expect(within(users).getByRole("link", { name: "Cloudflare check" })).toHaveAttribute("href", "/lookup-providers/cf-check"), T);
    expect(users).toHaveTextContent(/Lookup provider\s*Cloudflare check\s*sends its verdict queries to it/);
    expect(within(users).getByRole("link", { name: "Core's resolver" })).toHaveAttribute("href", "/settings?tab=feeds");
    expect(within(users).getByRole("link", { name: "Cross-check" })).toHaveAttribute("href", "/settings?tab=dnssec");
    expect(within(users).queryByRole("link", { name: "Other" })).toBeNull();
    const form = screen.getByRole("form", { name: "Edit upstream group" });
    expect(form).toHaveTextContent("Core's resolver and Cross-check use the changed upstreams from the save on, on core.");
    expect(form).toHaveTextContent("The lookup provider Cloudflare check asks the changed upstreams once core and the edges have the change");
  });

  it("never says nothing uses a group while the settings or the lookup providers are unread (#11)", async () => {
    const busy = () => reply(503, { error: { code: "busy", message: "core is busy" } });
    const spare = { id: "spare", name: "Spare", strategy: "failover", optimistic: true, upstreams: ["router"] };
    core([
      { method: "GET", path: "/settings", refuses: true, body: busy },
      { method: "GET", path: "/upstream-groups", body: page([...fx["/upstream-groups"]!.items, spare]) },
      { method: "GET", path: "/upstream-groups/spare", body: spare },
    ]);
    const view = renderApp("/upstreams");
    const table = await screen.findByRole("table", { name: "Upstream groups" }, T);
    const row = (await within(table).findByRole("link", { name: "Spare" }, T)).closest("tr") as HTMLElement;
    await waitFor(() => expect(row).toHaveTextContent("Not known yet"), T);
    expect(row).not.toHaveTextContent("Not used");
    view.unmount();
    renderApp("/upstream-groups/spare");
    expect(await screen.findByText(/What uses it is not known: part of the configuration could not be read/, undefined, T)).toBeInTheDocument();
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    expect(form).toHaveTextContent("What uses this group (profiles, forward zones, core's resolver, the cross-check, lookup providers) is not known yet.");
    expect(form).not.toHaveTextContent("Nothing uses it");
  });

  it("warns, before saving, that core's resolver and a lookup provider would refuse a plain member or more than 8 (#11)", async () => {
    const user = userEvent.setup();
    const settings = fixtures["/settings"] as { settings: Rec };
    const more = Array.from({ length: 4 }, (_, i) => ({ id: `extra-${i}`, name: `Extra ${i}`, protocol: "dot", ip: `9.9.9.${10 + i}`, port: 853, tls_host: "dns.example", path: null, operator: "example", trust_store: null }));
    core([
      { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, resolver: { group: "cloudflare" } } } },
      { method: "GET", path: "/lookup-providers", body: page([{ id: "cf-check", name: "Cloudflare check", module: "dns", config: { servers: { group: "cloudflare" } } }]) },
      { method: "GET", path: "/upstreams", body: page([...fx["/upstreams"]!.items, LOCAL, ...more]) },
    ]);
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    await waitFor(() => expect(within(form).getAllByRole("listitem").length).toBeGreaterThanOrEqual(5), T);
    expect(within(form).queryByText("Core refuses these upstreams for what uses this group")).toBeNull();
    for (const u of more) {
      await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
      await user.click(await screen.findByRole("option", { name: new RegExp(`^${u.name} `) }, T));
    }
    const warning = (await within(form).findByText("Core refuses these upstreams for what uses this group", undefined, T)).closest("[data-slot=attention]") as HTMLElement;
    expect(warning).toHaveTextContent("Core's resolver uses this group, and it has 9 upstreams; at most 8 are taken");
    expect(warning).toHaveTextContent("The lookup provider Cloudflare check sends its verdict queries to this group, and it has 9 upstreams; at most 8 are taken");
  });

  it("orders its upstreams, refuses a mix of encrypted and plain in place, and saves the order", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    const members = () => within(within(form).getByRole("list", { name: /Upstreams in this group/ })).getAllByRole("listitem");
    await waitFor(() => expect(members()).toHaveLength(5), T);
    expect(members()[0]).toHaveTextContent("Cloudflare DoT 1.1.1.1");
    await user.click(within(form).getByRole("button", { name: "Move Cloudflare DoT 1.1.1.1 down" }));
    expect(members()[1]).toHaveTextContent("Cloudflare DoT 1.1.1.1");
    await user.click(within(form).getByRole("button", { name: "Remove Cloudflare DoH 1.1.1.1 from the group" }));
    expect(members()).toHaveLength(4);
    // In order: the list says so, numbered.
    await user.click(within(form).getByRole("radio", { name: "In order" }));
    expect(within(form).getByRole("list", { name: "Upstreams in this group, in the order they are tried" })).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/upstream-groups/cloudflare", body: { strategy: "failover", upstreams: ["cf-dot-2", "cf-dot-1", "cf-dot-3", "cf-dot-4"], optimistic: true } });
  });

  it("keeps the keyboard focus in its list of upstreams when one is moved or removed", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    const rows = () => within(within(form).getByRole("list", { name: /Upstreams in this group/ })).getAllByRole("listitem");
    await waitFor(() => expect(rows()).toHaveLength(5), T);
    const name = (li: HTMLElement) => /^Remove (.*) from the group$/.exec(within(li).getByRole("button", { name: /^Remove / }).getAttribute("aria-label") ?? "")?.[1] ?? "";
    const [first, second, third, fourth, fifth] = rows().map(name);
    const button = (label: string) => within(form).getByRole("button", { name: label });
    // Moved to the top, its Up button is off: the row's Down button keeps the focus on the row.
    button(`Move ${second} up`).focus();
    await user.keyboard("{Enter}");
    expect(rows().map(name).slice(0, 2)).toEqual([second, first]);
    expect(button(`Move ${second} up`)).toBeDisabled();
    expect(button(`Move ${second} down`)).toHaveFocus();
    expect(within(form).getByText(`${second} is now 1 of 5.`)).toHaveAttribute("role", "status");
    // Moved again from the keyboard, the same button keeps it.
    await user.keyboard("{Enter}");
    expect(rows().map(name).slice(0, 2)).toEqual([first, second]);
    expect(button(`Move ${second} down`)).toHaveFocus();
    // Removed: the next row's Remove has the focus; after the last row, the one before it.
    button(`Remove ${first} from the group`).focus();
    await user.keyboard("{Enter}");
    expect(button(`Remove ${second} from the group`)).toHaveFocus();
    expect(within(form).getByText(`${first} is no longer in the group.`)).toHaveAttribute("role", "status");
    button(`Remove ${fifth} from the group`).focus();
    await user.keyboard("{Enter}");
    expect(button(`Remove ${fourth} from the group`)).toHaveFocus();
    // With no row left, the control that adds an upstream.
    await user.keyboard("{Enter}");
    expect(button(`Remove ${third} from the group`)).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(button(`Remove ${second} from the group`)).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(within(form).queryByRole("list", { name: /Upstreams in this group/ })).toBeNull();
    expect(within(form).getByRole("combobox", { name: /Upstreams/ })).toHaveFocus();
  });

  it("a new group needs an upstream and gets its id from its name", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/upstream-group");
    const form = await screen.findByRole("form", { name: "New upstream group" }, T);
    await user.type(within(form).getByLabelText("Name"), "Local DNS");
    await user.click(within(form).getByRole("button", { name: "Create upstream group" }));
    expect(await screen.findByText("A group needs at least one upstream.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
    await user.click(await screen.findByRole("option", { name: /Router \(Plain DNS \(UDP\)\)/ }, T));
    await user.click(within(form).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/upstream-groups", body: { id: "local-dns", name: "Local DNS", strategy: "fastest", upstreams: ["router"], optimistic: true } });
  });
});

describe("a forward zone", () => {
  it("says it routes nothing until a profile lists it, and is created with the id its zone gives", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/forward-zone");
    const form = await screen.findByRole("form", { name: "New forward zone" }, T);
    expect(within(form).getByText(/routes nothing until a profile lists it/)).toBeInTheDocument();
    await user.type(within(form).getByLabelText("Zone"), "Home.Lan.");
    await user.click(within(form).getByRole("button", { name: "Create forward zone" }));
    expect(await screen.findByText(/Write the zone in lowercase without a dot at the end/, { selector: "[role=alert]" }, T)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText("Zone"));
    await user.type(within(form).getByLabelText("Zone"), "home.lan");
    expect(within(form).getByLabelText("Id")).toHaveValue("home-lan");
    await user.click(within(form).getByRole("combobox", { name: "Upstream group" }));
    await user.click(await screen.findByRole("option", { name: "Cloudflare (cloudflare)" }, T));
    await user.click(within(form).getByRole("radio", { name: "Use the profile's upstream group" }));
    await user.click(within(form).getByRole("button", { name: "Create forward zone" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/forward-zones", body: { id: "home-lan", zone: "home.lan", group: "cloudflare", fallback: "default" } });
  });

  it("one no profile lists says so on its page and can be deleted", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/forward-zones/lan");
    await screen.findByRole("form", { name: "Edit forward zone" }, T);
    expect(await screen.findByText(/No profile lists it, so it routes nothing\. A profile lists/, undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete forward zone" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Delete the forward zone lan.example?" }, T)).getByRole("button", { name: "Delete forward zone" }));
    await waitFor(() => expect(mutations(calls)).toMatchObject([{ method: "DELETE", path: "/forward-zones/lan" }]), T);
  });
});

describe("a Network object changed elsewhere under an edit", () => {
  const cases = [
    { what: "an upstream", kind: "upstreams", id: "router", path: "/upstreams/router", form: "Edit upstream", field: "Name", key: "name", save: "Save upstream" },
    { what: "an upstream group", kind: "upstream-groups", id: "cloudflare", path: "/upstream-groups/cloudflare", form: "Edit upstream group", field: "Name", key: "name", save: "Save upstream group" },
    { what: "a forward zone", kind: "forward-zones", id: "lan", path: "/forward-zones/lan", form: "Edit forward zone", field: "Zone", key: "zone", save: "Save forward zone" },
  ] as const;

  it.each(cases)("$what: a plain Save does not write over it; the choice is asked, and saving mine writes", async ({ kind, id, path, form: formName, field, key, save }) => {
    const user = userEvent.setup();
    const c = core();
    const { queryClient } = renderApp(path);
    const form = await screen.findByRole("form", { name: formName }, T);
    await user.clear(within(form).getByLabelText(field));
    await user.type(within(form).getByLabelText(field), "mine.example");
    // Another admin saves it; the page's next read brings that under the draft.
    c.elsewhere(kind, id, { [key]: "theirs.example" });
    await act(() => queryClient.invalidateQueries({ queryKey: ["config", kind] }));
    expect(await within(form).findByText("This was changed elsewhere while you were editing.", undefined, T)).toBeInTheDocument();
    expect(within(form).getByLabelText(field)).toHaveValue("mine.example");
    // The page now holds the other change as "saved": a save checked against that would pass and
    // write over it. It is checked against what the draft started from, and asks.
    await user.click(within(form).getByRole("button", { name: save }));
    expect(await within(form).findByText("Not saved: this was changed elsewhere after you opened it.", undefined, T)).toBeInTheDocument();
    expect(mutations(c.calls)).toHaveLength(0);
    await user.click(within(form).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(mutations(c.calls)).toHaveLength(1), T);
    expect(mutations(c.calls)[0]).toMatchObject({ method: "PUT", path: `/${kind}/${id}`, body: { [key]: "mine.example" } });
    await waitFor(() => expect(form.querySelector("[data-slot=form-conflict]")).toBeNull(), T);
    // What the save left is what the next draft starts from: it saves without a question.
    await user.type(within(form).getByLabelText(field), "x");
    await user.click(within(form).getByRole("button", { name: save }));
    await waitFor(() => expect(mutations(c.calls)).toHaveLength(2), T);
    expect(mutations(c.calls)[1]!.body).toMatchObject({ [key]: "mine.examplex" });
    expect(form.querySelector("[data-slot=form-conflict]")).toBeNull();
  });

  it("an upstream: Load the latest takes the other change, and the next save starts from it", async () => {
    const user = userEvent.setup();
    const c = core();
    const { queryClient } = renderApp("/upstreams/router");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.type(within(form).getByLabelText("Name"), " mine");
    c.elsewhere("upstreams", "router", { name: "Theirs" });
    await act(() => queryClient.invalidateQueries({ queryKey: ["config", "upstreams"] }));
    await user.click(await within(form).findByRole("button", { name: "Load the latest" }, T));
    expect(within(form).getByLabelText("Name")).toHaveValue("Theirs");
    await user.type(within(form).getByLabelText("Name"), " two");
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(c.calls)).toHaveLength(1), T);
    expect(mutations(c.calls)[0]!.body).toMatchObject({ name: "Theirs two" });
    expect(form.querySelector("[data-slot=form-conflict]")).toBeNull();
  });
});

describe("what uses a Network object", () => {
  const profile = (id: string, upstream_group: string, forward_zones: string[] = []) => ({ id, name: id, upstream_group, forward_zones }) as ProfileDef;
  const ups = (id: string, protocol: string) => ({ id, protocol }) as UpstreamDef;

  it("an upstream is used by the groups that list it; a group's only upstream says so", () => {
    expect(upstreamUsers("a", [{ id: "g1", upstreams: ["a"] }, { id: "g2", upstreams: ["a", "b"] }, { id: "g3", upstreams: ["b"] }]).map((c) => [c.label, c.effect])).toEqual([
      ["g1", "lists only this upstream"],
      ["g2", "lists it"],
    ]);
  });

  it("a group is used by profiles and forward zones; a zone by the profiles that list it", () => {
    expect(groupUsers("g", [profile("p1", "g"), profile("p2", "other")], [{ id: "z", zone: "lan", group: "g" }]).map((c) => `${c.kind} ${c.label}`)).toEqual(["Profile p1", "Forward zone lan"]);
    // #11: core's resolver, the cross-check (on or off) and dns lookup providers whose servers are the group.
    const more = { settings: { resolver: { group: "g" }, crosscheck: { enabled: false, group: "g" } }, lookupProviders: [{ id: "lp", name: "LP", config: { servers: { group: "g" } } }, { id: "list", config: { servers: [{ ip: "9.9.9.9" }] } }] } as Parameters<typeof groupUsers>[3];
    expect(groupUsers("g", [], [], more).map((c) => `${c.kind} ${c.label}: ${c.effect}`)).toEqual([
      "Setting Core's resolver: looks up the servers of feeds and lookup providers through it",
      "Setting Cross-check: names it (the cross-check is off)",
      "Lookup provider LP: sends its verdict queries to it",
    ]);
    expect(groupUsers("other", [], [], more)).toEqual([]);
    expect(zoneUsers("z", [profile("p1", "g", ["z"]), profile("p2", "g")]).map((c) => c.label)).toEqual(["p1"]);
  });

  it("a listener is needed by the DNSSEC audit that names it and by a redirect only it serves", () => {
    const dns = (id: string, interfaces: string[]) => ({ id, proto: "dns", edges: ["e1"], interfaces }) as ListenerDef;
    const edge = { id: "e1", name: "gw", unifi: { redirect: { interfaces: ["br0"], ipv6: true } } } as EdgeView;
    const l = dns("dns-lan", ["br0", "br1"]);
    expect(listenerUsers(l, [l], [edge], { dnssec: { listener: "dns-lan" } }).map((c) => c.label)).toEqual(["DNSSEC audit", "gw"]);
    // Another plain-DNS listener on the edge that accepts the redirected network takes over.
    expect(listenerUsers(l, [l, dns("dns-2", ["br0"])], [edge], undefined)).toEqual([]);
  });

  it("a group's transport is encrypted, plain, or a mix core refuses", () => {
    const all = [ups("t", "dot"), ups("h", "doh"), ups("u", "udp")];
    expect(groupTransport(["t", "h"], all)).toBe("encrypted");
    expect(groupTransport(["u"], all)).toBe("plain");
    expect(groupTransport(["t", "u"], all)).toBe("mixed");
    expect(groupTransport(["gone"], all)).toBe("unknown");
    expect(groupTransport([], all)).toBe("empty");
  });

  it("says why core's resolver, the cross-check or a dns lookup provider cannot ask a group (#11)", () => {
    const all = [ups("t", "dot"), ups("h", "doh"), ups("u", "udp"), ups("v", "tcp"), ...Array.from({ length: 9 }, (_, i) => ups(`m${i}`, "dot"))];
    const nine = Array.from({ length: 9 }, (_, i) => `m${i}`);
    expect(encryptedGroupProblem(["t", "h"], all)).toBeNull();
    expect(encryptedGroupProblem(["u"], all)).toBe("it holds plain DNS upstreams; only DNS over TLS and DNS over HTTPS are taken");
    expect(encryptedGroupProblem(nine, all)).toBe("it has 9 upstreams; at most 8 are taken");
    expect(encryptedGroupProblem(nine.slice(1), all)).toBeNull();
    expect(encryptedGroupProblem([], all)).toBe("it has no upstreams");
    // A lookup provider takes a plain group too (with the plain-DNS warning), never a mix.
    expect(lookupGroupProblem(["u", "v"], all)).toBeNull();
    expect(lookupGroupProblem(["t", "u"], all)).toBe("it mixes plain and encrypted upstreams");
    expect(lookupGroupProblem(nine, all)).toBe("it has 9 upstreams; at most 8 are taken");
    expect(lookupGroupProblem(["gone"], all)).toBe("it lists an upstream that does not exist");
  });

  it("finds cross-check upstreams that are not independent of the forwarding ones (#11)", () => {
    const u = (id: string, operator: string, ip: string) => ({ id, name: id, protocol: "dot", operator, ip }) as UpstreamDef;
    const all = [u("cf", "cloudflare", "1.1.1.1"), u("q9", "quad9", "9.9.9.9"), u("q9b", "Quad9", "149.112.112.112"), u("same-ip", "other", "1.1.1.1"), u("zone-up", "lan", "192.168.1.1")];
    const forwarding = forwardingUpstreams([profile("p", "main", ["z"])], [{ id: "z", zone: "lan", group: "zg" }], [
      { id: "main", upstreams: ["cf", "q9"] },
      { id: "zg", upstreams: ["zone-up"] },
      { id: "checker", upstreams: ["q9b"] },
    ]);
    // Only groups that forward count: a profile's and its forward zones'.
    expect([...forwarding.keys()].sort()).toEqual(["cf", "q9", "zone-up"]);
    expect(crosscheckConflicts(["q9b"], all, forwarding)).toEqual(["q9b is run by Quad9, who also runs q9 (group main)"]);
    expect(crosscheckConflicts(["cf"], all, forwarding)).toEqual(["cf also forwards your devices' queries (group main)"]);
    // A forwarding group chosen as the checker: each upstream is said once, not compared with the others.
    expect(crosscheckConflicts(["cf", "q9"], all, forwarding)).toEqual(["cf also forwards your devices' queries (group main)", "q9 also forwards your devices' queries (group main)"]);
    expect(crosscheckConflicts(["same-ip"], all, forwarding)).toEqual(["same-ip has the IP address of cf (group main)"]);
    expect(crosscheckConflicts(["q9b"], all, forwardingUpstreams([profile("p", "checker")], [], [{ id: "checker", upstreams: ["q9b"] }]))).toEqual(["q9b also forwards your devices' queries (group checker)"]);
  });
});

describe("addresses as core writes them", () => {
  it("tells an address from a name, and every-address from one address", () => {
    for (const ok of ["1.1.1.1", "192.168.1.1", "::1", "2606:4700:4700::1111", "::"]) expect(isIpAddress(ok), ok).toBe(true);
    for (const bad of ["", "dns.quad9.net", "1.1.1", "256.1.1.1", "1.1.1.1:53", "[::1]", "fe80::1%eth0"]) expect(isIpAddress(bad), bad).toBe(false);
    expect([isUnspecified("0.0.0.0"), isUnspecified("::"), isUnspecified("0:0::0"), isUnspecified("::1"), isUnspecified("10.0.0.1")]).toEqual([true, true, true, false, false]);
  });

  it("splits and joins a listener's address and port, IPv6 in brackets", () => {
    expect(splitBind("192.168.1.1:443")).toEqual({ ip: "192.168.1.1", port: "443" });
    expect(splitBind("[::]:53")).toEqual({ ip: "::", port: "53" });
    expect(splitBind("nonsense")).toBeNull();
    expect(joinBind("::", 53)).toBe("[::]:53");
    expect(joinBind("10.0.0.1", "853")).toBe("10.0.0.1:853");
    expect([parsePort("53"), parsePort("0"), parsePort("65536"), parsePort("44x")]).toEqual([53, null, null, null]);
  });

  it("a name is in the zones when it is a zone or under one", () => {
    expect(nameInZones("dns.home.arpa", ["home.arpa"])).toBe(true);
    expect(nameInZones("home.arpa", ["home.arpa"])).toBe(true);
    expect(nameInZones("dns.xhome.arpa", ["home.arpa"])).toBe(false);
  });
});
