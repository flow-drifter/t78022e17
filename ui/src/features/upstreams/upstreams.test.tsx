// Upstreams (DESIGN §11 area 4): upstream groups with their upstreams in place, single upstreams
// and forward zones on one page, each saying what uses it; object pages with forms that only show
// what applies to the protocol; deletes that say what still uses the object instead of asking and
// then failing. Against core's captured answers, with a little state of its own.
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { netCore } from "@/test/net-core";
import { SYSTEM_GROUP } from "@/test/net-model";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { crosscheckConflicts, encryptedGroupProblem, forwardingGroupProblem, forwardingUpstreams, groupTransport, groupUsers, listenerUsers, lookupGroupProblem, upstreamUsers, zoneUsers } from "@/features/network/references";
import { isIpAddress, isUnspecified, joinBind, nameInZones, parsePort, splitBind } from "@/features/network/addresses";
import type { EdgeView, ListenerDef, ProfileDef, UpstreamDef } from "@/api/types";

const T = { timeout: 8000 };
afterEach(() => clearFollows());

type Rec = Record<string, unknown>;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const mutations = (calls: Call[]) => calls.filter((c) => c.method !== "GET" && !/\/resolve$/.test(c.path));

const LOCAL = { id: "router", name: "Router", protocol: "udp", ip: "192.168.1.1", port: 53, tls_host: null, path: null, operator: "lan", trust_store: null };
/** An upstream of the admin's own from the Quad9 preset, with its address and TLS name set here (Quad9's ECS resolver). */
const ECS = { id: "q9-ecs", name: "Quad9 ECS", preset: { id: "quad9", params: {} }, ip: "9.9.9.11", tls_host: "dns11.quad9.net" };
/** A Quad9 group from its preset, its IPv6 members left out, with the ECS upstream of its own. */
const QUAD9 = { id: "quad9", name: "Quad9", preset: { id: "quad9", params: {} }, exclude: ["v6a", "v6b"], upstreams: ["q9-ecs"] };
const ZONE = { id: "lan", zone: "lan.example", group: "cloudflare", fallback: "none" };

/**
 * Core with upstreams and groups kept as intents (test/net-core.ts): the system Cloudflare group
 * (its preset's five members), the Quad9 group, `q9-ecs`, `router` (in no group), and a forward
 * zone no profile lists.
 */
function core(extra: Route[] = [], more: { upstreams?: Rec[]; groups?: Rec[] } = {}) {
  const net = netCore([LOCAL, ECS, ...(more.upstreams ?? [])], [SYSTEM_GROUP, QUAD9, ...(more.groups ?? [])]);
  let zones: Rec[] = [ZONE];
  const zoneRoutes: Route[] = [
    { method: "GET", path: "/forward-zones", pure: true, body: () => page(zones) },
    { method: "GET", path: /^\/forward-zones\/[^/]+$/, body: (c: Call) => zones.find((x) => x.id === c.path.split("/")[2]) },
    {
      method: "PUT",
      path: /^\/forward-zones\/[^/]+$/,
      body: (c: Call) => {
        zones = zones.map((x) => (x.id === c.path.split("/")[2] ? (c.body as Rec) : x));
        return { id: c.path.split("/")[2], entity: c.body, warnings: [] };
      },
    },
    {
      method: "POST",
      path: "/forward-zones",
      body: (c: Call) => {
        zones = [...zones, c.body as Rec];
        return { id: (c.body as Rec).id, entity: c.body, warnings: [] };
      },
    },
    {
      method: "DELETE",
      path: /^\/forward-zones\/[^/]+$/,
      body: (c: Call) => {
        zones = zones.filter((x) => x.id !== c.path.split("/")[2]);
        return { id: c.path.split("/")[2], entity: null, warnings: [] };
      },
    },
  ];
  const api = mockApi([...extra, ...net.routes, ...zoneRoutes]);
  return {
    ...api,
    store: net.store,
    /** Changes an object's stored intent behind the page's back, as another admin's save would. */
    elsewhere: (kind: "upstreams" | "upstream-groups" | "forward-zones", id: string, to: Rec) => {
      if (kind === "upstreams") net.store.upstreams = net.store.upstreams.map((x) => (x.id === id ? { ...x, ...to } : x));
      else if (kind === "upstream-groups") net.store.groups = net.store.groups.map((x) => (x.id === id ? { ...x, ...to } : x));
      else zones = zones.map((x) => (x.id === id ? { ...x, ...to } : x));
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
    expect(within(row).getByRole("link", { name: "Cloudflare DoT 1.1.1.1" })).toHaveAttribute("href", "/upstreams/cloudflare--dot-v4a");
    expect(within(row).getByText(/Encrypted · picks: Fastest/)).toBeInTheDocument();
    // Its preset by title and id, linking to the preset's entry on the Presets page.
    await waitFor(() => expect(within(row).getByRole("link", { name: "Preset: Cloudflare (cloudflare)" })).toHaveAttribute("href", "/presets?tab=groups#group-cloudflare"), T);
    await waitFor(() => expect(within(row).getByRole("link", { name: "Default" })).toHaveAttribute("href", "/profiles/default"), T);
    const upstreams = screen.getByRole("table", { name: "Upstreams" });
    const router = within(upstreams).getByRole("link", { name: "Router" }).closest("tr") as HTMLElement;
    expect(within(router).getByText("In no group: not asked")).toBeInTheDocument();
    // A group's member says whose it is; the admin's own name their preset.
    const member = within(upstreams).getByRole("link", { name: "Cloudflare DoH 1.1.1.1" }).closest("tr") as HTMLElement;
    expect(within(member).getByRole("link", { name: "From group Cloudflare" })).toHaveAttribute("href", "/upstream-groups/cloudflare");
    const ecs = within(upstreams).getByRole("link", { name: "Quad9 ECS" }).closest("tr") as HTMLElement;
    expect(within(ecs).getByRole("link", { name: "Preset: Quad9 (quad9)" })).toHaveAttribute("href", "/presets?tab=upstreams#upstream-quad9");
    // The admin's own come first, the members after.
    expect(within(upstreams).getAllByRole("row")[1]).toHaveTextContent("Router");
    const zones = screen.getByRole("table", { name: "Forward zones" });
    // A zone no profile lists has no effect: that is its state, not a blank.
    expect(within(zones).getByText("No profile lists it: it routes nothing")).toBeInTheDocument();
    // Three create actions, each named for what it creates.
    for (const name of ["New upstream group", "New upstream", "New forward zone"]) expect(screen.getByRole("link", { name })).toBeInTheDocument();
    expect(screen.getByText(/Core's own lookups .* use the system resolver of core's host/)).toBeInTheDocument();
  });

  it("says an upstream's groups are being read, or could not be read, never that it is in none (#149)", async () => {
    const busy = () => reply(503, { error: { code: "busy", message: "core is busy" } });
    core([{ method: "GET", path: "/upstream-groups", refuses: true, body: busy }]);
    const shown = renderApp("/upstreams");
    const upstreams = await screen.findByRole("table", { name: "Upstreams" }, T);
    const router = within(upstreams).getByRole("link", { name: "Router" }).closest("tr") as HTMLElement;
    await waitFor(() => expect(router).toHaveTextContent("Not known: part of the configuration could not be read"), T);
    expect(router).not.toHaveTextContent("In no group");
    shown.unmount();
    // While the groups are still being read, it says so.
    core([{ method: "GET", path: "/upstream-groups", body: () => new Promise(() => undefined) }]);
    renderApp("/upstreams");
    const pending = await screen.findByRole("table", { name: "Upstreams" }, T);
    const row = within(pending).getByRole("link", { name: "Router" }).closest("tr") as HTMLElement;
    expect(row).toHaveTextContent("Checking…");
    expect(row).not.toHaveTextContent("In no group");
  });

  it("keeps groups and profiles with one display name apart (#149)", async () => {
    const twins = [
      { id: "home-a", name: "Home", strategy: "failover", upstreams: ["router"] },
      { id: "home-b", name: "Home", strategy: "failover", upstreams: ["router"] },
    ];
    const profiles = [
      { id: "kids-a", name: "Kids", upstream_group: "home-a" },
      { id: "kids-b", name: "Kids", upstream_group: "home-b" },
    ];
    core([{ method: "GET", path: "/profiles", pure: true, body: () => page(profiles) }], { groups: twins });
    const errors = vi.spyOn(console, "error");
    try {
      const shown = renderApp("/upstreams");
      const upstreams = await screen.findByRole("table", { name: "Upstreams" }, T);
      const router = within(upstreams).getByRole("link", { name: "Router" }).closest("tr") as HTMLElement;
      await waitFor(() => expect(within(router).getAllByRole("link", { name: "Home" }).map((a) => a.getAttribute("href"))).toEqual(["/upstream-groups/home-a", "/upstream-groups/home-b"]), T);
      shown.unmount();
      renderApp("/upstreams/router");
      // Each profile counts once, by its id, though they share a name.
      await screen.findByText(/send queries to it, for profile Kids, profile Kids\./, undefined, T);
      expect(errors.mock.calls.flat().join(" ")).not.toMatch(/same key/);
    } finally {
      errors.mockRestore();
    }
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

/** A setting's field on a form, by the start of its label. */
const fieldOf = (form: HTMLElement, label: RegExp) => within(form).getByLabelText(label).closest("[data-slot=field]") as HTMLElement;

describe("an upstream", () => {
  it("shows where each field comes from, takes a typed value as set here, and Reset gives the preset's back (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams/q9-ecs");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    // The chain, with the preset by title and id.
    const chain = await screen.findByRole("list", { name: "Where its settings come from" }, T);
    expect(chain).toHaveTextContent("Picket's defaults");
    expect(within(chain).getByRole("link", { name: "Preset: Quad9 (quad9)" })).toBeInTheDocument();
    expect(chain).toHaveTextContent("This upstream (2 set here)");
    // Set here: marked, with what Reset brings back. Inherited: muted, with where it comes from.
    const ip = fieldOf(form, /^IP address/);
    expect(ip).toHaveAttribute("data-live", "override");
    expect(within(ip).getByLabelText(/^IP address/)).toHaveValue("9.9.9.11");
    expect(within(ip).getByRole("button", { name: "Reset IP address to 9.9.9.9 from the preset Quad9" })).toHaveTextContent("Reset to 9.9.9.9 from the preset Quad9");
    const port = fieldOf(form, /^Port/);
    expect(port).toHaveAttribute("data-live", "inherited");
    expect(port).toHaveTextContent("From preset Quad9 (quad9)");
    expect(within(port).getByLabelText(/^Port/)).toHaveValue("853");
    // The section says what is custom at a glance.
    expect(within(form).getByText("2 set here · 3 from preset")).toHaveAttribute("data-slot", "section-tally");
    // Typing makes a value set here at once.
    await user.clear(within(port).getByLabelText(/^Port/));
    await user.type(within(port).getByLabelText(/^Port/), "8853");
    expect(fieldOf(form, /^Port/)).toHaveAttribute("data-live", "override");
    await user.click(within(ip).getByRole("button", { name: /^Reset IP address/ }));
    expect(within(form).getByLabelText(/^IP address/)).toHaveValue("9.9.9.9");
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The stored form: the managed fields and what is set here, nothing inherited.
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/upstreams/q9-ecs" });
    expect(mutations(calls)[0]!.body).toEqual({ id: "q9-ecs", name: "Quad9 ECS", preset: { id: "quad9", params: {} }, tls_host: "dns11.quad9.net", port: 8853 });
  });

  it("shows only what applies to its protocol, and sends none of what does not", async () => {
    const user = userEvent.setup();
    // In no group: a member of an encrypted group could not turn plain.
    const { calls, store } = core([], { upstreams: [{ ...ECS, id: "solo", name: "Solo" }] });
    renderApp("/upstreams/solo");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    expect(within(form).getByLabelText(/^TLS name/)).toHaveValue("dns11.quad9.net");
    expect(within(form).queryByLabelText(/^DNS-over-HTTPS path/)).toBeNull();
    // DNS over HTTPS has a path; the port follows the protocol while it was the protocol's own.
    await user.click(within(form).getByRole("radio", { name: "DNS over HTTPS" }));
    expect(within(form).getByLabelText(/^DNS-over-HTTPS path/)).toBeInTheDocument();
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("443");
    // Plain DNS has no TLS name either, and says where it may point.
    await user.click(within(form).getByRole("radio", { name: "Plain DNS (UDP)" }));
    expect(within(form).queryByLabelText(/^TLS name/)).toBeNull();
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("53");
    expect(within(form).getByText(/core accepts a plain upstream only on a private or loopback address/)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText(/^IP address/));
    await user.type(within(form).getByLabelText(/^IP address/), "192.168.1.9");
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The TLS name the upstream had set goes as none: plain DNS takes none.
    expect(mutations(calls)[0]!.body).toEqual({ id: "solo", name: "Solo", preset: { id: "quad9", params: {} }, protocol: "udp", ip: "192.168.1.9", port: 53, tls_host: null });
    expect(store.upstreamView("solo")?.effective).toMatchObject({ protocol: "udp" });
    // The change is followed to the edges on the object's own page.
    expect(await screen.findByRole("region", { name: "This upstream's way to the edges" }, T)).toBeInTheDocument();
  });

  it("takes the automatic port back when the protocol is reset (CodeRabbit)", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/new/upstream");
    const form = await screen.findByRole("form", { name: "New upstream" }, T);
    await waitFor(() => expect(within(form).getByLabelText(/^Port/)).toHaveValue("853"), T);
    await user.click(within(form).getByRole("radio", { name: "Plain DNS (UDP)" }));
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("53");
    await user.click(within(form).getByRole("button", { name: /^Reset Protocol/ }));
    expect(within(form).getByLabelText(/^Port/)).toHaveValue("853");
  });

  it("saving mine over it drops what the merged protocol refuses (CodeRabbit)", async () => {
    const user = userEvent.setup();
    const c = core([], { upstreams: [{ id: "solo", name: "Solo", protocol: "doh", ip: "9.9.9.9", port: 443, tls_host: "dns.quad9.net", operator: "quad9" }] });
    renderApp("/upstreams/solo");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(within(form).getByRole("radio", { name: "DNS over TLS" }));
    c.elsewhere("upstreams", "solo", { path: "/dns-query" });
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await user.click(await within(form).findByRole("button", { name: "Save mine over it" }, T));
    await waitFor(() => expect(mutations(c.calls)).toHaveLength(1), T);
    expect((mutations(c.calls)[0]!.body as Rec).path ?? null).toBeNull();
    expect(mutations(c.calls)[0]!.body).toMatchObject({ protocol: "dot" });
    expect(mutations(c.calls)[0]!.body).not.toHaveProperty("port");
  });

  it("names its problems by field before sending anything, and sends only what it sets", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/upstream");
    const form = await screen.findByRole("form", { name: "New upstream" }, T);
    expect(await within(form).findByRole("radio", { name: "No preset" }, T)).toBeChecked();
    await user.type(within(form).getByLabelText("Name"), "Quad9 TLS");
    // The id follows the name until it is typed.
    expect(within(form).getByLabelText("Id")).toHaveValue("quad9-tls");
    await user.type(within(form).getByLabelText(/^IP address/), "dns.quad9.net");
    await user.click(within(form).getByRole("button", { name: "Create upstream" }));
    expect(await screen.findByText(/3 problems keep this from being saved/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/An upstream is never looked up by name\./, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(screen.getByText(/need the name on the upstream's certificate/, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(screen.getByText(/Say who runs this resolver/, { selector: "p[role=alert]" })).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(within(form).getByLabelText(/^IP address/));
    await user.type(within(form).getByLabelText(/^IP address/), "9.9.9.9");
    await user.type(within(form).getByLabelText(/^TLS name/), "dns.quad9.net");
    await user.type(within(form).getByLabelText(/^Operator/), "quad9");
    await user.click(within(form).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The protocol and port are Picket's defaults (DNS over TLS on 853): inherited, not sent.
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/upstreams" });
    expect(mutations(calls)[0]!.body).toEqual({ id: "quad9-tls", name: "Quad9 TLS", preset: null, ip: "9.9.9.9", tls_host: "dns.quad9.net", operator: "quad9" });
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Upstream Quad9 TLS"), T);
  });

  it("starts a new one from a preset with its parameters, and saves only the reference (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/upstream");
    const form = await screen.findByRole("form", { name: "New upstream" }, T);
    await user.click(await within(form).findByRole("radio", { name: "Quad9 (quad9)" }, T));
    await user.click(within(form).getByRole("combobox", { name: /^Address/ }));
    await user.click(await screen.findByRole("option", { name: "Second IPv4 address" }, T));
    // What the preset gives, as core builds it, from preset.
    await waitFor(() => expect(within(form).getByLabelText(/^IP address/)).toHaveValue("149.112.112.112"), T);
    expect(fieldOf(form, /^TLS name/)).toHaveTextContent("From preset Quad9 (quad9)");
    expect(within(form).getByLabelText(/^Operator/)).toHaveValue("quad9");
    await user.type(within(form).getByLabelText("Name"), "Quad9 second");
    await user.click(within(form).getByRole("button", { name: "Create upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "quad9-second", name: "Quad9 second", preset: { id: "quad9", params: { address: "v4b" } } });
  });

  it("changes its preset after a preview of what changes, and removes it saying what stops being inherited (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams/q9-ecs");
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(await screen.findByRole("button", { name: "Change preset…" }, T));
    const dialog = within(await screen.findByRole("dialog", { name: "Change preset" }, T));
    await user.click(dialog.getByRole("radio", { name: "Preset: Cloudflare (cloudflare)" }));
    const changes = await dialog.findByRole("region", { name: "What changes" }, T);
    await waitFor(() => expect(changes).toHaveTextContent("TLS name: dns.quad9.net → one.one.one.one (set here: it keeps its own value)"), T);
    expect(changes).toHaveTextContent("Operator: quad9 → cloudflare");
    await user.click(dialog.getByRole("button", { name: "Use this preset" }));
    const form = screen.getByRole("form", { name: "Edit upstream" });
    await waitFor(() => expect(within(form).getByLabelText(/^Operator/)).toHaveValue("cloudflare"), T);
    expect(screen.getByText(/Saving makes it inherit from this preset/)).toBeInTheDocument();
    // Remove preset says what goes back to Picket's defaults.
    await user.click(screen.getByRole("button", { name: "Remove preset" }));
    const remove = within(await screen.findByRole("dialog", { name: "Remove the preset?" }, T));
    const gone = await remove.findByRole("region", { name: "What stops being inherited" }, T);
    await waitFor(() => expect(gone).toHaveTextContent("Operator: cloudflare → none"), T);
    await user.click(remove.getByRole("button", { name: "Keep the preset" }));
    await user.click(within(form).getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "q9-ecs", name: "Quad9 ECS", preset: { id: "cloudflare", params: {} }, ip: "9.9.9.11", tls_host: "dns11.quad9.net" });
  });

  it("a group's member is read-only: built from its group's preset, with the way to leave it out (#12)", async () => {
    const { calls } = core();
    renderApp("/upstreams/cloudflare--dot-v6a");
    const banner = await screen.findByRole("note", { name: "Member of a group" }, T);
    expect(banner).toHaveTextContent("Member of group Cloudflare — built from its preset; change the group to leave it out.");
    expect(within(banner).getByRole("link", { name: "Cloudflare" })).toHaveAttribute("href", "/upstream-groups/cloudflare");
    // Every field from the preset, and nothing to save or delete.
    const endpoint = screen.getByRole("region", { name: "Endpoint" });
    expect(endpoint).toHaveTextContent("2606:4700:4700::1111");
    expect(endpoint).toHaveTextContent("From preset Cloudflare (cloudflare)");
    expect(screen.queryByRole("form")).toBeNull();
    expect(screen.queryByRole("button", { name: /Save|Delete/ })).toBeNull();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("a half-typed port is a draft: leaving asks, Keep editing keeps it, Discard leaves; a clean form leaves at once", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/upstreams/q9-ecs");
    const form = await screen.findByRole("form", { name: "Edit upstream" }, T);
    const port = within(form).getByLabelText(/^Port/);
    await user.clear(port);
    await user.type(port, "44x");
    const crumb = () => within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("link", { name: "Upstreams" });
    await user.click(crumb());
    const ask = await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(within(screen.getByRole("form", { name: "Edit upstream" })).getByLabelText(/^Port/)).toHaveValue("44x");
    await user.click(crumb());
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstreams"), T);
    // Clean: no question.
    await user.click(within(await screen.findByRole("table", { name: "Upstreams" }, T)).getByRole("link", { name: "Quad9 ECS" }));
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    await user.click(crumb());
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstreams"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("in a group it cannot be deleted: the page says which groups to change first and sends nothing", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams/q9-ecs");
    await screen.findByRole("form", { name: "Edit upstream" }, T);
    // Where it is used is on the page without asking.
    expect(within(await screen.findByRole("list", { name: "Upstream groups that list it" }, T)).getByRole("link", { name: "Quad9" })).toHaveAttribute("href", "/upstream-groups/quad9");
    await user.click(screen.getByRole("button", { name: "Delete upstream" }));
    const dialog = await screen.findByRole("alertdialog", { name: /is in use and cannot be deleted yet/ }, T);
    expect(within(dialog).getByRole("link", { name: "Quad9" })).toBeInTheDocument();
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

  it("inherits from its preset: the chain, its members read-only with Leave out, its own upstreams, and the strategy with Reset (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core([], { upstreams: [{ id: "q9-doh", name: "Quad9 DoH", preset: { id: "quad9", params: { transport: "doh" } } }] });
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    const chain = await screen.findByRole("list", { name: "Where its settings come from" }, T);
    expect(chain).toHaveTextContent("Picket's defaults");
    expect(within(chain).getByRole("link", { name: "Preset: Cloudflare (cloudflare)" })).toHaveAttribute("href", "/presets?tab=groups#group-cloudflare");
    expect(chain).toHaveTextContent("This group (nothing set here)");
    // The preset's members, read-only, each a link to the member, in the preset's order.
    const members = await within(form).findByRole("list", { name: "Members from the preset" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")).toHaveLength(5), T);
    expect(within(members).getAllByRole("listitem")[2]).toHaveTextContent("dot-v6aCloudflare DoT 2606:4700:4700::1111 · DNS over TLS · [2606:4700:4700::1111]:853 · one.one.one.one");
    expect(within(members).getByRole("link", { name: "Cloudflare DoT 1.1.1.1" })).toHaveAttribute("href", "/upstreams/cloudflare--dot-v4a");
    // Leave out the IPv6 members: they stay listed, marked, with Include.
    await user.click(within(members).getByRole("button", { name: "Leave out Cloudflare DoT 2606:4700:4700::1111" }));
    await user.click(within(members).getByRole("button", { name: "Leave out Cloudflare DoT 2606:4700:4700::1001" }));
    expect(within(members).getByRole("button", { name: "Include Cloudflare DoT 2606:4700:4700::1111" })).toBeInTheDocument();
    expect(within(form).getByText("3 of 5 asked · 2 left out")).toBeInTheDocument();
    // An upstream of its own, after the members; a group's member and plain DNS are not offered.
    await user.click(within(form).getByRole("combobox", { name: /Your own upstreams/ }));
    expect(screen.queryByRole("option", { name: /^Cloudflare DoT/ })).toBeNull();
    expect(await screen.findByRole("option", { name: /^Router .*this group is encrypted/ }, T)).toHaveAttribute("aria-disabled", "true");
    await user.click(screen.getByRole("option", { name: /^Quad9 DoH/ }));
    // The strategy is the preset's until chosen here; Reset gives it back.
    const strategy = within(form).getByRole("group", { name: "How an upstream is picked" });
    expect(strategy).toHaveAttribute("data-live", "inherited");
    expect(strategy.parentElement).toHaveTextContent("From preset Cloudflare (cloudflare)");
    await user.click(within(strategy).getByRole("radio", { name: "In order" }));
    expect(within(form).getByRole("group", { name: "How an upstream is picked" })).toHaveAttribute("data-live", "override");
    expect(within(form).getByRole("button", { name: "Reset How an upstream is picked to Fastest from the preset Cloudflare" })).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The stored form: its own upstreams, the slots it leaves out, what it sets; never the members.
    expect(mutations(calls)[0]).toMatchObject({ method: "PUT", path: "/upstream-groups/cloudflare" });
    expect(mutations(calls)[0]!.body).toEqual({ id: "cloudflare", name: "Cloudflare", preset: { id: "cloudflare", params: {} }, strategy: "failover", upstreams: ["q9-doh"], exclude: ["dot-v6a", "dot-v6b"] });
  });

  it("takes a route through a saved proxy, warns about DNS over TLS through an HTTP proxy, and sends it as set here (#66)", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "GET", path: "/proxies", body: page([{ id: "relay", name: "Relay", protocol: "http", address: "192.0.2.12:3128" }]) }]);
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    await within(form).findByRole("list", { name: "Members from the preset" }, T);
    // Inherited: direct, from Picket's defaults.
    const route = within(form).getByRole("button", { name: "Route" });
    expect(route).toHaveTextContent("Direct connection (no proxy)");
    await user.click(route);
    const picker = within(await screen.findByRole("dialog", { name: "Choose a proxy" }, T));
    await user.type(picker.getByLabelText("Search proxies"), "rel");
    await user.click(picker.getByRole("button", { name: /Relay/ }));
    expect(within(form).getByRole("button", { name: "Route" })).toHaveTextContent("Relay");
    // Its members are DNS over TLS: an HTTP proxy may refuse port 853.
    expect(await within(form).findByText(/may be refused through this proxy while DNS over HTTPS works/, {}, T)).toBeInTheDocument();
    expect(within(form).getByText(/nothing connects directly instead/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "cloudflare", proxy: "relay" });
  });

  it("warns that removing the preset takes its members with it, and changes it after a preview (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstream-groups/quad9");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    await within(form).findByRole("list", { name: "Members from the preset" }, T);
    await user.click(await screen.findByRole("button", { name: "Remove preset" }, T));
    const remove = within(await screen.findByRole("dialog", { name: "Remove the preset?" }, T));
    await waitFor(() => expect(remove.getByText(/Its 2 members from the preset go with it/)).toHaveTextContent("Its 2 members from the preset go with it: Quad9 DoT 9.9.9.9, Quad9 DoT 149.112.112.112. Its own upstream stays."), T);
    await user.click(remove.getByRole("button", { name: "Keep the preset" }));
    await user.click(screen.getByRole("button", { name: "Change preset…" }));
    const change = within(await screen.findByRole("dialog", { name: "Change preset" }, T));
    await user.click(change.getByRole("radio", { name: "DNS over HTTPS" }));
    await waitFor(() => expect(change.getByText(/^Members:/)).toHaveTextContent("Members: 2 now → 4 from this preset (the members left out now are included again)."), T);
    await user.click(change.getByRole("button", { name: "Use this preset" }));
    await user.click(within(form).getByRole("button", { name: "Save upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "quad9", name: "Quad9", preset: { id: "quad9", params: { transport: "doh" } }, upstreams: ["q9-ecs"] });
  });

  it("a new group from a preset: its parameters, its members previewed, some left out, and only the stored form sent (#12)", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/new/upstream-group");
    const form = await screen.findByRole("form", { name: "New upstream group" }, T);
    await user.click(await within(form).findByRole("radio", { name: "NextDNS (nextdns)" }, T));
    // NextDNS asks for the profile; until then core cannot build its members.
    await user.type(within(form).getByLabelText(/^NextDNS profile ID/), "abc123");
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("NextDNS abc123");
    expect(within(form).getByLabelText("Id")).toHaveValue("nextdns-abc123");
    const members = await within(form).findByRole("list", { name: "Members from the preset" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")[0]).toHaveTextContent("v4aNextDNS DoT 45.90.28.0 · DNS over TLS · 45.90.28.0:853 · abc123.dns.nextdns.io"), T);
    await user.click(within(members).getByRole("button", { name: "Leave out NextDNS DoT 2a07:a8c1::" }));
    await user.click(within(form).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "nextdns-abc123", name: "NextDNS abc123", preset: { id: "nextdns", params: { profile: "abc123" } }, exclude: ["v6b"] });
    await waitFor(() => expect(router.state.location.pathname).toBe("/upstream-groups/nextdns-abc123"), T);
  });

  it("lists core's resolver, the cross-check, the DNSSEC audit and the dns lookup providers that name it, and what a change does to them (#11, #72)", async () => {
    const settings = fixtures["/settings"] as { settings: Rec };
    core([
      { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, resolver: { group: "cloudflare" }, crosscheck: { ...(settings.settings.crosscheck as Rec), enabled: true, group: "cloudflare" } } } },
      { method: "GET", path: "/lookup-providers", body: page([{ id: "cf-check", name: "Cloudflare check", module: "dns", config: { servers: { group: "cloudflare" } } }, { id: "other", name: "Other", module: "dns", config: { servers: { group: "quad9" } } }]) },
    ]);
    renderApp("/upstream-groups/cloudflare");
    const users = await screen.findByRole("list", { name: "What uses it" }, T);
    await waitFor(() => expect(within(users).getByRole("link", { name: "Cloudflare check" })).toHaveAttribute("href", "/lookup-providers/cf-check"), T);
    expect(users).toHaveTextContent(/Lookup provider\s*Cloudflare check\s*sends its verdict queries to it/);
    expect(within(users).getByRole("link", { name: "Core's resolver" })).toHaveAttribute("href", "/settings?tab=feeds");
    expect(within(users).getByRole("link", { name: "Cross-check" })).toHaveAttribute("href", "/settings?tab=dnssec");
    // The audit's group is Cloudflare's by default.
    expect(within(users).getByRole("link", { name: "DNSSEC audit" })).toHaveAttribute("href", "/settings?tab=dnssec");
    expect(within(users).queryByRole("link", { name: "Other" })).toBeNull();
    const form = screen.getByRole("form", { name: "Edit upstream group" });
    expect(form).toHaveTextContent("Core's resolver, Cross-check and DNSSEC audit use the changed upstreams on core as soon as the group is saved.");
    expect(form).toHaveTextContent("The lookup provider Cloudflare check asks the changed upstreams once core and the edges have the change");
  });

  it("never says nothing uses a group while the settings or the lookup providers are unread (#11)", async () => {
    const busy = () => reply(503, { error: { code: "busy", message: "core is busy" } });
    const spare = { groups: [{ id: "spare", name: "Spare", strategy: "failover", upstreams: ["router"] }] };
    const rowOnceFailed = async () => {
      const shown = renderApp("/upstreams");
      const table = await screen.findByRole("table", { name: "Upstream groups" }, T);
      const row = (await within(table).findByRole("link", { name: "Spare" }, T)).closest("tr") as HTMLElement;
      // Only once the read has failed does the row say what a failure leaves it saying.
      await waitFor(() => expect(shown.queryClient.getQueryCache().getAll().some((q) => q.state.status === "error")).toBe(true), T);
      expect(row).toHaveTextContent("Not known: part of the configuration could not be read");
      expect(row).not.toHaveTextContent("Not used");
      return shown;
    };
    core([{ method: "GET", path: "/lookup-providers", refuses: true, body: busy }], spare);
    (await rowOnceFailed()).unmount();
    core([{ method: "GET", path: "/settings", refuses: true, body: busy }], spare);
    const view = await rowOnceFailed();
    view.unmount();
    renderApp("/upstream-groups/spare");
    expect(await screen.findByText(/What uses it is not known: part of the configuration could not be read/, undefined, T)).toBeInTheDocument();
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    expect(form).toHaveTextContent("What uses this group (profiles, forward zones, core's resolver, the cross-check, the DNSSEC audit, lookup providers) is not known yet.");
    expect(form).not.toHaveTextContent("Nothing uses it");
  });

  it("warns, before saving, that core's resolver, the DNSSEC audit and a lookup provider would refuse a plain member or more than 8 (#11, #72)", async () => {
    const user = userEvent.setup();
    const settings = fixtures["/settings"] as { settings: Rec };
    const more = Array.from({ length: 4 }, (_, i) => ({ id: `extra-${i}`, name: `Extra ${i}`, protocol: "dot", ip: `9.9.9.${10 + i}`, port: 853, tls_host: "dns.example", path: null, operator: "example", trust_store: null }));
    core(
      [
        { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, resolver: { group: "cloudflare" } } } },
        { method: "GET", path: "/lookup-providers", body: page([{ id: "cf-check", name: "Cloudflare check", module: "dns", config: { servers: { group: "cloudflare" } } }]) },
      ],
      { upstreams: more },
    );
    renderApp("/upstream-groups/cloudflare");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    const members = await within(form).findByRole("list", { name: "Members from the preset" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")).toHaveLength(5), T);
    expect(within(form).queryByText("Core refuses these upstreams for what uses this group")).toBeNull();
    for (const u of more) {
      await user.click(within(form).getByRole("combobox", { name: /Your own upstreams/ }));
      await user.click(await screen.findByRole("option", { name: new RegExp(`^${u.name} `) }, T));
    }
    const warning = (await within(form).findByText("Core refuses these upstreams for what uses this group", undefined, T)).closest("[data-slot=attention]") as HTMLElement;
    expect(warning).toHaveTextContent("Core's resolver uses this group, and it has 9 upstreams; at most 8 are taken");
    // The audit asks the Cloudflare group by default.
    expect(warning).toHaveTextContent("The DNSSEC audit uses this group, and it has 9 upstreams; at most 8 are taken");
    expect(warning).toHaveTextContent("The lookup provider Cloudflare check sends its verdict queries to this group, and it has 9 upstreams; at most 8 are taken");
  });

  it("a group of its own upstreams orders them, refuses a mix of encrypted and plain in place, and saves the order", async () => {
    const user = userEvent.setup();
    const extra = [2, 3].map((n) => ({ ...LOCAL, id: `router-${n}`, name: `Router ${n}`, ip: `192.168.1.${n}` }));
    const { calls } = core([], { upstreams: extra, groups: [{ id: "lan", name: "LAN", upstreams: ["router", "router-2", "router-3"] }] });
    renderApp("/upstream-groups/lan");
    const form = await screen.findByRole("form", { name: "Edit upstream group" }, T);
    const members = () => within(within(form).getByRole("list", { name: /Upstreams in this group/ })).getAllByRole("listitem");
    await waitFor(() => expect(members()).toHaveLength(3), T);
    expect(within(form).queryByRole("list", { name: "Members from the preset" })).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Move Router down" }));
    expect(members()[1]).toHaveTextContent("Router");
    await user.click(within(form).getByRole("button", { name: "Remove Router 3 from the group" }));
    expect(members()).toHaveLength(2);
    await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
    expect(await screen.findByRole("option", { name: /^Quad9 ECS .*this group is plain/ }, T)).toHaveAttribute("aria-disabled", "true");
    await user.keyboard("{Escape}");
    // In order: the list says so, numbered.
    await user.click(within(form).getByRole("radio", { name: "In order" }));
    expect(within(form).getByRole("list", { name: "Upstreams in this group, in the order they are tried" })).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Save upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toEqual({ id: "lan", name: "LAN", preset: null, strategy: "failover", upstreams: ["router-2", "router"] });
  });

  it("keeps the keyboard focus in its list of upstreams when one is moved or removed", async () => {
    const user = userEvent.setup();
    const extra = [2, 3, 4, 5].map((n) => ({ ...LOCAL, id: `router-${n}`, name: `Router ${n}`, ip: `192.168.1.${n}` }));
    core([], { upstreams: extra, groups: [{ id: "lan", name: "LAN", upstreams: ["router", ...extra.map((u) => u.id)] }] });
    renderApp("/upstream-groups/lan");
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
    expect(await within(form).findByRole("radio", { name: "Start empty" }, T)).toBeChecked();
    await user.type(within(form).getByLabelText(/^Name/), "Local DNS");
    await user.click(within(form).getByRole("button", { name: "Create upstream group" }));
    expect(await screen.findByText("A group needs at least one upstream.", { selector: "[role=alert]" }, T)).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(form).getByRole("combobox", { name: /Upstreams/ }));
    await user.click(await screen.findByRole("option", { name: /Router \(Plain DNS \(UDP\)\)/ }, T));
    await user.click(within(form).getByRole("button", { name: "Create upstream group" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/upstream-groups" });
    expect(mutations(calls)[0]!.body).toEqual({ id: "local-dns", name: "Local DNS", preset: null, upstreams: ["router"] });
  });
});

describe("a forward zone", () => {
  it("says it routes nothing until a profile lists it, and is created with the id its zone gives", async () => {
    const user = userEvent.setup();
    // A plain group of the router beside the encrypted ones, and a group that mixes the two.
    const { calls } = core([], { groups: [{ id: "lan-dns", name: "LAN DNS", upstreams: ["router"] }, { id: "mixed", name: "Mixed", upstreams: ["router", "q9-ecs"] }] });
    renderApp("/new/forward-zone");
    const form = await screen.findByRole("form", { name: "New forward zone" }, T);
    expect(within(form).getByText(/routes nothing until a profile lists it/)).toBeInTheDocument();
    await user.type(within(form).getByLabelText("Zone"), "Home.Lan.");
    await user.click(within(form).getByRole("button", { name: "Create forward zone" }));
    expect(await screen.findByText(/Write the zone in lowercase without a dot at the end/, { selector: "[role=alert]" }, T)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText("Zone"));
    await user.type(within(form).getByLabelText("Zone"), "home.lan");
    expect(within(form).getByLabelText("Id")).toHaveValue("home-lan");
    // The group is chosen in the searchable dialog, never a dropdown: plain and encrypted groups
    // are offered, a mixed one is listed with why it is not.
    expect(within(form).queryByRole("combobox", { name: "Upstream group" })).toBeNull();
    await user.click(within(form).getByRole("button", { name: "Upstream group" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    expect(dialog.getByRole("button", { name: "New upstream group" })).toBeEnabled();
    await waitFor(() => expect(dialog.getByRole("button", { name: /^LAN DNS lan-dns\s*1 upstream, plain DNS/ })).toBeEnabled(), T);
    expect(dialog.getByRole("button", { name: /^Quad9 quad9\s*3 upstreams, encrypted/ })).toBeEnabled();
    expect(dialog.getByRole("button", { name: /^Mixed mixed/ })).toBeDisabled();
    expect(dialog.getByRole("button", { name: /^Mixed mixed/ })).toHaveTextContent("not taken: it mixes plain and encrypted upstreams");
    await user.type(dialog.getByRole("textbox", { name: "Search upstream groups" }), "cloud");
    expect(dialog.queryByRole("button", { name: /^Quad9/ })).toBeNull();
    await user.click(dialog.getByRole("button", { name: /^Cloudflare cloudflare/ }));
    expect(screen.queryByRole("dialog", { name: "Choose an upstream group" })).toBeNull();
    // Chosen, the group is shown read-only with Change.
    const picker = within(form).getByRole("button", { name: "Upstream group" });
    expect(picker).toHaveTextContent("Change");
    expect(picker).toHaveAccessibleDescription(/^Cloudflare cloudflare\s*\d+ upstreams, encrypted/);
    await user.click(within(form).getByRole("radio", { name: "Use the profile's upstream group" }));
    await user.click(within(form).getByRole("button", { name: "Create forward zone" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]).toMatchObject({ method: "POST", path: "/forward-zones", body: { id: "home-lan", zone: "home.lan", group: "cloudflare", fallback: "default" } });
  });

  it("asks for a group before it is created, and the error summary lands on the picker", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/new/forward-zone");
    const form = await screen.findByRole("form", { name: "New forward zone" }, T);
    expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveTextContent("Choose an upstream group…");
    await user.type(within(form).getByLabelText("Zone"), "home.lan");
    await user.click(within(form).getByRole("button", { name: "Create forward zone" }));
    await waitFor(() => expect(document.querySelector("[data-slot=error-summary]")).not.toBeNull(), T);
    expect(within(document.querySelector("[data-slot=error-summary]") as HTMLElement).getByRole("link", { name: /Upstream group/ })).toHaveAttribute("href", `#${within(form).getByRole("button", { name: "Upstream group" }).id}`);
    expect(within(form).getByRole("button", { name: "Upstream group" })).toHaveAttribute("aria-invalid", "true");
    expect(mutations(calls)).toHaveLength(0);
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
    // #11, #72: core's resolver, the cross-check (on or off), the DNSSEC audit and dns lookup providers whose servers are the group.
    const more = { settings: { resolver: { group: "g" }, crosscheck: { enabled: false, group: "g" }, dnssec: { group: "g" } }, lookupProviders: [{ id: "lp", name: "LP", config: { servers: { group: "g" } } }, { id: "list", config: { servers: [{ ip: "9.9.9.9" }] } }] } as Parameters<typeof groupUsers>[3];
    expect(groupUsers("g", [], [], more).map((c) => `${c.kind} ${c.label}: ${c.effect}`)).toEqual([
      "Setting Core's resolver: looks up the servers of feeds and lookup providers through it",
      "Setting Cross-check: names it (the cross-check is off)",
      "Setting DNSSEC audit: asks it for the keys that sign audited answers",
      "Lookup provider LP: sends its verdict queries to it",
    ]);
    const off = { settings: { dnssec: { group: "g", audit: { enabled: false } } } } as Parameters<typeof groupUsers>[3];
    expect(groupUsers("g", [], [], off).map((c) => `${c.label}: ${c.effect}`)).toEqual(["DNSSEC audit: names it (the audit is off)"]);
    expect(groupUsers("other", [], [], more)).toEqual([]);
    expect(zoneUsers("z", [profile("p1", "g", ["z"]), profile("p2", "g")]).map((c) => c.label)).toEqual(["p1"]);
  });

  it("a listener is needed by a redirect only it serves", () => {
    const dns = (id: string, interfaces: string[]) => ({ id, proto: "dns", edges: ["e1"], interfaces }) as ListenerDef;
    const edge = { id: "e1", name: "gw", unifi: { redirect: { interfaces: ["br0"], ipv6: true } } } as EdgeView;
    const l = dns("dns-lan", ["br0", "br1"]);
    expect(listenerUsers(l, [l], [edge]).map((c) => c.label)).toEqual(["gw"]);
    // Another plain-DNS listener on the edge that accepts the redirected network takes over.
    expect(listenerUsers(l, [l, dns("dns-2", ["br0"])], [edge])).toEqual([]);
  });

  it("a group's transport is encrypted, plain, or a mix core refuses", () => {
    const all = [ups("t", "dot"), ups("h", "doh"), ups("u", "udp")];
    expect(groupTransport(["t", "h"], all)).toBe("encrypted");
    expect(groupTransport(["u"], all)).toBe("plain");
    expect(groupTransport(["t", "u"], all)).toBe("mixed");
    expect(groupTransport(["gone"], all)).toBe("unknown");
    expect(groupTransport([], all)).toBe("empty");
  });

  it("says why core's resolver, the cross-check, a dns lookup provider, a profile or a forward zone cannot use a group (#11)", () => {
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
    // A profile or a forward zone takes any group core takes: plain or encrypted, of any size.
    expect(forwardingGroupProblem(["u", "v"], all)).toBeNull();
    expect(forwardingGroupProblem(["t", "h"], all)).toBeNull();
    expect(forwardingGroupProblem(nine, all)).toBeNull();
    expect(forwardingGroupProblem(["t", "u"], all)).toBe("it mixes plain and encrypted upstreams");
    expect(forwardingGroupProblem(["gone"], all)).toBe("it lists an upstream that does not exist");
    expect(forwardingGroupProblem([], all)).toBe("it has no upstreams");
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
