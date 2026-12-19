// The preset picker (decision record 0220): the presets of a page's kind, opened by its Presets
// button or by a "Preset: X (`id`)" badge, each with what it is, what uses it, how to start from
// it, and its parameters and what it sets (previewed through core's draft endpoints) in Details.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { W5 } from "@/test/core-w5";
import { T, entityStore, type Rec } from "@/test/helpers";
import { lookupCore } from "@/test/lookup-core";
import { mockApi, mutations } from "@/test/mock-api";
import { netCore } from "@/test/net-core";
import { SYSTEM_GROUP } from "@/test/net-model";
import { renderApp } from "@/test/render";

const ECS = { id: "q9-ecs", name: "Quad9 ECS", preset: { id: "quad9", params: {} }, ip: "9.9.9.11", tls_host: "dns11.quad9.net" };
const QUAD9 = { id: "quad9", name: "Quad9", preset: { id: "quad9", params: {} } };

function core() {
  const net = netCore([ECS], [SYSTEM_GROUP, QUAD9]);
  const providers = lookupCore([(W5["/lookup-providers/q9/resolved"] as { stored: Rec }).stored]);
  const hagezi = mockApi().fixtures["/feed-providers/hagezi"] as Rec;
  const feedProviders = entityStore("feed-providers", [{ ...hagezi, preset: { id: "hagezi" } }]);
  return mockApi([...net.routes, ...providers.routes, ...feedProviders.routes]);
}

/** The open picker's entry of a preset, by its anchor (where badges lead). */
async function entry(anchor: string): Promise<HTMLElement> {
  await waitFor(() => expect(document.getElementById(anchor)).not.toBeNull(), T);
  return document.getElementById(anchor)!;
}

describe("the preset picker", () => {
  it.each([
    ["/upstreams", "Presets for upstreams", ["Cloudflare cloudflare", "Cloudflare Security cloudflare-security", "Quad9 quad9", "NextDNS nextdns", "Cloudflare cloudflare", "Cloudflare Security cloudflare-security", "Quad9 quad9", "NextDNS nextdns"]],
    ["/lookup-providers", "Presets for lookup providers", ["Quad9 quad9", "Cloudflare Security cloudflare-security", "NextDNS nextdns"]],
    ["/feeds", "Presets for manual lists", ["Private IPv4 (DNS rebinding) private-ipv4", "Private IPv6 (DNS rebinding) private-ipv6"]],
  ])("opens from the Presets button of %s, with that page's presets", async (path, title, presets) => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp(path);
    await user.click((await screen.findAllByRole("link", { name: "Presets" }, T))[0]!);
    const picker = await screen.findByRole("dialog", { name: title }, T);
    await waitFor(() => expect(within(picker).getAllByRole("heading", { level: 4 }).map((h) => h.textContent.trim())).toEqual(presets), T);
    // Back, or Close, leaves the page as it was, with the focus on the button.
    await user.click(within(picker).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(router.state.location.href).toBe(path);
    expect(screen.getAllByRole("link", { name: "Presets" })[0]).toHaveFocus();
  });

  it("has the presets that make a provider on Feed providers, and says where the others are", async () => {
    core();
    renderApp("/feed-providers?presets=all");
    const picker = await screen.findByRole("dialog", { name: "Presets for feed providers" }, T);
    await entry("feed-hagezi");
    // The captured core ships five of them, and two that make a manual list.
    expect(within(picker).getAllByRole("heading", { level: 4 })).toHaveLength(5);
    expect(document.getElementById("feed-private-ipv4")).toBeNull();
    expect(within(picker).getByRole("link", { name: "Feeds" })).toHaveAttribute("href", "/feeds?presets=all");
  });

  it("says what each group preset is and uses it, and previews its members in Details", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/upstreams?presets=all");
    const cloudflare = await entry("group-cloudflare");
    expect(cloudflare).toHaveTextContent("1.1.1.1 and 1.0.0.1 over IPv4 and IPv6");
    await waitFor(() => expect(within(cloudflare).getByRole("link", { name: "group Cloudflare" })).toHaveAttribute("href", "/upstream-groups/cloudflare"), T);
    expect(within(cloudflare).getByRole("link", { name: "Use the preset Cloudflare" })).toHaveAttribute("href", "/new/upstream-group?preset=cloudflare");
    // What a preset sets is asked of core only once its details are opened.
    expect(calls.some((c) => c.path === "/upstream-group-drafts/resolve")).toBe(false);
    await user.click(within(cloudflare).getByRole("button", { name: "Details of the preset Cloudflare" }));
    expect(cloudflare).toHaveTextContent("No parameters.");
    const members = await within(cloudflare).findByRole("list", { name: "Members it gives" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")[0]).toHaveTextContent("dot-v4aDNS over TLS · 1.1.1.1:853 · one.one.one.one"), T);
    expect(within(members).getAllByRole("listitem")[4]).toHaveTextContent("doh-v4aDNS over HTTPS · 1.1.1.1:443 · cloudflare-dns.com");
    expect(cloudflare).toHaveTextContent("Fastest");
    // NextDNS needs a profile ID: no members until one is typed.
    const nextdns = await entry("group-nextdns");
    expect(nextdns).toHaveTextContent("Nothing names it.");
    await user.click(within(nextdns).getByRole("button", { name: "Details of the preset NextDNS" }));
    expect(nextdns).toHaveTextContent("Type a profile ID to see the members it gives.");
    await user.type(within(nextdns).getByLabelText("Preview with the NextDNS profile ID"), "abc123");
    await waitFor(() => expect(within(within(nextdns).getByRole("list", { name: "Members it gives" })).getAllByRole("listitem")[0]).toHaveTextContent("abc123.dns.nextdns.io"), T);
    // Reading it changes nothing.
    expect(mutations(calls)).toHaveLength(0);
  });

  it("says what an upstream preset sets, its parameters, and counts the members of groups that name it", async () => {
    core();
    renderApp("/upstreams?presets=upstream-quad9");
    const quad9 = await entry("upstream-quad9");
    // The address names it: its details are open.
    await waitFor(() => expect(quad9).toHaveTextContent("IP address: 9.9.9.9"), T);
    expect(quad9).toHaveTextContent("TLS name: dns.quad9.net");
    expect(quad9).toHaveTextContent("Block page addresses: none");
    expect(quad9).toHaveTextContent(/address\s*· one of v4a \(first IPv4 address\)/);
    expect(within(quad9).getByRole("link", { name: "upstream Quad9 ECS" })).toHaveAttribute("href", "/upstreams/q9-ecs");
    expect(within(quad9).getByRole("link", { name: "Use the preset Quad9" })).toHaveAttribute("href", "/new/upstream?preset=quad9");
    expect(await entry("upstream-cloudflare")).toHaveTextContent("5 members of groups' presets");
  });

  it("says what a feed preset installs, and what installing one made", async () => {
    core();
    renderApp("/feed-providers?presets=feed-hagezi");
    const hagezi = await entry("feed-hagezi");
    expect(hagezi).toHaveTextContent(/A feed provider \(github\) with 2 feeds: HaGeZi Threat Intelligence Feeds, HaGeZi Multi ULTIMATE/);
    expect(hagezi).toHaveTextContent("In the bundle block-common");
    await waitFor(() => expect(within(hagezi).getByRole("link", { name: /^feed provider / })).toHaveAttribute("href", "/feed-providers/hagezi"), T);
    expect(await entry("feed-oisd-big")).toHaveTextContent("Nothing names it.");
  });

  it("installs a manual list from Feeds", async () => {
    const user = userEvent.setup();
    core();
    const { calls } = mockApi([{ method: "POST", path: "/feed-presets/private-ipv4", body: { provider: null, feeds: ["private-ipv4"], created: true, bundle_added: true, file_restored: false } }]);
    renderApp("/feeds?presets=all");
    const preset = await entry("feed-private-ipv4");
    await user.click(within(preset).getByRole("button", { name: /^Install Private IPv4/ }));
    await waitFor(() => expect(within(preset).getByRole("link", { name: "private-ipv4" })).toHaveAttribute("href", "/feeds/private-ipv4"), T);
    expect(mutations(calls).map((c) => c.path)).toEqual(["/feed-presets/private-ipv4"]);
  });

  it("still says what an install did, or why it failed, once the picker was closed meanwhile", async () => {
    const user = userEvent.setup();
    core();
    let refuse: (body: Rec) => void = () => undefined;
    const answer = new Promise<Rec>((resolve) => (refuse = resolve));
    mockApi([{ method: "POST", path: "/feed-presets/private-ipv4", status: 422, body: () => answer }]);
    renderApp("/feeds?presets=all");
    await user.click(within(await entry("feed-private-ipv4")).getByRole("button", { name: /^Install Private IPv4/ }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    refuse({ error: { code: "invalid", message: "the bundle takes no more feeds" } });
    await user.click((await screen.findAllByRole("link", { name: "Presets" }, T))[0]!);
    expect(await within(await entry("feed-private-ipv4")).findByRole("alert", undefined, T)).toHaveTextContent("Not installed: the bundle takes no more feeds");
  });

  it.each([
    ["/upstream-groups/quad9", "Quad9 (quad9)", "/upstreams", "group-quad9", "IP"],
    ["/lookup-providers", "Quad9 (quad9)", "/lookup-providers", "lookup-dns-quad9", "Category: Security"],
    ["/lookup-providers/q9", "Quad9 (quad9)", "/lookup-providers", "lookup-dns-quad9", "Rules: 4 entries"],
    ["/feed-providers?q=hagezi", "HaGeZi Threat Intelligence Feeds and Multi ULTIMATE (hagezi)", "/feed-providers", "feed-hagezi", "2 feeds"],
    ["/feed-providers/hagezi", "HaGeZi Threat Intelligence Feeds and Multi ULTIMATE (hagezi)", "/feed-providers", "feed-hagezi", "2 feeds"],
  ])("is where a preset badge on %s leads, at the preset's entry with its details open", async (path, preset, page, anchor, says) => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp(path);
    await user.click((await screen.findAllByRole("link", { name: `Preset: ${preset}` }, T))[0]!);
    await waitFor(() => expect(router.state.location.pathname).toBe(page), T);
    // On the page itself, what the list was filtered by stays.
    expect(router.state.location.search).toEqual({ presets: anchor, ...(path.includes("?q=") ? { q: "hagezi" } : {}) });
    const at = await entry(anchor);
    await waitFor(() => expect(at).toHaveTextContent(says), T);
    expect(within(at).getByRole("button", { name: /^Details/ })).toHaveAttribute("aria-expanded", "true");
  });

  it("starts a group and an upstream on the preset the address names, and refuses one the release lacks", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const { router } = renderApp("/new/upstream-group?preset=quad9");
    const group = await screen.findByRole("form", { name: "New upstream group" }, T);
    expect(await within(group).findByRole("radio", { name: "Quad9 (quad9)" }, T)).toBeChecked();
    expect(within(group).getByLabelText(/^Name/)).toHaveValue("Quad9");
    // Nothing was changed yet, so leaving asks nothing.
    await router.navigate({ to: "/new/upstream", search: { preset: "nope" } });
    const upstream = await screen.findByRole("form", { name: "New upstream" }, T);
    await user.type(within(upstream).getByLabelText(/^Name/), "Mine");
    await user.click(within(upstream).getByRole("button", { name: "Create upstream" }));
    expect((await screen.findAllByText(/This release has no preset nope/, undefined, T)).length).toBeGreaterThan(0);
    expect(mutations(calls)).toHaveLength(0);
  });
});
