// The Presets page (#12): every preset the release ships, by kind, with its parameters, what it
// sets (previewed through core's draft endpoints) and what names it; every "Preset: X (`id`)"
// badge links to its entry here.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { W5 } from "@/test/core-w5";
import { T, entityStore, tab, type Rec } from "@/test/helpers";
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

/** A preset's entry on the page, by its anchor (where badges link). */
const entry = (anchor: string) => document.getElementById(anchor) as HTMLElement;

describe("the Presets page", () => {
  it("is in the sidebar and lists the group presets first, each with its parameters, its members previewed and what names it", async () => {
    const { calls } = core();
    renderApp("/presets");
    expect(await screen.findByRole("heading", { level: 1, name: "Presets" }, T)).toBeInTheDocument();
    expect(within(screen.getAllByRole("navigation")[0]!).getByRole("link", { name: "Presets" })).toHaveAttribute("href", "/presets");
    expect(tab(/^Upstream groups/)).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(entry("group-cloudflare")).not.toBeNull(), T);
    const cloudflare = entry("group-cloudflare");
    expect(within(cloudflare).getByRole("heading", { name: "Preset: Cloudflare (cloudflare)" })).toBeInTheDocument();
    expect(cloudflare).toHaveTextContent("No parameters.");
    // Its members, as core builds them for a draft group with its default parameters.
    const members = await within(cloudflare).findByRole("list", { name: "Members it gives" }, T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")).toHaveLength(5), T);
    await waitFor(() => expect(within(members).getAllByRole("listitem")[0]).toHaveTextContent("dot-v4aDNS over TLS · 1.1.1.1:853 · one.one.one.one"), T);
    expect(within(members).getAllByRole("listitem")[4]).toHaveTextContent("doh-v4aDNS over HTTPS · 1.1.1.1:443 · cloudflare-dns.com");
    expect(cloudflare).toHaveTextContent("Fastest");
    // What names it, from the groups' own preset fields.
    expect(within(cloudflare).getByRole("link", { name: "group Cloudflare" })).toHaveAttribute("href", "/upstream-groups/cloudflare");
    // Quad9 takes a transport.
    const quad9 = entry("group-quad9");
    expect(quad9).toHaveTextContent(/transport\s*· one of dot \(DNS over TLS\), doh \(DNS over HTTPS\)\s*· default dot/);
    expect(within(quad9).getByRole("link", { name: "group Quad9" })).toBeInTheDocument();
    // NextDNS needs a profile ID: no members until one is typed.
    const nextdns = entry("group-nextdns");
    expect(nextdns).toHaveTextContent("Type a profile ID to see the members it gives.");
    expect(nextdns).toHaveTextContent("Nothing names it.");
    await userEvent.setup().type(within(nextdns).getByLabelText("Preview with the NextDNS profile ID"), "abc123");
    await waitFor(() => expect(within(within(nextdns).getByRole("list", { name: "Members it gives" })).getAllByRole("listitem")[0]).toHaveTextContent("abc123.dns.nextdns.io"), T);
    // Reading it changes nothing.
    expect(mutations(calls)).toHaveLength(0);
  });

  it("lists the upstream presets with what each sets and the upstreams that name them", async () => {
    core();
    renderApp("/presets?tab=upstreams");
    await waitFor(() => expect(entry("upstream-quad9")).not.toBeNull(), T);
    const quad9 = entry("upstream-quad9");
    await waitFor(() => expect(quad9).toHaveTextContent("IP address: 9.9.9.9"), T);
    expect(quad9).toHaveTextContent("TLS name: dns.quad9.net");
    expect(quad9).toHaveTextContent("Block page addresses: none");
    expect(quad9).toHaveTextContent(/address\s*· one of v4a \(first IPv4 address\)/);
    expect(within(quad9).getByRole("link", { name: "upstream Quad9 ECS" })).toHaveAttribute("href", "/upstreams/q9-ecs");
    // A group's members are built from upstream presets too: counted, not listed one by one.
    expect(entry("upstream-cloudflare")).toHaveTextContent("5 members of groups' presets");
  });

  it("lists each lookup module's presets with what each builds, and the providers that name them", async () => {
    core();
    renderApp("/presets?tab=lookup");
    await waitFor(() => expect(entry("lookup-dns-quad9")).not.toBeNull(), T);
    const quad9 = entry("lookup-dns-quad9");
    await waitFor(() => expect(quad9).toHaveTextContent("Category: Security"), T);
    expect(quad9).toHaveTextContent("Rules: 4 entries");
    expect(quad9).toHaveTextContent("Servers: an upstream group the provider names");
    expect(within(quad9).getByRole("link", { name: "lookup provider q9" })).toHaveAttribute("href", "/lookup-providers/q9");
    expect(entry("lookup-dns-nextdns")).toHaveTextContent("Nothing names it.");
  });

  it("lists the feed presets with what each installs, and what installing one made", async () => {
    core();
    renderApp("/presets?tab=feeds");
    await waitFor(() => expect(entry("feed-hagezi")).not.toBeNull(), T);
    const hagezi = entry("feed-hagezi");
    expect(hagezi).toHaveTextContent(/A feed provider \(github\) with 2 feeds: HaGeZi Threat Intelligence Feeds, HaGeZi Multi ULTIMATE/);
    expect(hagezi).toHaveTextContent("In the bundle block-common");
    await waitFor(() => expect(within(hagezi).getByRole("link", { name: /^feed provider / })).toHaveAttribute("href", "/feed-providers/hagezi"), T);
    expect(entry("feed-oisd-big")).toHaveTextContent("Nothing names it.");
  });

  it("is where a preset badge leads, at the preset's own entry", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/upstream-groups/quad9");
    // The header's badge.
    await user.click((await screen.findAllByRole("link", { name: "Preset: Quad9 (quad9)" }, T))[0]!);
    await waitFor(() => expect(router.state.location.pathname).toBe("/presets"), T);
    expect(router.state.location.hash).toBe("group-quad9");
    expect(tab(/^Upstream groups/)).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(entry("group-quad9")).not.toBeNull(), T);
  });

  it.each([
    ["/lookup-providers", "Quad9 (quad9)", "lookup-dns-quad9", /^Lookup providers/],
    ["/lookup-providers/q9", "Quad9 (quad9)", "lookup-dns-quad9", /^Lookup providers/],
    ["/feed-providers", "HaGeZi Threat Intelligence Feeds and Multi ULTIMATE (hagezi)", "feed-hagezi", /^Feed providers/],
    ["/feed-providers/hagezi", "HaGeZi Threat Intelligence Feeds and Multi ULTIMATE (hagezi)", "feed-hagezi", /^Feed providers/],
  ])("is where a provider's badge on %s leads, at its preset's entry", async (path, preset, anchor, kind) => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp(path);
    await user.click(await screen.findByRole("link", { name: `Preset: ${preset}` }, T));
    await waitFor(() => expect(router.state.location.pathname).toBe("/presets"), T);
    expect(router.state.location.hash).toBe(anchor);
    expect(tab(kind)).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(entry(anchor)).not.toBeNull(), T);
  });
});
