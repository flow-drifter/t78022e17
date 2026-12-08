// #66: an HTTP lookup provider's routes in its editor: its own proxy (the searchable picker,
// where its value comes from, and Reset), the DNS group its names resolve through when it has
// none, and what a save sends.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LOOKUP_LAYERS, intentOf } from "@/features/lists/inherit";
import { entityStore } from "@/test/helpers";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import fixtures from "@/test/fixtures/core.json";

const T = { timeout: 8000 };

describe("an HTTP lookup provider's routes", () => {
  it("shows the effective proxy, sets one here with Reset back to direct, and leaves the DNS group out while it has one", async () => {
    const user = userEvent.setup();
    const proxies = entityStore("proxies", [{ id: "egress", name: "Egress", protocol: "http", address: "192.0.2.12:3128" }]);
    mockApi(proxies.routes);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "Risk");
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "http_json" }));
    // Direct by default, and its names resolve through the inherited group.
    const proxy = await within(form).findByRole("button", { name: "Proxy" }, T);
    expect(proxy).toHaveTextContent("Direct connection (no proxy)");
    expect(within(form).getByText(/Inherited: core's resolver on core, the default profile's group on an edge/)).toBeInTheDocument();
    await user.click(proxy);
    const picker = within(await screen.findByRole("dialog", { name: "Choose a proxy" }, T));
    await user.type(picker.getByLabelText("Search proxies"), "egr");
    await user.click(picker.getByRole("button", { name: /Egress/ }));
    expect(within(form).getByRole("button", { name: "Proxy" })).toHaveTextContent("Egress");
    // The proxy resolves its names: no DNS group is offered.
    expect(within(form).queryByText(/Inherited: core's resolver on core/)).toBeNull();
    // Set here, with Reset back to direct.
    await user.click(within(form).getByRole("button", { name: /^Reset Proxy/ }));
    expect(within(form).getByRole("button", { name: "Proxy" })).toHaveTextContent("Direct connection (no proxy)");
    // Choosing the dns module drops the HTTP routes set here (core refuses them on it); back on
    // an HTTP module they start direct again.
    await user.click(within(form).getByRole("button", { name: "Proxy" }));
    const again = within(await screen.findByRole("dialog", { name: "Choose a proxy" }, T));
    await user.click(again.getByRole("button", { name: /Egress/ }));
    expect(within(form).getByRole("button", { name: "Proxy" })).toHaveTextContent("Egress");
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "dns" }));
    expect(within(form).queryByRole("button", { name: "Proxy" })).toBeNull();
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "http_json" }));
    expect(await within(form).findByRole("button", { name: "Proxy" }, T)).toHaveTextContent("Direct connection (no proxy)");
    // What a save sends: the route as set here, never a managed field.
    expect(LOOKUP_LAYERS.managed).not.toContain("proxy");
    expect(intentOf({ id: "risk", name: "Risk", module: "http_json", proxy: "egress", preset: null }, ["proxy"], LOOKUP_LAYERS)).toMatchObject({ proxy: "egress" });
  });

  it("shows the effective route of the group its names resolve through, inherited or chosen, and of a dns provider's servers' group", async () => {
    const user = userEvent.setup();
    const cloudflare = fixtures["/upstream-groups"].items[0]!;
    const routed = { ...cloudflare, id: "routed-dns", name: "Routed DNS", preset: null, members: [], proxy: "egress" };
    const groups = entityStore("upstream-groups", [cloudflare, routed]);
    const proxies = entityStore("proxies", [{ id: "egress", name: "Egress", protocol: "http", address: "192.0.2.12:3128" }]);
    const settings = fixtures["/settings"];
    mockApi([
      ...groups.routes,
      ...proxies.routes,
      { method: "GET", path: "/settings", body: { ...settings, settings: { ...settings.settings, resolver: { group: "routed-dns" } } } },
    ]);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "Risk");
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "http_json" }));
    // Inherited: core's resolver group and its proxy, the default profile's group, direct.
    const routes = () => [...form.querySelectorAll("[data-slot=effective-route]")].map((e) => e.textContent);
    await waitFor(() => expect(routes().join(" ")).toMatch(/On core its names resolve through core's resolver group routed-dns, through proxy Egress \(egress\)\. On an edge they resolve through the default profile's group cloudflare, directly\./), T);
    // Chosen: the chosen group's route, here and on edges.
    await user.click(within(form).getByRole("button", { name: /Names resolve through/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose an upstream group" }, T));
    await user.click(await dialog.findByRole("button", { name: /^Routed DNS routed-dns/ }, T));
    await waitFor(() => expect(routes()).toEqual(["Its names resolve through the group's upstreams through proxy Egress (egress)."]), T);
    // Its own proxy: the proxy resolves its names, no group is used.
    await user.click(within(form).getByRole("button", { name: "Proxy" }));
    const picker = within(await screen.findByRole("dialog", { name: "Choose a proxy" }, T));
    await user.click(picker.getByRole("button", { name: /Egress/ }));
    expect(routes()).toEqual(["Its names: resolved by proxy egress, never by a DNS group."]);
    // Reset to direct: the chosen group's route again.
    await user.click(within(form).getByRole("button", { name: /^Reset Proxy/ }));
    expect(routes()).toEqual(["Its names resolve through the group's upstreams through proxy Egress (egress)."]);
    // Reset the group: inherited again.
    await user.click(within(form).getByRole("button", { name: "Inherit again" }));
    await waitFor(() => expect(routes().join(" ")).toMatch(/^On core its names resolve through core's resolver group routed-dns/), T);
    // What a save sends: the group chosen here, never the route it shows.
    expect(intentOf({ id: "risk", name: "Risk", module: "http_json", dns_group: "routed-dns", preset: null }, ["dns_group"], LOOKUP_LAYERS)).toMatchObject({ dns_group: "routed-dns" });
  });
});
