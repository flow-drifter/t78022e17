// #66: an HTTP lookup provider's routes in its editor: its own proxy (the searchable picker,
// where its value comes from, and Reset), the DNS group its names resolve through when it has
// none, and what a save sends.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LOOKUP_LAYERS, intentOf } from "@/features/lists/inherit";
import { entityStore } from "@/test/helpers";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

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
    // What a save sends: the route as set here, never a managed field.
    expect(LOOKUP_LAYERS.managed).not.toContain("proxy");
    expect(intentOf({ id: "risk", name: "Risk", module: "http_json", proxy: "egress", preset: null }, ["proxy"], LOOKUP_LAYERS)).toMatchObject({ proxy: "egress" });
  });
});
