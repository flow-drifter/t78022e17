import { expect, it } from "vitest";
import { screen, within, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { entityStore } from "@/test/helpers";
import { type Call, mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";

it("creates, edits and removes an unused proxy through the management page", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", []);
  mockApi(store.routes);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "New proxy" }));
  const dialog = within(screen.getByRole("dialog"));
  await user.type(dialog.getByLabelText(/^Name/), "Feed relay");
  await user.click(dialog.getByRole("combobox", { name: "Protocol" }));
  await user.click(await screen.findByRole("option", { name: "HTTPS" }));
  await user.type(dialog.getByLabelText("TLS server name"), "proxy.example.com");
  await user.type(dialog.getByLabelText(/^Proxy address/), "192.0.2.18:1080");
  await user.click(dialog.getByRole("switch", { name: "Proxy authentication" }));
  await user.type(dialog.getByRole("textbox", { name: /^Username/ }), "a:b");
  expect(dialog.getByText(/cannot contain colons/)).toBeVisible();
  expect(dialog.getByRole("button", { name: "Create proxy" })).toBeDisabled();
  await user.click(dialog.getByRole("switch", { name: "Proxy authentication" }));
  await user.click(dialog.getByRole("button", { name: "Create proxy" }));
  expect(await screen.findByText("192.0.2.18:1080")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Edit" }));
  expect(screen.getByLabelText("TLS server name")).toHaveValue("proxy.example.com");
  await user.click(screen.getByRole("combobox", { name: "Protocol" }));
  await user.click(await screen.findByRole("option", { name: "HTTP" }));
  expect(screen.queryByLabelText("TLS server name")).toBeNull();
  const address = within(screen.getByRole("dialog")).getByLabelText(/^Proxy address/);
  await user.clear(address);
  await user.type(address, "192.0.2.19:1080");
  await user.click(screen.getByRole("button", { name: "Save proxy" }));
  expect(await screen.findByText("192.0.2.19:1080")).toBeVisible();
  expect(store.list()[0]).not.toHaveProperty("tls_server_name");
  await user.click(screen.getByRole("button", { name: "Delete" }));
  await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete proxy" }));
  await waitFor(() => expect(store.list()).toHaveLength(0));
});

it("searches routes and creates one without submitting the provider form", async () => {
  const user = userEvent.setup();
  const routes = entityStore("proxies", [{ id: "west", name: "West egress", address: "192.0.2.12:1080" }]);
  const { calls } = mockApi(routes.routes);
  renderApp("/new/feed-provider?start=module");
  await user.click(await screen.findByRole("button", { name: "Proxy" }));
  const picker = within(screen.getByRole("dialog"));
  await user.type(picker.getByLabelText("Search proxies"), "direct");
  expect(picker.getByRole("button", { name: "Direct connection (no proxy)" })).toBeVisible();
  await user.clear(picker.getByLabelText("Search proxies"));
  await user.type(picker.getByLabelText("Search proxies"), "west");
  await user.click(picker.getByRole("button", { name: /West egress/ }));
  expect(screen.getByRole("button", { name: "Proxy" })).toHaveTextContent("West egress");
  await user.click(screen.getByRole("button", { name: "Proxy" }));
  await user.click(screen.getByRole("button", { name: "New proxy" }));
  const editor = within(screen.getByRole("dialog"));
  await user.type(editor.getByLabelText(/^Name/), "New route");
  await user.type(editor.getByLabelText(/^Proxy address/), "192.0.2.21:1080");
  await user.click(editor.getByRole("button", { name: "Create proxy" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Proxy" })).toHaveTextContent("New route"));
  expect(calls.some((c) => c.method === "POST" && c.path === "/feed-providers")).toBe(false);
});


const globalAuth = {
  username_secret: "${secret:feed-user}",
  password_secret: "${secret:feed-password}",
};
const relay = { id: "relay", name: "Egress", address: "192.0.2.12:1080", authentication: globalAuth };

it("switches an existing proxy between a typed username and a stored secret, and keeps the password a secret", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [relay]);
  const items = ["feed-user", "feed-password"].map((name) => ({ name, has_value: true, reference: `\${secret:${name}}` }));
  mockApi([...store.routes, { method: "GET", path: "/secrets", body: { items } }]);
  renderApp("/proxies");

  await user.click(await screen.findByRole("button", { name: "Edit" }));
  let dialog = within(screen.getByRole("dialog"));
  // The chosen secrets read as their names, each with Change; never as the reference or a dropdown.
  expect(dialog.getByRole("button", { name: "Change the secret for Username" })).toHaveAccessibleDescription(/feed-user/);
  expect(dialog.getByRole("button", { name: "Change the secret for Password" })).toHaveAccessibleDescription(/feed-password/);
  expect(dialog.queryByRole("combobox", { name: /Username|Password/ })).toBeNull();
  expect(screen.getByRole("dialog").textContent).not.toContain("${secret");
  // A required password has no Remove.
  expect(dialog.queryByRole("button", { name: "Remove the secret from Password" })).toBeNull();
  await user.click(dialog.getByRole("button", { name: "Type a value instead" }));
  await user.type(dialog.getByRole("textbox", { name: /^Username/ }), "feed-reader");
  await user.click(dialog.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]?.authentication).toEqual({ username: "feed-reader", password_secret: globalAuth.password_secret }));

  await user.click(screen.getByRole("button", { name: "Edit" }));
  dialog = within(screen.getByRole("dialog", { name: "Edit proxy" }));
  expect(dialog.getByRole("textbox", { name: /^Username/ })).toHaveValue("feed-reader");
  await user.click(dialog.getByRole("button", { name: "Use a secret for Username" }));
  const picker = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
  // A required username offers no "No secret".
  expect(picker.queryByRole("button", { name: /^No secret/ })).toBeNull();
  await user.click(picker.getByRole("button", { name: /feed-user/ }));
  expect(dialog.getByRole("button", { name: "Change the secret for Username" })).toBeVisible();
  await user.click(dialog.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]?.authentication).toEqual(globalAuth));
});

it("says the secrets cannot be read in the picker, with Retry, and keeps the chosen ones", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [relay]);
  mockApi([...store.routes, { method: "GET", path: "/secrets", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "Secrets unavailable" } }) }]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByRole("button", { name: "Change the secret for Password" })).toHaveAccessibleDescription(/feed-password/);
  expect(screen.queryByText(/not stored|not found/i)).toBeNull();
  await user.click(dialog.getByRole("button", { name: "Change the secret for Password" }));
  const picker = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
  expect(await picker.findByText("Secrets unavailable")).toBeVisible();
  expect(picker.getByRole("button", { name: /Retry/ })).toBeVisible();
});

it("stores new secrets from both credential fields and chooses them", async () => {
  const user = userEvent.setup();
  const proxies = entityStore("proxies", [relay]);
  const names = ["feed-user", "feed-password"];
  mockApi([...proxies.routes,
    { method: "GET", path: "/secrets", pure: true, body: () => ({ items: names.map((name) => ({ name, has_value: true, reference: "${secret:" + name + "}" })) }) },
    { method: "PUT", path: /^\/secrets\//, body: (c: Call) => {
      const name = c.path.split("/").pop()!;
      names.push(name);
      return { name, has_value: true };
    } },
  ]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  for (const [label, name] of [["Username", "new-user"], ["Password", "new-password"]] as const) {
    await user.click(screen.getByRole("button", { name: `Change the secret for ${label}` }));
    const picker = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    await user.click(picker.getByRole("button", { name: "New secret" }));
    const form = within(await screen.findByRole("form", { name: "New secret" }));
    await user.type(form.getByRole("textbox", { name: /^Name/ }), name);
    await user.type(form.getByLabelText(/^Value/), "fixture-value");
    await user.click(form.getByRole("button", { name: "Store and choose" }));
    await waitFor(() => expect(screen.getByRole("button", { name: `Change the secret for ${label}` })).toHaveAccessibleDescription(new RegExp(name)));
  }
  await user.click(screen.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(proxies.list()[0]?.authentication).toEqual({
    username_secret: "${secret:new-user}", password_secret: "${secret:new-password}",
  }));
});

it("keeps a typed username that reads as a reference a typed one on an unrelated save (CodeRabbit)", async () => {
  const user = userEvent.setup();
  const authentication = { username: "${secret:feed-user}", password_secret: "${secret:feed-password}" };
  const store = entityStore("proxies", [{ ...relay, authentication }]);
  mockApi([...store.routes, { method: "GET", path: "/secrets", body: { items: [] } }]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByRole("textbox", { name: /^Username/ })).toHaveValue(authentication.username);
  await user.type(dialog.getByLabelText(/^Name/), " 2");
  await user.click(dialog.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]).toMatchObject({ name: "Egress 2", authentication }));
});

it("lists the feed providers, upstream groups and lookup providers that use a proxy, and keeps Delete off while they do (#66)", async () => {
  const store = entityStore("proxies", [{ id: "relay", name: "Egress", address: "192.0.2.12:1080" }]);
  mockApi([
    ...store.routes,
    { method: "GET", path: "/feed-providers", body: { items: [{ id: "feeds", name: "Feeds", proxy: "relay" }] } },
    { method: "GET", path: "/upstream-groups", body: { items: [{ id: "g", name: "Routed group", proxy: "relay", upstreams: [] }] } },
    { method: "GET", path: "/lookup-providers", body: { items: [{ id: "lp", name: "Risk API", module: "http_json", proxy: "relay" }, { id: "q9", name: "Quad9", module: "dns", proxy: "relay" }] } },
  ]);
  renderApp("/proxies");
  for (const name of ["Feeds", "Routed group", "Risk API"]) expect(await screen.findByRole("link", { name })).toBeVisible();
  expect(screen.queryByRole("link", { name: "Quad9" })).toBeNull();
  expect(screen.getByRole("button", { name: "Delete" })).toBeDisabled();
});

it("saves where a proxy can be reached from, and shows it in the list (#66)", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [{ id: "relay", name: "Egress", address: "192.0.2.12:1080" }]);
  mockApi([
    ...store.routes,
    { method: "GET", path: "/edges", body: { items: [{ id: "e-01", name: "Lab edge" }, { id: "e-02", name: "Office edge" }] } },
    { method: "GET", path: "/feed-providers", body: { items: [] } },
    { method: "GET", path: "/upstream-groups", body: { items: [] } },
    { method: "GET", path: "/lookup-providers", body: { items: [] } },
  ]);
  renderApp("/proxies");
  expect(await screen.findByText("core")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Edit" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByRole("checkbox", { name: "Core" })).toBeChecked();
  await user.click(dialog.getByRole("combobox", { name: "Edges" }));
  await user.click(await screen.findByRole("option", { name: "Chosen edges" }));
  await user.click(dialog.getByRole("checkbox", { name: "Office edge" }));
  await user.click(dialog.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]).toMatchObject({ reachable_from: { core: true, edges: ["e-02"] } }));
});

it("shows a listed edge that no longer exists so it can be cleared (#66)", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [{ id: "relay", name: "Egress", address: "192.0.2.12:1080", reachable_from: { core: true, edges: ["gone", "e-01"] } }]);
  mockApi([
    ...store.routes,
    { method: "GET", path: "/edges", body: { items: [{ id: "e-01", name: "Lab edge" }] } },
    { method: "GET", path: "/feed-providers", body: { items: [] } },
    { method: "GET", path: "/upstream-groups", body: { items: [] } },
    { method: "GET", path: "/lookup-providers", body: { items: [] } },
  ]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  const dialog = within(screen.getByRole("dialog"));
  await user.click(await dialog.findByRole("checkbox", { name: "gone (no longer exists)" }));
  await user.click(dialog.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]).toMatchObject({ reachable_from: { core: true, edges: ["e-01"] } }));
});

it("creates an mTLS tunnel with a client certificate and a stored key, never a username or password (#327)", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", []);
  const items = [{ name: "relay-key", has_value: true, reference: "${secret:relay-key}" }];
  mockApi([...store.routes, { method: "GET", path: "/secrets", body: { items } }]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "New proxy" }));
  const dialog = within(screen.getByRole("dialog"));
  await user.type(dialog.getByLabelText(/^Name/), "Relay");
  await user.click(dialog.getByRole("combobox", { name: "Protocol" }));
  await user.click(await screen.findByRole("option", { name: "mTLS tunnel" }));
  await user.type(dialog.getByLabelText(/^Proxy address/), "203.0.113.10:443");
  expect(dialog.queryByRole("switch", { name: "Proxy authentication" })).toBeNull();
  expect(dialog.getByLabelText("TLS server name")).toBeVisible();
  expect(dialog.getByRole("button", { name: "Create proxy" })).toBeDisabled();
  await user.type(dialog.getByLabelText(/^Client certificate/), "-----BEGIN CERTIFICATE-----");
  await user.click(dialog.getByRole("button", { name: "Choose a secret for Client key" }));
  const picker = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
  await user.click(picker.getByRole("button", { name: /relay-key/ }));
  await user.click(dialog.getByRole("button", { name: "Create proxy" }));
  await waitFor(() => expect(store.list()).toHaveLength(1));
  expect(store.list()[0]).toMatchObject({
    protocol: "mtls_tunnel",
    authentication: { client_certificate: "-----BEGIN CERTIFICATE-----\n", client_key_secret: "${secret:relay-key}" },
  });
  expect(await screen.findByText("mTLS tunnel")).toBeVisible();
  expect(screen.getByText("Client certificate")).toBeVisible();
});
