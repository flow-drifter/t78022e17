import { expect, it } from "vitest";
import { screen, within, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { entityStore } from "@/test/helpers";
import { mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";

it("creates, edits and removes an unused proxy through the management page", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", []);
  mockApi(store.routes);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "New proxy" }));
  const dialog = within(screen.getByRole("dialog"));
  await user.type(dialog.getByLabelText(/^Name/), "Feed relay");
  await user.type(dialog.getByLabelText(/^Proxy address/), "192.0.2.18:1080");
  await user.click(dialog.getByRole("button", { name: "Create proxy" }));
  expect(await screen.findByText("192.0.2.18:1080")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Edit" }));
  const address = within(screen.getByRole("dialog")).getByLabelText(/^Proxy address/);
  await user.clear(address);
  await user.type(address, "192.0.2.19:1080");
  await user.click(screen.getByRole("button", { name: "Save proxy" }));
  expect(await screen.findByText("192.0.2.19:1080")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Delete" }));
  await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete proxy" }));
  await waitFor(() => expect(store.list()).toHaveLength(0));
});

it("searches routes and creates one without submitting the provider form", async () => {
  const user = userEvent.setup();
  const routes = entityStore("proxies", [{ id: "west", name: "West egress", address: "192.0.2.12:1080" }]);
  const { calls } = mockApi(routes.routes);
  renderApp("/new/feed-provider?start=module");
  await user.click(await screen.findByRole("button", { name: "Outbound SOCKS5 proxy" }));
  const picker = within(screen.getByRole("dialog"));
  await user.type(picker.getByLabelText("Search proxies"), "direct");
  expect(picker.getByRole("button", { name: "Direct connection (no proxy)" })).toBeVisible();
  await user.clear(picker.getByLabelText("Search proxies"));
  await user.type(picker.getByLabelText("Search proxies"), "west");
  await user.click(picker.getByRole("button", { name: /West egress/ }));
  expect(screen.getByRole("button", { name: "Outbound SOCKS5 proxy" })).toHaveTextContent("West egress");
  await user.click(screen.getByRole("button", { name: "Outbound SOCKS5 proxy" }));
  await user.click(screen.getByRole("button", { name: "New proxy" }));
  const editor = within(screen.getByRole("dialog"));
  await user.type(editor.getByLabelText(/^Name/), "New route");
  await user.type(editor.getByLabelText(/^Proxy address/), "192.0.2.21:1080");
  await user.click(editor.getByRole("button", { name: "Create proxy" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Outbound SOCKS5 proxy" })).toHaveTextContent("New route"));
  expect(calls.some((c) => c.method === "POST" && c.path === "/feed-providers")).toBe(false);
});


const globalAuth = {
  username_secret: "${secret:feed-user}",
  password_secret: "${secret:feed-password}",
};
const relay = { id: "relay", name: "Egress", address: "192.0.2.12:1080", authentication: globalAuth };

it("switches an existing proxy between a literal username and a global secret", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [relay]);
  const items = ["feed-user", "feed-password"].map((name) => ({ name, has_value: true, reference: `\${secret:${name}}` }));
  mockApi([...store.routes, { method: "GET", path: "/secrets", body: { items } }]);
  renderApp("/proxies");

  await user.click(await screen.findByRole("button", { name: "Edit" }));
  expect(screen.getByRole("radio", { name: "Global secret" })).toBeChecked();
  await user.click(screen.getByRole("radio", { name: "Plain text" }));
  await user.type(screen.getByRole("textbox", { name: /^Username/ }), "feed-reader");
  await user.click(screen.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]?.authentication).toEqual({ username: "feed-reader", password_secret: globalAuth.password_secret }));

  await user.click(screen.getByRole("button", { name: "Edit" }));
  expect(screen.getByRole("textbox", { name: /^Username/ })).toHaveValue("feed-reader");
  await user.click(screen.getByRole("radio", { name: "Global secret" }));
  await user.click(screen.getByRole("combobox", { name: /^Username secret/ }));
  await user.click(await screen.findByRole("option", { name: "feed-user" }));
  await user.click(screen.getByRole("button", { name: "Save proxy" }));
  await waitFor(() => expect(store.list()[0]?.authentication).toEqual(globalAuth));
});

it("disables inline creation when the list of global secrets cannot be read", async () => {
  const user = userEvent.setup();
  const store = entityStore("proxies", [relay]);
  mockApi([...store.routes, { method: "GET", path: "/secrets", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "Secrets unavailable" } }) }]);
  renderApp("/proxies");
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  expect(await screen.findByText("Secrets unavailable")).toBeVisible();
  for (const button of screen.getAllByRole("button", { name: "New secret" })) expect(button).toBeDisabled();
});
