// The secret picker at the point of use (#122): a provider's settings field that takes a
// `${secret:name}` reference offers the stored secrets, and a new one can be stored from there
// without leaving, or losing, the form being filled in.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { T } from "@/test/helpers";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const page = (items: unknown[]) => ({ items, next_cursor: null });
const secret = (name: string, has_value = true) => ({ name, has_value, source: "local", writable: true, revision: null, updated_at: null, reference: `\${secret:${name}}`, edges: [] });

function core(extra: Route[] = []) {
  const stored = [secret("vt_key"), secret("old_key", false)];
  return mockApi([
    ...extra,
    { method: "GET", path: "/secrets", body: () => page(stored), pure: true },
    {
      method: "PUT",
      path: /^\/secrets\/[^/]+$/,
      status: 204,
      body: (c: Call) => {
        stored.push(secret(c.path.slice("/secrets/".length)));
        return "";
      },
    },
  ]);
}

/** The new lookup provider form with the http_json module chosen and one header added. */
async function headerField(user: ReturnType<typeof userEvent.setup>) {
  renderApp("/new/lookup-provider");
  const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
  await user.type(within(form).getAllByLabelText("Name")[0]!, "Risk API");
  await user.click(within(form).getByRole("combobox", { name: "Module" }));
  await user.click(await screen.findByRole("option", { name: "http_json" }));
  await user.type(await within(form).findByRole("textbox", { name: "New key" }, T), "X-Key");
  await user.click(within(form).getByRole("button", { name: "Add" }));
  return form;
}

describe("the secret picker", () => {
  it("offers the stored secrets beside a header value and puts the chosen one's reference in", async () => {
    const user = userEvent.setup();
    core();
    const form = await headerField(user);
    await user.click(within(form).getByRole("button", { name: "Use a secret for Headers: X-Key" }));
    const menu = await screen.findByRole("menu", undefined, T);
    expect(within(menu).getByRole("menuitem", { name: /old_key/ })).toHaveTextContent("no value");
    await user.click(within(menu).getByRole("menuitem", { name: /vt_key/ }));
    expect(within(form).getByLabelText(/^Headers: X-Key/)).toHaveValue("${secret:vt_key}");
    // Shown as written: a reference is not a password.
    expect(within(form).getByLabelText(/^Headers: X-Key/)).toHaveAttribute("type", "text");
  });

  it("stores a new secret from the form and uses it, keeping what was filled in", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    const form = await headerField(user);
    await user.click(within(form).getByRole("button", { name: "Use a secret for Headers: X-Key" }));
    await user.click(await screen.findByRole("menuitem", { name: /New secret/ }, T));
    const dialog = await screen.findByRole("dialog", { name: "New secret" }, T);
    // A name that exists is picked from the list, not stored again.
    await user.type(within(dialog).getByLabelText(/^Name/), "vt_key");
    await user.type(within(dialog).getByLabelText(/^Value/), "s3cret");
    await user.click(within(dialog).getByRole("button", { name: "Store and use" }));
    expect(within(dialog).getByText("A secret of this name exists: pick it from the list, or replace its value on the Secrets page.")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(within(dialog).getByLabelText(/^Name/));
    await user.type(within(dialog).getByLabelText(/^Name/), "risk_key");
    await user.click(within(dialog).getByRole("button", { name: "Store and use" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New secret" })).toBeNull(), T);
    expect(mutations(calls).map((c) => [c.method, c.path, c.body])).toEqual([["PUT", "/secrets/risk_key", { value: "s3cret" }]]);
    expect(within(form).getByLabelText(/^Headers: X-Key/)).toHaveValue("${secret:risk_key}");
    // The rest of the form is as it was, and nothing was created yet.
    expect(within(form).getAllByLabelText("Name")[0]).toHaveValue("Risk API");
    expect(mutations(calls).some((c) => c.path === "/lookup-providers")).toBe(false);
  });

  it("says why a new secret was not stored, and keeps the dialog open", async () => {
    const user = userEvent.setup();
    core([{ method: "PUT", path: "/secrets/risk_key", refuses: true, body: () => reply(409, { error: { code: "read_only_source", message: "source vault provides secret risk_key" } }) }]);
    const form = await headerField(user);
    await user.click(within(form).getByRole("button", { name: "Use a secret for Headers: X-Key" }));
    await user.click(await screen.findByRole("menuitem", { name: /New secret/ }, T));
    const dialog = await screen.findByRole("dialog", { name: "New secret" }, T);
    await user.type(within(dialog).getByLabelText(/^Name/), "risk_key");
    await user.type(within(dialog).getByLabelText(/^Value/), "s3cret");
    await user.click(within(dialog).getByRole("button", { name: "Store and use" }));
    expect(await within(dialog).findByRole("alert", undefined, T)).toHaveTextContent("It was not stored: source vault provides secret risk_key");
    expect(within(form).getByLabelText(/^Headers: X-Key/)).toHaveValue("");
  });
});
