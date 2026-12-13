// Secrets (#122): which secrets have a value, where each comes from, what uses each (read the
// way core reads it before it refuses a delete), where each stands on each edge that needs it
// (#169), names used but not stored, and setting, replacing and deleting a value.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import fixtures from "@/test/fixtures/core.json";
import { SECRET_NAME, secretRefs, secretUsers } from "./secrets-page";

const T = { timeout: 8000 };
const page = (items: unknown[]) => ({ items, next_cursor: null });

/** A secret as core lists it (`SecretView`): core's own store unless `extra` says otherwise. */
const secret = (name: string, has_value: boolean, extra: Record<string, unknown> = {}) => ({
  name,
  has_value,
  source: "local",
  writable: true,
  revision: has_value ? "3f9a2c1e" : null,
  updated_at: null,
  reference: `\${secret:${name}}`,
  edges: [],
  ...extra,
});
const HAGEZI = (fixtures["/feed-providers"] as { items: Record<string, unknown>[] }).items[0]!;

/** A core with secrets, a feed provider that names one, an SQS queue that names one never stored, and a lookup provider that names one. */
function core(extra: Route[] = [], more: ReturnType<typeof secret>[] = []) {
  const stored = [secret("gh_token", true), secret("spare", true), secret("vt_key", false), ...more];
  const routes: Route[] = [
    ...extra,
    { method: "GET", path: "/secrets", body: () => page(stored), pure: true },
    {
      method: "GET",
      path: "/feed-providers",
      body: page([{ ...HAGEZI, config: { ...(HAGEZI.config as object), token: "${secret:gh_token}" } }]),
    },
    {
      method: "GET",
      path: "/sqs-queues",
      body: page([{ id: "lists", name: "Lists queue", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists", access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "${secret:hook_secret}" }]),
    },
    { method: "GET", path: "/lookup-providers", body: page([{ id: "vt", name: "VirusTotal", config: { headers: [{ name: "x-apikey", value: "${secret:vt_key}" }] } }]) },
    {
      method: "PUT",
      path: /^\/secrets\/[^/]+$/,
      status: 204,
      body: (c: Call) => {
        const name = c.path.slice("/secrets/".length);
        const at = stored.findIndex((s) => s.name === name);
        if (at >= 0) stored[at] = secret(name, true);
        else stored.push(secret(name, true));
        return "";
      },
    },
    {
      method: "DELETE",
      path: /^\/secrets\/[^/]+$/,
      status: 204,
      body: (c: Call) => {
        stored.splice(stored.findIndex((s) => s.name === c.path.slice("/secrets/".length)), 1);
        return "";
      },
    },
  ];
  return mockApi(routes);
}

const row = async (name: string) => (await within(await screen.findByRole("table", { name: "Secrets" }, T)).findByText(name, undefined, T)).closest("tr") as HTMLElement;

describe("what uses a secret", () => {
  it("finds ${secret:name} anywhere inside a value, as core does", () => {
    expect([...secretRefs({ a: "Bearer ${secret:one}", b: [{ c: "${secret:two}:${secret:one}" }], d: 3, e: null })]).toEqual(["one", "two"]);
    expect([...secretRefs("no reference, $secret:x or ${other:x}")]).toEqual([]);
  });

  it("is a feed provider or a lookup provider by its settings, or an SQS queue by its AWS keys", () => {
    const users = secretUsers(
      [{ id: "gh", name: "GitHub", config: { token: "${secret:t}" } }],
      [{ id: "vt", name: "", config: { key: "${secret:t}" } }],
      [],
      [{ id: "lists", name: "Lists", queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists", access_key_id: "AKIAEXAMPLEEXAMPLE", secret_access_key: "${secret:hook}" }],
    );
    expect(users.get("t")).toEqual([
      { kind: "Feed provider", id: "gh", label: "GitHub" },
      { kind: "Lookup provider", id: "vt", label: "vt" },
    ]);
    expect(users.get("hook")).toEqual([{ kind: "SQS queue", id: "lists", label: "Lists" }]);
  });

  it("counts only a proxy's selected global secret references", () => {
    const proxy = { id: "relay", name: "Relay", address: "192.0.2.10:1080" };
    const password_secret = "${secret:shared-password}";
    const literal = { ...proxy, authentication: { username: "${secret:literal}", password_secret } };
    const shared = { ...proxy, authentication: { username_secret: "${secret:shared-user}", password_secret } };
    expect([...secretUsers([], [], [literal]).keys()]).toEqual(["shared-password"]);
    expect([...secretUsers([], [], [shared]).keys()].sort()).toEqual(["shared-password", "shared-user"]);
  });

  it("follows core's rule for a name", () => {
    for (const ok of ["a", "aws_key-2", "x".repeat(64)]) expect(SECRET_NAME.test(ok), ok).toBe(true);
    for (const bad of ["", "Upper", "with space", "dot.name", "x".repeat(65)]) expect(SECRET_NAME.test(bad), bad).toBe(false);
  });
});

describe("Secrets", () => {
  it("links the designated edge and protects its controller key", async () => {
    core([{ method: "GET", path: "/unifi/status", body: {
      controller: { edge: "north", url: "https://console.example", api_key_secret: "spare", api_key_set: true, writes: false,
        sites: [], updated_at: "2026-03-10T12:00:00Z", refresh_s: 300, max_age_s: 86400 },
      sites: [], edges: [], writes_enabled: false,
    } }]);
    renderApp("/secrets");
    const key = within(await row("spare"));
    expect(await key.findByRole("link", { name: "north" })).toHaveAttribute("href", "/networks/controller");
    expect(key.getByRole("button", { name: "Delete spare" })).toBeDisabled();
  });

  it("lists each secret with whether it has a value and what uses it, and the names used but not stored", async () => {
    core();
    renderApp("/secrets");
    const used = await row("gh_token");
    expect(used).toHaveTextContent("Has a value");
    await waitFor(() => expect(within(used).getByRole("link", { name: "HaGeZi" })).toHaveAttribute("href", "/feed-providers/hagezi"), T);
    const empty = await row("vt_key");
    expect(empty).toHaveTextContent("No value");
    expect(within(empty).getByRole("link", { name: "VirusTotal" })).toHaveAttribute("href", "/lookup-providers/vt");
    expect(await row("spare")).toHaveTextContent("Nothing");
    // Named by an SQS queue's secret access key, never stored.
    const missing = await row("hook_secret");
    expect(missing).toHaveTextContent("Not stored");
    expect(within(missing).getByRole("link", { name: "Lists queue" })).toHaveAttribute("href", "/sqs-queues");
    expect(within(missing).queryByRole("button", { name: "Delete hook_secret" })).toBeNull();
    expect(within(missing).getByRole("button", { name: "Set the value of hook_secret" })).toBeInTheDocument();
  });

  it("offers Delete only for a secret nothing uses, and deletes after saying the value cannot be recovered", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/secrets");
    await row("gh_token");
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete gh_token" })).toBeDisabled(), T);
    expect(screen.getByRole("button", { name: "Delete vt_key" })).toBeDisabled();
    expect(screen.getByText("A secret that is still used cannot be deleted: core refuses it. Remove it from the provider or proxy settings first.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete spare" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the secret spare?" }, T);
    expect(dialog).toHaveTextContent("Its value is deleted and cannot be recovered from Picket.");
    expect(dialog).toHaveTextContent("No provider or proxy uses it.");
    await user.click(within(dialog).getByRole("button", { name: "Delete secret" }));
    expect(await screen.findByText("spare was deleted", undefined, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /secrets/spare"]);
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Secrets" })).queryByText("spare")).toBeNull(), T);
  });

  it("says so when core refuses a delete because something uses the secret after all", async () => {
    const user = userEvent.setup();
    core([{ method: "DELETE", path: "/secrets/spare", refuses: true, body: () => reply(409, { error: { code: "conflict", message: "feed provider late-one refers to it" } }) }]);
    renderApp("/secrets");
    await user.click(await screen.findByRole("button", { name: "Delete spare" }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Delete secret" }));
    const alert = (await screen.findByText("spare was not deleted", undefined, T)).closest("[role=alert]") as HTMLElement;
    expect(alert).toHaveTextContent("It is still used: feed provider late-one refers to it. Remove it from what uses it first.");
  });

  it("says core's words when its middleware refuses the delete, not that something uses the secret", async () => {
    const user = userEvent.setup();
    core([{ method: "DELETE", path: "/secrets/spare", refuses: true, body: () => reply(409, { error: { code: "dataset_replaced", message: "an instance recovery replaced the data this page read; reload it and make the change again" } }) }]);
    renderApp("/secrets");
    await user.click(await screen.findByRole("button", { name: "Delete spare" }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Delete secret" }));
    const alert = (await screen.findByText("spare was not deleted", undefined, T)).closest("[role=alert]") as HTMLElement;
    expect(alert).toHaveTextContent("an instance recovery replaced the data this page read; reload it and make the change again");
    expect(alert).not.toHaveTextContent("It is still used");
  });

  it("stores a new secret, and checks its name and value before sending", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/secrets");
    const form = await screen.findByRole("form", { name: "Store a secret" }, T);
    await user.click(within(form).getByRole("button", { name: "Store secret" }));
    expect(within(form).getByText("Use 1 to 64 lower-case letters, digits, hyphens or underscores.")).toBeInTheDocument();
    expect(within(form).getByText("Enter the value.")).toBeInTheDocument();
    await user.type(within(form).getByLabelText(/^Name/), "Bad Name");
    await user.type(within(form).getByLabelText(/^Value/), "s3cret");
    await user.click(within(form).getByRole("button", { name: "Store secret" }));
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(within(form).getByLabelText(/^Name/));
    await user.type(within(form).getByLabelText(/^Name/), "aws_key");
    await user.click(within(form).getByRole("button", { name: "Store secret" }));
    expect(await screen.findByText("aws_key was stored", undefined, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => [c.method, c.path, c.body])).toEqual([["PUT", "/secrets/aws_key", { value: "s3cret" }]]);
    expect(await row("aws_key")).toHaveTextContent("Has a value");
    // The value is not kept on the page once stored.
    expect(within(form).getByLabelText(/^Value/)).toHaveValue("");
    expect(within(form).getByLabelText(/^Value/)).toHaveAttribute("type", "password");
    // A browser's password manager offers to make one, and does not fill in a saved sign-in.
    expect(within(form).getByLabelText(/^Value/)).toHaveAttribute("autocomplete", "new-password");
  });

  it("sets or replaces a value from its row: the name is filled in and the form says which it does", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderApp("/secrets");
    await user.click(await screen.findByRole("button", { name: "Replace the value of gh_token" }, T));
    const form = screen.getByRole("form", { name: "Store a secret" });
    expect(within(form).getByLabelText(/^Name/)).toHaveValue("gh_token");
    expect(within(form).getByLabelText(/^Value/)).toHaveFocus();
    await user.keyboard("new-token");
    await user.click(within(form).getByRole("button", { name: "Replace value" }));
    expect(await screen.findByText("The value of gh_token was replaced", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Set the value of vt_key" }));
    await user.keyboard("key");
    await user.click(within(form).getByRole("button", { name: "Store secret" }));
    expect(await screen.findByText("vt_key was stored", undefined, T)).toBeInTheDocument();
    expect(mutations(calls).map((c) => [c.path, c.body])).toEqual([
      ["/secrets/gh_token", { value: "new-token" }],
      ["/secrets/vt_key", { value: "key" }],
    ]);
    await waitFor(async () => expect(await row("vt_key")).toHaveTextContent("Has a value"), T);
  });

  it.each(["/lookup-providers", "/proxies", "/unifi/status"])("shows unknown usage when %s cannot be read and explains it before Delete", async (path) => {
    const user = userEvent.setup();
    core([{ method: "GET", path, refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/secrets");
    expect(await screen.findByText("Some settings could not be read. Secret usage and missing credentials may be incomplete.", undefined, T)).toBeInTheDocument();
    expect(await row("gh_token")).toHaveTextContent("Not known");
    expect(within(screen.getByRole("table", { name: "Secrets" })).queryByText("hook_secret")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Delete gh_token" }));
    expect(await screen.findByRole("alertdialog", undefined, T)).toHaveTextContent("some settings could not be read");
  });

  it("says where each value comes from, never the reference syntax, and leaves a read-only source's secrets to it", async () => {
    const user = userEvent.setup();
    const { calls } = core([], [secret("vault_tok", true, { source: "vault", writable: false })]);
    renderApp("/secrets");
    const own = await row("gh_token");
    expect(own).toHaveTextContent("Picket");
    // Settings choose a secret by name with a picker: there is no reference to copy or type.
    expect(within(own).queryByRole("button", { name: /Copy/ })).toBeNull();
    expect(document.body.textContent).not.toContain("${secret");
    const ro = await row("vault_tok");
    expect(ro).toHaveTextContent("vault (read-only)");
    expect(ro).toHaveTextContent("Managed in vault");
    expect(within(ro).queryByRole("button", { name: /value of vault_tok/ })).toBeNull();
    expect(within(ro).queryByRole("button", { name: "Delete vault_tok" })).toBeNull();
    // Core would refuse a value stored under a name another source provides: the form says so first.
    const form = screen.getByRole("form", { name: "Store a secret" });
    await user.type(within(form).getByLabelText(/^Name/), "vault_tok");
    await user.type(within(form).getByLabelText(/^Value/), "x");
    await user.click(within(form).getByRole("button", { name: "Store secret" }));
    expect(within(form).getByText("vault provides this secret: change its value there.")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
  });

  it("says where a secret stands on each edge that needs it: in use only once the edge reports using it", async () => {
    core([], [
      secret("probe_key", true, {
        edges: [
          { edge: "e-01", name: "garage", state: "applied", sent_revision: "3f9a2c1e", applied_revision: "3f9a2c1e", online: true },
          { edge: "e-02", name: "attic", state: "pending", sent_revision: "3f9a2c1e", applied_revision: "77b0d415", online: false },
        ],
      }),
      // Named by an edge's config, listed by no source now (its source is down).
      secret("gone_tok", false, { source: "", writable: false, revision: null, edges: [{ edge: "e-01", name: "garage", state: "source_unavailable", sent_revision: "0c4e9b2a", applied_revision: "0c4e9b2a", online: true }] }),
    ]);
    renderApp("/secrets");
    const r = await row("probe_key");
    expect(within(r).getByRole("link", { name: "garage" })).toHaveAttribute("href", "/edges/e-01");
    expect(within(r).getByText("garage").closest("li")).toHaveTextContent("In use");
    expect(within(r).getByText("attic").closest("li")).toHaveTextContent("Not in use yet");
    expect(within(r).getByText("attic").closest("li")).toHaveTextContent("offline");
    expect(within(r).getByText("attic").closest("li")).toHaveAttribute("title", expect.stringContaining("in use: revision 77b0d415"));
    expect(screen.getByText("A new value shows as in use on an edge only once the edge reports using it. Until then the edge keeps using the value it had.")).toBeInTheDocument();
    const gone = await row("gone_tok");
    expect(gone).toHaveTextContent("No source lists it");
    expect(gone).toHaveTextContent("Its source cannot be reached");
    expect(gone).toHaveTextContent("Not stored");
    // It can be stored in Picket; there is nothing here to delete.
    expect(within(gone).getByRole("button", { name: "Set the value of gone_tok" })).toBeInTheDocument();
    expect(within(gone).queryByRole("button", { name: "Delete gone_tok" })).toBeNull();
    expect(await row("spare")).toHaveTextContent("No edge");
  });

  it("is where the old Settings tab leads", async () => {
    core();
    const { router } = renderApp("/settings?tab=secrets");
    expect(await screen.findByRole("heading", { name: "Secrets", level: 1 }, T)).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/secrets");
  });
});
