// Fields that take a stored secret (#122): the "Choose a secret" dialog (search, "No secret" only
// for a field that may be empty, a new secret stored and chosen, the "no value" warning, how many
// places use each), the two field kinds, and each place that takes a secret: the proxy's
// credentials (proxies.test.tsx), an http_json provider's headers, the GitHub token, the SQS
// trigger's keys and an http feed's headers. The reference syntax is never shown.
import * as React from "react";
import { describe, expect, it } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { Field } from "@/components/patterns/field";
import { makeQueryClient } from "@/lib/query-client";
import { T, page } from "@/test/helpers";
import { mockApi, mutations, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { SecretField, TextOrSecretField } from "./secret-fields";

const secret = (name: string, has_value = true) => ({ name, has_value, source: "local", writable: true, revision: null, updated_at: null, reference: `\${secret:${name}}`, edges: [] });

/** Core with 55 secrets (one without a value), and what uses two of them. */
function core(extra: Route[] = []) {
  const stored = [secret("vt_key"), secret("old_key", false), ...Array.from({ length: 53 }, (_, i) => secret(`token_${String(i).padStart(2, "0")}`))];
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
    { method: "GET", path: "/feed-providers", body: page([{ id: "gh", name: "GitHub lists", module: "github", config: { owner: "o", repo: "r", token: "${secret:vt_key}" } }]) },
    { method: "GET", path: "/lookup-providers", body: page([{ id: "risk", name: "Risk", module: "http_json", config: { headers: { "X-Key": "${secret:vt_key}" } } }]) },
    { method: "GET", path: "/proxies", body: page([]) },
  ]);
}

/** One field on its own, with what it stores shown. */
function Harness({ kind, optional, initial = "" }: { kind: "secret" | "text"; optional?: boolean; initial?: string | null }) {
  const [value, setValue] = React.useState<string | null>(initial);
  const Control = kind === "secret" ? SecretField : TextOrSecretField;
  return (
    <form aria-label="Settings" onSubmit={(e) => e.preventDefault()}>
      <Field label="API key">{(control) => <Control control={control} label="API key" value={value} onChange={setValue} optional={optional} />}</Field>
      <output aria-label="Stored">{value === null ? "null" : JSON.stringify(value)}</output>
    </form>
  );
}

function renderField(props: React.ComponentProps<typeof Harness>) {
  const qc = makeQueryClient({ retry: false });
  return render(
    <QueryClientProvider client={qc}>
      <Harness {...props} />
    </QueryClientProvider>,
  );
}

const stored = () => screen.getByRole("status", { name: "Stored", hidden: true }).textContent;

describe("the Choose a secret dialog", () => {
  it("searches the stored secrets, says which has no value and how many places use each, and chooses one", async () => {
    const user = userEvent.setup();
    core();
    renderField({ kind: "secret" });
    await user.click(screen.getByRole("button", { name: "Choose a secret for API key" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    // The search box has the focus, and every one of the 55 secrets is listed until it narrows them.
    expect(dialog.getByRole("textbox", { name: "Search secrets" })).toHaveFocus();
    await waitFor(() => expect(within(dialog.getByRole("list", { name: "Secrets" })).getAllByRole("listitem")).toHaveLength(55), T);
    expect(dialog.getByRole("button", { name: /^old_key/ })).toHaveTextContent("No value");
    await waitFor(() => expect(dialog.getByRole("button", { name: /^vt_key/ })).toHaveTextContent("Used in 2 places"), T);
    expect(dialog.getByRole("button", { name: /^token_07/ })).toHaveTextContent("Not used yet");
    await user.type(dialog.getByRole("textbox", { name: "Search secrets" }), "token_1");
    expect(within(dialog.getByRole("list", { name: "Secrets" })).getAllByRole("listitem")).toHaveLength(10);
    await user.clear(dialog.getByRole("textbox", { name: "Search secrets" }));
    await user.type(dialog.getByRole("textbox", { name: "Search secrets" }), "nothing-like-it");
    expect(dialog.getByText("No secret matches.")).toBeInTheDocument();
    await user.clear(dialog.getByRole("textbox", { name: "Search secrets" }));
    await user.click(dialog.getByRole("button", { name: /^vt_key/ }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(stored()).toBe(JSON.stringify("${secret:vt_key}"));
  });

  it("offers No secret only for a field that may be empty", async () => {
    const user = userEvent.setup();
    core();
    const { unmount } = renderField({ kind: "secret", optional: true, initial: "${secret:vt_key}" });
    await user.click(screen.getByRole("button", { name: "Change the secret for API key" }));
    let dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    // The chosen secret is listed first, after "No secret", so it is in view among many.
    const rows = await within(dialog.getByRole("list", { name: "Secrets" })).findAllByRole("button", undefined, T);
    expect(rows.slice(0, 2).map((r) => r.textContent.split(/(?=Used|Not used)/)[0])).toEqual(["No secretLeave API key empty.", "vt_key"]);
    await user.click(dialog.getByRole("button", { name: /^No secret/ }));
    expect(stored()).toBe("null");
    unmount();
    renderField({ kind: "secret", initial: "${secret:vt_key}" });
    await user.click(screen.getByRole("button", { name: "Change the secret for API key" }));
    dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    await dialog.findByRole("button", { name: /^vt_key/ }, T);
    expect(dialog.queryByRole("button", { name: /^No secret/ })).toBeNull();
  });

  it("stores a new secret in place and chooses it, refusing a name that is stored, and keeps the form it serves unsent", async () => {
    const user = userEvent.setup();
    const { calls } = core();
    renderField({ kind: "secret" });
    await user.click(screen.getByRole("button", { name: "Choose a secret for API key" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    await user.type(dialog.getByRole("textbox", { name: "Search secrets" }), "vt_key");
    await user.click(dialog.getByRole("button", { name: "New secret" }));
    const form = within(await screen.findByRole("form", { name: "New secret" }));
    // The name starts as the search typed.
    expect(form.getByRole("textbox", { name: /^Name/ })).toHaveValue("vt_key");
    await user.type(form.getByLabelText(/^Value/), "s3cret");
    await user.click(form.getByRole("button", { name: "Store and choose" }));
    expect(form.getByText("A secret of this name is stored: choose it from the list instead.")).toBeInTheDocument();
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(form.getByRole("textbox", { name: /^Name/ }));
    await user.type(form.getByRole("textbox", { name: /^Name/ }), "risk_key");
    await user.click(form.getByRole("button", { name: "Store and choose" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(mutations(calls).map((c) => [c.method, c.path, c.body])).toEqual([["PUT", "/secrets/risk_key", { value: "s3cret" }]]);
    expect(stored()).toBe(JSON.stringify("${secret:risk_key}"));
  });

  it("says why a new secret was not stored, and keeps the dialog open", async () => {
    const user = userEvent.setup();
    core([{ method: "PUT", path: "/secrets/risk_key", refuses: true, body: () => reply(409, { error: { code: "read_only_source", message: "source vault provides secret risk_key" } }) }]);
    renderField({ kind: "secret" });
    await user.click(screen.getByRole("button", { name: "Choose a secret for API key" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Choose a secret" })).getByRole("button", { name: "New secret" }));
    const form = within(await screen.findByRole("form", { name: "New secret" }));
    await user.type(form.getByRole("textbox", { name: /^Name/ }), "risk_key");
    await user.type(form.getByLabelText(/^Value/), "s3cret");
    await user.click(form.getByRole("button", { name: "Store and choose" }));
    expect(await form.findByRole("alert", undefined, T)).toHaveTextContent("It was not stored: source vault provides secret risk_key");
    expect(stored()).toBe('""');
  });
});

describe("a field that always takes a secret", () => {
  it("shows Choose a secret… while empty, then the secret with Change; Remove only when it may be empty", async () => {
    const user = userEvent.setup();
    core();
    const { unmount } = renderField({ kind: "secret", optional: true });
    expect(screen.getByRole("button", { name: "Choose a secret for API key" })).toHaveTextContent("Choose a secret…");
    await user.click(screen.getByRole("button", { name: "Choose a secret for API key" }));
    await user.click(await within(await screen.findByRole("dialog")).findByRole("button", { name: /^old_key/ }, T));
    const change = screen.getByRole("button", { name: "Change the secret for API key" });
    expect(change).toHaveAccessibleDescription(/old_key/);
    // Its state is said: this one has no value yet. No chip, no dropdown.
    expect(await screen.findByText("This secret has no value yet: set it on the Secrets page.", undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("combobox")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Remove the secret from API key" }));
    expect(stored()).toBe("null");
    unmount();
    renderField({ kind: "secret", initial: "${secret:vt_key}" });
    expect(screen.queryByRole("button", { name: "Remove the secret from API key" })).toBeNull();
  });

  it("says so when it holds text that is not a stored secret, or names a secret that is not stored", async () => {
    core();
    const { unmount } = renderField({ kind: "secret", initial: "Bearer abc" });
    expect(screen.getByText("It holds text that is not a stored secret: choose a secret to replace it.")).toBeInTheDocument();
    unmount();
    renderField({ kind: "secret", initial: "${secret:gone}" });
    expect(await screen.findByText(/No secret named gone is stored/, undefined, T)).toBeInTheDocument();
  });
});

describe("a field that takes text or a secret", () => {
  it("is a text box with Use a secret; a chosen secret replaces it until Type a value instead", async () => {
    const user = userEvent.setup();
    core();
    renderField({ kind: "text" });
    await user.type(screen.getByRole("textbox", { name: "API key" }), "picket");
    expect(stored()).toBe(JSON.stringify("picket"));
    await user.click(screen.getByRole("button", { name: "Use a secret for API key" }));
    await user.click(await within(await screen.findByRole("dialog")).findByRole("button", { name: /^vt_key/ }, T));
    expect(screen.queryByRole("textbox", { name: "API key" })).toBeNull();
    expect(screen.getByRole("button", { name: "Change the secret for API key" })).toHaveAccessibleDescription(/vt_key/);
    expect(stored()).toBe(JSON.stringify("${secret:vt_key}"));
    await user.click(screen.getByRole("button", { name: "Type a value instead" }));
    expect(screen.getByRole("textbox", { name: "API key" })).toHaveValue("");
    expect(stored()).toBe('""');
  });
});

describe("where a setting takes a secret", () => {
  it("an http_json provider's headers: a credential header always a secret, another text or a secret", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(within(form).getAllByLabelText("Name")[0]!, "Risk API");
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "http_json" }));
    for (const h of ["Authorization", "Accept"]) {
      await user.type(await within(form).findByRole("textbox", { name: "New header" }, T), h);
      await user.click(within(form).getByRole("button", { name: "Add" }));
    }
    expect(within(form).getByText("Authorization carries a credential, so its value is always a stored secret.")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Choose a secret for Headers: Authorization" }));
    await user.click(await within(await screen.findByRole("dialog", { name: "Choose a secret" })).findByRole("button", { name: /^vt_key/ }, T));
    expect(within(form).getByRole("button", { name: "Change the secret for Headers: Authorization" })).toHaveAccessibleDescription(/vt_key/);
    await user.type(within(form).getByRole("textbox", { name: /^Headers: Accept/ }), "application/json");
    expect(within(form).getByRole("button", { name: "Use a secret for Headers: Accept" })).toBeInTheDocument();
    expect(form.textContent).not.toContain("${secret");
    // The rest of the form is as it was, and nothing was created.
    expect(within(form).getAllByLabelText("Name")[0]).toHaveValue("Risk API");
  });

  it("the GitHub token: always a secret, with Remove since it may be empty, saved as the secret's reference", async () => {
    const user = userEvent.setup();
    const { calls } = core([{ method: "POST", path: "/feed-providers", body: (c: Call) => reply(201, { id: (c.body as { id: string }).id, warnings: [] }), refuses: true }]);
    renderApp("/new/feed-provider?start=module");
    const form = await screen.findByRole("form", { name: "New feed provider" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "Lists");
    await user.click(within(form).getByRole("combobox", { name: /^Download module/ }));
    await user.click(await screen.findByRole("option", { name: /^github / }));
    await user.type(within(form).getByLabelText(/^Owner/), "hagezi");
    await user.type(within(form).getByLabelText(/^Repo/), "dns-blocklists");
    await user.click(within(form).getByRole("button", { name: "Choose a secret for Token" }));
    await user.click(await within(await screen.findByRole("dialog", { name: "Choose a secret" })).findByRole("button", { name: /^vt_key/ }, T));
    expect(within(form).getByRole("button", { name: "Remove the secret from Token" })).toBeInTheDocument();
    expect(form.textContent).not.toContain("${secret");
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(mutations(calls).find((c) => c.path === "/feed-providers")?.body).toMatchObject({ config: { owner: "hagezi", repo: "dns-blocklists", token: "${secret:vt_key}" } }), T);
  });

  it("an SQS queue: the access key id typed or a secret, the secret key always a secret, the queue URL text", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/sqs-queues");
    await user.click(await screen.findByRole("button", { name: "New queue" }, T));
    const form = within(await screen.findByRole("dialog", { name: "New SQS queue" }, T));
    expect(form.getByRole("textbox", { name: /^Queue URL/ })).toBeInTheDocument();
    await user.type(form.getByRole("textbox", { name: /^Access key id/ }), "AKIAIOSFODNN7EXAMPLE");
    expect(form.getByRole("button", { name: "Use a secret for Access key id" })).toBeInTheDocument();
    await user.click(form.getByRole("button", { name: "Choose a secret for Secret access key" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    // Required: no "No secret".
    await dialog.findByRole("button", { name: /^vt_key/ }, T);
    expect(dialog.queryByRole("button", { name: /^No secret/ })).toBeNull();
    await user.click(dialog.getByRole("button", { name: /^vt_key/ }));
    expect(form.getByRole("button", { name: "Change the secret for Secret access key" })).toHaveAccessibleDescription(/vt_key/);
    expect(screen.getByRole("dialog", { name: "New SQS queue" }).textContent).not.toContain("${secret");
  });

  it("an SQS trigger subscribes to a queue chosen by name", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/new/feed-provider?start=module");
    const form = await screen.findByRole("form", { name: "New feed provider" }, T);
    await user.click(within(form).getByRole("combobox", { name: "Value: kind" }));
    await user.click(await screen.findByRole("option", { name: "sqs" }));
    expect(within(form).getByRole("combobox", { name: /^Queue/ })).toHaveTextContent("Choose a queue");
    expect(within(form).getByRole("button", { name: "New queue" })).toBeInTheDocument();
  });

  it("an http feed's headers: all but the literal ones always a secret, saying why", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/new/feed-provider?start=module");
    const form = await screen.findByRole("form", { name: "New feed provider" }, T);
    await user.click(within(form).getByRole("combobox", { name: /^Download module/ }));
    await user.click(await screen.findByRole("option", { name: /^http / }));
    for (const h of ["X-Token", "User-Agent"]) {
      await user.type(await within(form).findByRole("textbox", { name: "New header" }, T), h);
      await user.click(within(form).getByRole("button", { name: "Add" }));
    }
    expect(within(form).getByRole("button", { name: "Choose a secret for Headers: X-Token" })).toBeInTheDocument();
    expect(within(form).getByText("This module sends X-Token only with a stored secret as its value.")).toBeInTheDocument();
    expect(within(form).getByRole("textbox", { name: /^Headers: User-Agent/ })).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Use a secret for Headers: User-Agent" })).toBeInTheDocument();
  });
});

describe("a secret field's safeguards (CodeRabbit)", () => {
  it("offers no new secret while the stored names are not read: it could replace one", async () => {
    const user = userEvent.setup();
    core([{ method: "GET", path: "/secrets", refuses: true, body: () => reply(503, { error: { code: "busy", message: "core is busy" } }) }]);
    renderField({ kind: "secret" });
    await user.click(screen.getByRole("button", { name: "Choose a secret for API key" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Choose a secret" }));
    await dialog.findByRole("button", { name: /retry|try again/i }, T);
    expect(dialog.getByRole("button", { name: "New secret" })).toBeDisabled();
  });

  it("shows the scheme of a value changed from outside", () => {
    mockApi([]);
    const qc = makeQueryClient();
    const field = (value: string) => (
      <QueryClientProvider client={qc}>
        <SecretField control={{ id: "h" }} label="Header" value={value} onChange={() => undefined} scheme />
      </QueryClientProvider>
    );
    const view = render(field("Bearer ${secret:a}"));
    view.rerender(field("Basic ${secret:b}"));
    expect(screen.getByRole("textbox", { name: "Header scheme" })).toHaveValue("Basic");
  });
});
