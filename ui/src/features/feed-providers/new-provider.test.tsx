// A new feed provider's id (the form at /new/feed-provider?start=module): a local syntax error, and core's refusal of an id that is
// well formed but taken (`id_taken`: a one-file provider's feed takes the provider's id, so
// another feed may not hold it), shown beside the field until the id changes.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };
const TAKEN = 'feed "lists" exists and isn\'t this provider\'s: a http provider\'s feed takes the provider\'s id; pick another id, or delete that feed';
const TAKEN_RE = new RegExp(TAKEN);

const refusal = (id: string) =>
  reply(422, {
    error: {
      code: "validation",
      message: "the change was refused",
      issues: [{ severity: "error", entity: "feed_provider", id, field: "id", code: "id_taken", message: TAKEN }],
    },
  });

const open = async () => {
  renderApp("/new/feed-provider?start=module");
  return screen.findByRole("form", { name: "New feed provider" }, T);
};
const pickHttp = async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement) => {
  await user.click(within(form).getByRole("combobox", { name: /^Download module/ }));
  await user.click(await screen.findByRole("option", { name: /^http / }));
  await user.type(within(form).getAllByLabelText(/^url/i)[0]!, "https://lists.example/lists.txt");
};

describe("a new feed provider's id", () => {
  it("shows core's id_taken beside the id until the id changes, then creates under the new one", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      {
        method: "POST",
        path: "/feed-providers",
        refuses: true,
        body: (c: Call) => {
          const id = (c.body as { id: string }).id;
          return id === "lists" ? refusal(id) : reply(201, { id, warnings: [] });
        },
      },
    ]);
    const form = await open();
    await user.type(within(form).getByLabelText(/^Name/), "Lists");
    await pickHttp(user, form);
    const id = within(form).getByLabelText(/^Id/);
    expect(id).toHaveValue("lists");
    expect(id).not.toHaveAttribute("aria-invalid", "true");

    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(id).toHaveAccessibleDescription(TAKEN_RE), T);
    expect(id).toHaveAttribute("aria-invalid", "true");
    // The form stays, the id as typed (never renamed).
    expect(id).toHaveValue("lists");

    // A local syntax error shows first; a well-formed new id drops core's stale refusal.
    await user.type(id, " x");
    expect(within(form).getAllByText(/1–64 of a-z/).length).toBeGreaterThan(0);
    await user.clear(id);
    await user.type(id, "lists-2");
    await waitFor(() => expect(id).not.toHaveAccessibleDescription(TAKEN_RE), T);

    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(mutations(calls).filter((c) => c.path === "/feed-providers")).toHaveLength(2), T);
    expect(mutations(calls).map((c) => (c.body as { id: string }).id)).toEqual(["lists", "lists-2"]);
  });

  it("drops the refusal when renaming changes the id that follows the name", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "POST", path: "/feed-providers", refuses: true, body: (c: Call) => refusal((c.body as { id: string }).id) }]);
    const form = await open();
    const name = within(form).getByLabelText(/^Name/);
    await user.type(name, "Lists");
    await pickHttp(user, form);
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    const id = within(form).getByLabelText(/^Id/);
    await waitFor(() => expect(id).toHaveAccessibleDescription(TAKEN_RE), T);
    // The id follows the name: renaming changes the id, so the refusal no longer applies.
    await user.type(name, " More");
    expect(id).toHaveValue("lists-more");
    await waitFor(() => expect(id).not.toHaveAccessibleDescription(TAKEN_RE), T);
  });

  it("lets the admin type the id, refuses one core would refuse without sending it, and sends the module's one file with its feed's settings", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feed-providers", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, warnings: [] }) }]);
    const form = await open();
    await user.type(within(form).getByLabelText(/^Name/), "Big Lists");
    const id = within(form).getByLabelText(/^Id/);
    expect(id).toHaveValue("big-lists");
    await user.clear(id);
    await user.type(id, "Bad Id");
    await pickHttp(user, form);
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    expect(within(form).getAllByText(/1–64 of a-z/).length).toBeGreaterThan(0);
    expect(mutations(calls)).toHaveLength(0);
    await user.clear(id);
    await user.type(id, "lists");
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feed-providers")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "lists", name: "Big Lists", module: "http", files: [{ match: "response", feed: { format: "adblock" } }] });
  });
});

// A feed's format is one its provider's module writes (#194): core refuses another
// (`format_not_supported`), so the form offers only those, says why when they are fewer than
// every format, and starts a file's feed from the module's default feed.
describe("a new provider's feed settings follow its download module", () => {
  type Module = { id: string } & Record<string, unknown>;
  const modules = (change: (m: Module) => Module = (m) => m) => (mockApi().fixtures["/download-modules"] as Module[]).map(change);
  const created = { method: "POST", path: "/feed-providers", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, warnings: [] }) };
  const pick = async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement, module: RegExp) => {
    await user.click(within(form).getByRole("combobox", { name: /^Download module/ }));
    await user.click(await screen.findByRole("option", { name: module }));
  };
  const formatOf = (form: HTMLElement) => within(form).getByRole("combobox", { name: /^Format(?! options)/ });
  const optionsNow = async (user: ReturnType<typeof userEvent.setup>, control: HTMLElement) => {
    await user.click(control);
    return within(await screen.findByRole("listbox", undefined, T)).getAllByRole("option");
  };

  it("lets the admin remove an unfinished tar pattern after switching to a single file", async () => {
    const user = userEvent.setup();
    const changed = modules((m) => m.id === "http" ? {
      ...m,
      config_schema: { type: "object", properties: { archive: { type: "string", default: "auto" } } },
    } : m);
    mockApi([{ path: "/download-modules", body: () => changed }]);
    const form = await open();
    await pick(user, form, /^http /);
    const archive = within(form).getByRole("combobox", { name: /^archive/i });
    await user.click(archive);
    await user.click(await screen.findByRole("option", { name: /Tar or compressed tar/ }));
    await user.click(within(form).getByRole("button", { name: "Add a pattern" }));
    await user.click(archive);
    await user.click(await screen.findByRole("option", { name: /Read as a single file/ }));
    expect(within(form).getByLabelText("Files to take (entry 2)")).toHaveValue("");
    await user.click(within(form).getByRole("button", { name: "Remove entry 2" }));
    expect(within(form).queryByLabelText(/Files to take/)).toBeNull();
  });

  it("offers a module that writes one format only that one, says why, and sends it", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([created]);
    const form = await open();
    await user.type(within(form).getByLabelText(/^Name/), "Threats");
    await pick(user, form, /^alphamountain_threat_1000 /);
    // Its one file's feed starts from the module's default feed: plain, not adblock.
    const format = formatOf(form);
    expect(format).toHaveTextContent("plain");
    expect(format).toHaveAccessibleDescription(/alphamountain_threat_1000 writes plain files, so its feeds read them as that\./);
    const options = await optionsNow(user, format);
    expect(options.map((o) => o.textContent)).toEqual(["plain"]);
    await user.click(options[0]!);
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ module: "alphamountain_threat_1000", files: [{ match: "community-threat-1000", feed: { format: "plain" } }] });
  });

  it("offers a module that writes every format all of them, with no word about it", async () => {
    const user = userEvent.setup();
    mockApi();
    const form = await open();
    await pick(user, form, /^http /);
    const format = formatOf(form);
    expect(format).not.toHaveAccessibleDescription(/writes/);
    expect((await optionsNow(user, format)).map((o) => o.textContent)).toEqual(["adblock", "hosts", "plain", "suricata", "misp-warninglist"]);
  });

  it("starts a new pattern from the module's default feed, and shows core's refusal of a format at the format", async () => {
    const user = userEvent.setup();
    const refused = { severity: "error", entity: "feed_provider", id: "lists", field: "files[0].feed.format", code: "format_not_supported", message: "a github feed's format must be hosts or plain" };
    const changed = modules((m) => (m.id === "github" ? { ...m, formats: ["hosts", "plain"], default_feed: { format: "plain", category: "security" } } : m));
    const { calls } = mockApi([
      { path: "/download-modules", body: () => changed },
      { method: "POST", path: "/feed-providers", refuses: true, body: () => reply(422, { error: { code: "validation", message: refused.message, issues: [refused] } }) },
    ]);
    const form = await open();
    await user.type(within(form).getByLabelText(/^Name/), "Lists");
    await pick(user, form, /^github /);
    await user.type(within(form).getAllByLabelText(/^owner/i)[0]!, "hagezi");
    await user.type(within(form).getAllByLabelText(/^repo/i)[0]!, "dns-blocklists");
    await user.click(within(form).getByRole("button", { name: /Add a pattern/ }));
    const entry = within(form).getByRole("textbox", { name: /^Files to take \(entry 1\)/ });
    await user.type(entry, "plain/*.txt");
    await user.click(within(form).getByRole("button", { name: "Create provider" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    // The entry started from the module's default feed, every setting of it.
    expect(mutations(calls)[0]!.body).toMatchObject({ module: "github", files: [{ match: "plain/*.txt", default_category: "security", feed: { format: "plain" } }] });
    // Core's refusal is said at the entry, and at the format inside it, whose settings open for it.
    await waitFor(() => expect(entry).toHaveAccessibleDescription(/the feed settings \(format\): a github feed's format must be hosts or plain/), T);
    const format = formatOf(form);
    expect(format).toBeVisible();
    expect(format).toHaveAttribute("aria-invalid", "true");
    expect(format.closest("details")).toHaveAttribute("open");
    expect(within(format.closest("details") as HTMLElement).getByText("a github feed's format must be hosts or plain")).toBeInTheDocument();
    expect((await optionsNow(user, format)).map((o) => o.textContent)).toEqual(["hosts", "plain"]);
  });
});
