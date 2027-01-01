// A save can end after the user has gone elsewhere. The record is there and a message says so, but the page
// they are on by then stays as it is.
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { createdId } from "@/test/generated-id";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";
import { chooseComboboxOption } from "./provider-test-helpers";

/** Opens `address` over a Core that answers a new record of `kind` only when told to. */
function open(address: string, kind: string, records: { id: string }[] = [], refusal?: unknown) {
  const saves: (() => void)[] = [];
  const { calls } = mockApi([
    { path: `/${kind}`, method: "GET", pure: true, body: () => ({ items: records, next_cursor: null }) },
    {
      path: `/${kind}`,
      method: "POST",
      status: 201,
      body: async ({ body }: Call) => {
        await new Promise<void>((done) => saves.push(done));
        if (refusal) return refusal;
        records.push(body as { id: string });
        return { id: (body as { id: string }).id, entity: body };
      },
    },
    { path: "/upstream-groups", pure: true, body: { items: [{ id: "dns", name: "DNS", upstreams: ["a"] }], next_cursor: null } },
    { path: "/bundle-status", body: [] },
    { path: "/upstreams", body: { items: [{ id: "a", name: "A", protocol: "dot", ip: "192.0.2.1", port: 853, tls_host: "dns.example", operator: "lab" }], next_cursor: null } },
    {
      path: "/lookup-modules",
      body: [{ id: "dns", name: "DNS", config_schema: { type: "object", properties: {} }, presets: [] }],
    },
    { path: "/lookup-modules/dns/resolve", method: "POST", body: ({ body }: Call) => ({ stored: body, effective: { ...(body as object), config: { servers: { group: "dns" } } }, inherited: {}, provenance: {}, chain: [], revision: "r1" }) },
    { path: "/feeds", body: { items: [], next_cursor: null } },
  ]);
  window.history.replaceState(null, "", address);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  const saving = () => waitFor(() => expect(saves).toHaveLength(1));
  return { saving, created: () => createdId(calls, `/${kind}`), answer: () => act(async () => saves[0]?.()) };
}

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const at = (path: string) => waitFor(() => expect(window.location.pathname).toBe(path));
const back = async (path: string) => {
  act(() => window.history.back());
  await at(path);
};

const ROOTS = [{ id: "roots", name: "Roots", mozilla_roots: true, pem: "" }];

describe("a save that ends late", () => {
  it("opens the new record while its form is still open", async () => {
    const core = open("/trust-stores/new", "trust-stores");
    await screen.findByLabelText("Name");
    type("Name", "Office");
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    await core.saving();
    await core.answer();
    await at(`/trust-stores/${core.created()}`);
  });

  it("leaves the record that is open by then", async () => {
    const core = open("/trust-stores/new", "trust-stores", [...ROOTS]);
    await screen.findByLabelText("Name");
    type("Name", "Office");
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    await core.saving();
    fireEvent.click(screen.getByRole("link", { name: /Roots/ }));
    await at("/trust-stores/roots");
    await core.answer();
    expect(await screen.findByText("Trust store created")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/trust-stores/roots");
  });

  it("leaves a form that was opened again", async () => {
    const core = open("/trust-stores", "trust-stores", [...ROOTS]);
    fireEvent.click(await screen.findByRole("link", { name: "New trust store" }));
    await screen.findByLabelText("Name");
    type("Name", "Office");
    fireEvent.click(screen.getByRole("button", { name: "Create trust store" }));
    await core.saving();
    await back("/trust-stores");
    act(() => window.history.forward());
    await at("/trust-stores/new");
    await screen.findByLabelText("Name");
    type("Name", "Lab");
    await core.answer();
    expect(await screen.findByText("Trust store created")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/trust-stores/new");
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(screen.getByLabelText("Name")).toHaveValue("Lab");
  });

  it("leaves a panel that was opened again", async () => {
    const core = open("/bundles", "bundles");
    const panel = async () => within(await screen.findByRole("dialog", { name: "New bundle" }));
    fireEvent.click(await screen.findByRole("link", { name: "New bundle" }));
    fireEvent.change((await panel()).getByLabelText("Name"), { target: { value: "Ads" } });
    fireEvent.click((await panel()).getByRole("button", { name: "Create bundle" }));
    await core.saving();
    await back("/bundles");
    fireEvent.click(screen.getByRole("link", { name: "New bundle" }));
    fireEvent.change((await panel()).getByLabelText("Name"), { target: { value: "Trackers" } });
    await core.answer();
    expect(await screen.findByText("Bundle Ads created")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/bundles/new");
    expect((await panel()).getByLabelText("Name")).toHaveValue("Trackers");
  });

  it.each([
    ["upstreams", "New upstream", "Create upstream"],
    ["lookup-providers", "New lookup provider", "Create provider"],
  ])("says nothing of its refusal in a form that was opened again: %s", async (kind, title, submit) => {
    const core = open(`/${kind}`, kind, [], reply(422, { error: { code: "invalid", message: "the first one was refused" } }));
    const panel = async () => within(await screen.findByRole("dialog", { name: title }));
    fireEvent.click(await screen.findByRole("link", { name: title }));
    fireEvent.change((await panel()).getByLabelText("Name"), { target: { value: "First" } });
    if (kind === "upstreams") {
      fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.1" } });
      fireEvent.click(screen.getByRole("combobox", { name: "DNS provider" }));
      fireEvent.change(screen.getByRole("combobox", { name: "Search DNS providers" }), { target: { value: "lab" } });
      fireEvent.click(await screen.findByRole("option", { name: "+ Add “lab”" }));
    } else {
      await chooseComboboxOption("Upstream group", "DNS");
    }
    fireEvent.click((await panel()).getByRole("button", { name: submit }));
    await core.saving();

    await back(`/${kind}`);
    fireEvent.click(screen.getByRole("link", { name: title }));
    fireEvent.change((await panel()).getByLabelText("Name"), { target: { value: "Second" } });
    await core.answer();
    expect((await panel()).getByLabelText("Name")).toHaveValue("Second");
    expect((await panel()).getByRole("button", { name: submit })).toBeEnabled();
    expect(screen.queryByText(/the first one was refused/)).toBeNull();
  });

  it("leaves the original when the form for its copy was closed", async () => {
    const zone = { id: "home", zone: "home.arpa", group: "dns" };
    const core = open("/forward-zones/home/settings", "forward-zones", [zone]);
    fireEvent.click(await screen.findByRole("button", { name: "Duplicate forward zone" }));
    await at("/forward-zones/home/duplicate");
    await screen.findByText("Duplicate forward zone", { selector: "strong" });
    type("DNS zone", "lab.arpa");
    fireEvent.click(screen.getByRole("button", { name: "Create forward zone" }));
    await core.saving();
    await back("/forward-zones/home/settings");
    await core.answer();
    expect(await screen.findByText("Forward zone duplicated")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/forward-zones/home/settings");
  });
});
