// Trust stores (#11, decision record 0220): the list under Network with what each store trusts
// (Mozilla's roots and its certificates, or its certificates only, #73), first expiry and what uses
// it; a store's pages (a PEM form, then the certificates as core read them); deletes refused while
// something uses the store; and the picker on an upstream, a feed provider, a lookup provider and
// an HTTPS proxy, with a store made where it is needed.
import { afterEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fixtures from "@/test/fixtures/core.json";
import { entityStore } from "@/test/helpers";
import { mockApi, reply, type Call, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { clearFollows } from "@/features/rollout/follow";
import { LOOKUP_LAYERS, intentOf } from "@/features/lists/inherit";
import { earliest, effectiveRoots, expiryOf, pemProblem, trustStoreUsers } from "./certificates";

afterEach(() => clearFollows());

type Rec = Record<string, unknown>;
const T = { timeout: 8000 };
const fx = fixtures as unknown as Record<string, { items: Rec[] }>;
const page = (items: unknown[]) => ({ items, next_cursor: null });
const DAY = 86_400_000;
const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();

const PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ2E=\n-----END CERTIFICATE-----\n";
const KEY = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n";
const cert = (subject: string, days: number) => ({ subject, issuer: subject, not_before: at(-30), not_after: at(days), ca: true });
const HOME = { id: "home-ca", name: "Home CA", pem: PEM + PEM, mozilla_roots: false, certificates: [cert("CN=Home CA 2027", 700), cert("CN=Home CA", 12)] };
const LAB = { id: "lab-ca", name: "Lab CA", pem: PEM, certificates: [cert("CN=Lab CA", 400)] };
const LAN_DOT = { id: "lan-dot", name: "LAN DoT", protocol: "dot" as const, ip: "192.168.1.53", port: 853, tls_host: "dns.home.arpa", path: null, operator: "lan", trust_store: "home-ca" };

/** Core's trust stores: a save answers with the certificates core read from the PEM. */
function stores(initial: Rec[]): { routes: Route[]; list: () => Rec[] } {
  let items = [...initial];
  const one = /^\/trust-stores\/[^/]+$/;
  const idOf = (c: Call) => decodeURIComponent(c.path.split("/")[2] ?? "");
  const missing = () => reply(404, { error: { code: "not_found", message: "no trust_store" } });
  const parsed = (c: Call): Rec => ({ ...(c.body as Rec), certificates: [cert("CN=Pasted CA", 200)] });
  return {
    routes: [
      { method: "GET", path: "/trust-stores", pure: true, body: () => page(items) },
      { method: "GET", path: one, pure: true, body: (c: Call) => items.find((t) => t.id === idOf(c)) ?? missing() },
      {
        method: "POST",
        path: "/trust-stores",
        status: 201,
        body: (c: Call) => {
          const saved = parsed(c);
          items = [...items, saved];
          return { id: saved.id, entity: saved, warnings: [] };
        },
      },
      {
        method: "PUT",
        path: one,
        body: (c: Call) => {
          const saved = parsed(c);
          items = items.map((t) => (t.id === idOf(c) ? saved : t));
          return { id: idOf(c), entity: saved, warnings: [] };
        },
      },
      {
        method: "DELETE",
        path: one,
        body: (c: Call) => {
          items = items.filter((t) => t.id !== idOf(c));
          return { id: idOf(c), entity: null, warnings: [] };
        },
      },
    ],
    list: () => items,
  };
}

describe("trust store helpers", () => {
  it("find the first expiry, word it, and refuse anything but certificates", () => {
    expect(earliest(HOME)?.subject).toBe("CN=Home CA");
    expect(expiryOf(at(-1))).toBe("expired");
    expect(expiryOf(at(10))).toBe("soon");
    expect(expiryOf(at(90))).toBe("valid");
    expect(pemProblem(PEM, false)).toBeNull();
    expect(pemProblem(PEM + KEY, true)).toMatch(/never paste a key/);
    expect(pemProblem("Subject: x\n" + PEM, false)).toMatch(/outside/);
    expect(pemProblem("-----BEGIN CERTIFICATE-----\nAAAA\n", false)).toMatch(/not closed/);
    // #73: none is fine while the store trusts Mozilla's roots too.
    expect(pemProblem("", false)).toMatch(/Paste one or more/);
    expect(pemProblem("  \n", true)).toBeNull();
    // #73: what a store trusts, in words; a store that doesn't say trusts Mozilla's roots too.
    expect(effectiveRoots(HOME)).toBe("2 certificates only");
    expect(effectiveRoots(LAB)).toBe("Mozilla's roots + 1 certificate");
    expect(effectiveRoots({ mozilla_roots: true, certificates: [] })).toBe("Mozilla's roots");
    const users = trustStoreUsers("home-ca", [LAN_DOT], [{ id: "lists", name: "Lists", trust_store: "home-ca" }], [], [{ id: "relay", name: "Relay", address: "192.0.2.1:443", trust_store: "home-ca" }]);
    expect(users.map((u) => `${u.kind}:${u.label}`)).toEqual(["Upstream:LAN DoT", "Feed provider:Lists", "Proxy:Relay"]);
  });
});

describe("the Trust stores page", () => {
  it("includes each edge's controller that trusts the store in its impact", () => {
    const c = [{ edge: "north", trust_store: "home-ca" }, { edge: "south", trust_store: "lab-ca" }];
    expect(trustStoreUsers("home-ca", [], [], [], [], c)).toMatchObject([{ kind: "UniFi controller", label: "north", to: "/new/edge/$edgeId", params: { edgeId: "north" }, search: { tab: "unifi" } }]);
    expect(trustStoreUsers("home-ca", [], [], [], [], c, [{ id: "north", gateway_id: "gw-1" }])).toMatchObject([{ to: "/unifi-devices/$id", params: { id: "gw-1" } }]);
    expect(trustStoreUsers("lab-ca", [], [], [], [], c)).toMatchObject([{ label: "south" }]);
    expect(trustStoreUsers("other-ca", [], [], [], [], c)).toEqual([]);
  });

  it("lists each store with what it trusts, first expiry and what uses it, under Network", async () => {
    mockApi([
      ...stores([HOME, LAB, { id: "public", name: "Public only", pem: "", mozilla_roots: true, certificates: [] }]).routes,
      { method: "GET", path: "/upstreams", body: page([...fx["/upstreams"]!.items, LAN_DOT]) },
    ]);
    renderApp("/trust-stores");
    const table = await screen.findByRole("table", { name: "Trust stores" }, T);
    const home = within(table).getByRole("link", { name: "Home CA" }).closest("tr")!;
    expect(within(home).getByText("2 certificates only")).toBeVisible();
    expect(within(home).getByText("Within 30 days")).toBeVisible();
    expect(within(home).getByRole("link", { name: "LAN DoT" })).toHaveAttribute("href", "/upstreams/lan-dot");
    const lab = within(table).getByRole("link", { name: "Lab CA" }).closest("tr")!;
    expect(within(lab).getByText("Mozilla's roots + 1 certificate")).toBeVisible();
    expect(within(lab).getByText("Unused")).toBeVisible();
    // A store of Mozilla's roots alone has nothing of its own to expire, and nothing unread.
    const only = within(table).getByRole("link", { name: "Public only" }).closest("tr")!;
    expect(within(only).getByText("Mozilla's roots")).toBeVisible();
    expect(within(only).getByText("None of its own")).toBeVisible();
    const nav = screen.getByRole("navigation");
    expect(within(nav).getByRole("link", { name: /Trust stores/ })).toHaveAttribute("href", "/trust-stores");
  });

  it("creates a store from pasted certificates, refusing a key before sending, then shows what core read", async () => {
    const user = userEvent.setup();
    const s = stores([]);
    const { calls } = mockApi(s.routes);
    renderApp("/new/trust-store");
    await user.type(await screen.findByLabelText(/^Name/, undefined, T), "Pasted CA");
    expect(screen.getByLabelText(/^Id/)).toHaveValue("pasted-ca");
    const pem = screen.getByLabelText(/^Certificates/);
    await user.click(pem);
    await user.paste(PEM + KEY);
    await user.click(screen.getByRole("button", { name: "Create trust store" }));
    expect(await screen.findAllByText(/never paste a key/)).not.toHaveLength(0);
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await user.clear(pem);
    await user.click(pem);
    await user.paste(PEM);
    await user.click(screen.getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(s.list()).toHaveLength(1));
    // #73: Mozilla's roots too, by default.
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ id: "pasted-ca", name: "Pasted CA", mozilla_roots: true, pem: PEM });
    const certs = await screen.findByRole("list", { name: "Certificates" }, T);
    // Its subject, and as the issuer of a self-signed certificate.
    expect(within(certs).getAllByText("CN=Pasted CA")).toHaveLength(2);
    expect(screen.getByText(/1 certificate, as core read them when they were saved. It trusts Mozilla's roots \+ 1 certificate./)).toBeVisible();
  });

  it("makes a store of its certificates only, or of Mozilla's roots alone; an empty store needs Mozilla's roots (#73)", async () => {
    const user = userEvent.setup();
    const s = stores([]);
    const { calls } = mockApi(s.routes);
    renderApp("/new/trust-store");
    await user.type(await screen.findByLabelText(/^Name/, undefined, T), "Only mine");
    const mozilla = screen.getByRole("switch", { name: /Trust Mozilla's roots too/ });
    expect(mozilla).toBeChecked();
    expect(document.querySelector("[data-slot=effective-roots]")).toHaveTextContent("Trusts Mozilla's roots.");
    await user.click(mozilla);
    expect(document.querySelector("[data-slot=effective-roots]")).toHaveTextContent("Trusts nothing.");
    await user.click(screen.getByRole("button", { name: "Create trust store" }));
    expect(await screen.findAllByText(/or trust Mozilla's roots too/)).not.toHaveLength(0);
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await user.click(screen.getByLabelText(/^Certificates/));
    await user.paste(PEM);
    expect(document.querySelector("[data-slot=effective-roots]")).toHaveTextContent("Trusts 1 certificate only.");
    await user.click(screen.getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(s.list()).toHaveLength(1));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ id: "only-mine", name: "Only mine", mozilla_roots: false, pem: PEM });
  });

  it("says what uses a store and refuses to delete it until nothing does", async () => {
    const user = userEvent.setup();
    const s = stores([HOME]);
    const { calls } = mockApi([...s.routes, { method: "GET", path: "/upstreams", body: page([LAN_DOT]) }]);
    renderApp("/trust-stores/home-ca");
    const used = await screen.findByRole("list", { name: "What uses this trust store" }, T);
    expect(within(used).getByRole("link", { name: "LAN DoT" })).toBeVisible();
    const certs = screen.getByRole("list", { name: "Certificates" });
    expect(within(certs).getAllByRole("listitem")).toHaveLength(2);
    expect(within(certs).getByText("Expires within 30 days")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Delete trust store" }));
    expect(await screen.findByText(/is in use and cannot be deleted yet/)).toBeVisible();
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  });
});

describe("the trust store picker", () => {
  it("on an upstream: the public authorities by default, a saved store, or one made in place", async () => {
    const user = userEvent.setup();
    const s = stores([LAB]);
    const ups = entityStore("upstreams", [{ ...LAN_DOT, trust_store: null }]);
    const { calls } = mockApi([...s.routes, ...ups.routes]);
    renderApp("/upstreams/lan-dot");
    await user.click(await screen.findByRole("button", { name: /^Advanced/ }, T));
    const trigger = screen.getByRole("button", { name: /^Trust store/ });
    expect(trigger).toHaveTextContent("Public certificate authorities (Mozilla's list)");
    await user.click(trigger);
    let dialog = within(screen.getByRole("dialog"));
    await user.type(dialog.getByLabelText("Search trust stores"), "lab");
    expect(dialog.queryByRole("button", { name: /Public certificate authorities/ })).toBeNull();
    await user.click(dialog.getByRole("button", { name: /Lab CA/ }));
    expect(screen.getByRole("button", { name: /^Trust store/ })).toHaveTextContent("Lab CA · Mozilla's roots + 1 certificate");
    // A store made in place is the one chosen, and the upstream's form is not submitted by it.
    await user.click(screen.getByRole("button", { name: /^Trust store/ }));
    dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "New trust store" }));
    const editor = within(screen.getByRole("dialog", { name: "New trust store" }));
    await user.type(editor.getByLabelText(/^Name/), "Resolver CA");
    await user.click(editor.getByLabelText(/^Certificates/));
    await user.paste(PEM);
    await user.click(editor.getByRole("button", { name: "Create trust store" }));
    await waitFor(() => expect(screen.getByRole("button", { name: /^Trust store/ })).toHaveTextContent("Resolver CA"));
    expect(calls.some((c) => c.method === "PUT" && c.path === "/upstreams/lan-dot")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Save upstream" }));
    await waitFor(() => expect(ups.get("lan-dot")?.trust_store).toBe("resolver-ca"));
    // An upstream's trust store is one of its overrides (decision record 0220): set here, and Reset gives the public roots back.
    const reset = await screen.findByRole("button", { name: /^Inherit Trust store/ }, T);
    await user.click(reset);
    expect(screen.getByRole("button", { name: /^Trust store/ })).toHaveTextContent("Public certificate authorities (Mozilla's list)");
  });

  it("asks before dismissing a new store that holds a draft (CodeRabbit)", async () => {
    const user = userEvent.setup();
    mockApi([...stores([LAB]).routes, ...entityStore("upstreams", [{ ...LAN_DOT, trust_store: null }]).routes]);
    renderApp("/upstreams/lan-dot");
    await user.click(await screen.findByRole("button", { name: /^Advanced/ }, T));
    await user.click(screen.getByRole("button", { name: /^Trust store/ }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "New trust store" }));
    await user.type(within(screen.getByRole("dialog", { name: "New trust store" })).getByLabelText(/^Name/), "Draft CA");
    await user.keyboard("{Escape}");
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Keep editing" }));
    expect(within(screen.getByRole("dialog", { name: "New trust store" })).getByLabelText(/^Name/)).toHaveValue("Draft CA");
    await user.click(within(screen.getByRole("dialog", { name: "New trust store" })).getByRole("button", { name: "Cancel" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Discard" }));
    expect(screen.queryByRole("dialog", { name: "New trust store" })).toBeNull();
  });

  it("on an HTTP lookup provider's connection, not a dns provider's, and saved as its own (never inherited)", async () => {
    const user = userEvent.setup();
    mockApi(stores([LAB]).routes);
    renderApp("/new/lookup-provider");
    const form = await screen.findByRole("form", { name: "New lookup provider" }, T);
    await user.type(within(form).getByLabelText(/^Name/), "Risk");
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "dns" }));
    expect(within(form).queryByRole("button", { name: /^Trust store/ })).toBeNull();
    await user.click(within(form).getByRole("combobox", { name: "Module" }));
    await user.click(await screen.findByRole("option", { name: "http_json" }));
    await user.click(await within(form).findByRole("button", { name: /^Trust store/ }, T));
    await user.click(within(screen.getByRole("dialog", { name: "Choose a trust store" })).getByRole("button", { name: /Lab CA/ }));
    expect(within(form).getByRole("button", { name: /^Trust store/ })).toHaveTextContent("Lab CA");
    // A save sends it beside the identity, as a managed field: no preset can set it.
    expect(intentOf({ id: "risk", name: "Risk", module: "http_json", trust_store: "lab-ca", preset: null }, [], LOOKUP_LAYERS)).toMatchObject({ trust_store: "lab-ca" });
    expect(LOOKUP_LAYERS.managed).toContain("trust_store");
  });

  it("on a feed provider beside its proxy, and on an HTTPS proxy only", async () => {
    const user = userEvent.setup();
    const s = stores([LAB]);
    const proxies = entityStore("proxies", []);
    mockApi([...s.routes, ...proxies.routes]);
    renderApp("/new/feed-provider?start=module");
    expect(await screen.findByRole("button", { name: /^Trust store/ }, T)).toHaveTextContent("Public certificate authorities");
    expect(screen.getByText(/through the proxy's tunnel when it has one/)).toBeVisible();
    // The proxy's own trust store: HTTPS only.
    await user.click(screen.getByRole("button", { name: "Proxy" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "New proxy" }));
    const editor = within(screen.getByRole("dialog", { name: "New proxy" }));
    expect(editor.queryByRole("button", { name: /^Trust store/ })).toBeNull();
    await user.click(editor.getByRole("combobox", { name: "Protocol" }));
    await user.click(await screen.findByRole("option", { name: "HTTPS" }));
    expect(editor.getByText("The certificate authorities that vouch for this proxy's own certificate.")).toBeVisible();
    await user.click(editor.getByRole("button", { name: /^Trust store/ }));
    await user.click(within(screen.getByRole("dialog", { name: "Choose a trust store" })).getByRole("button", { name: /Lab CA/ }));
    await user.type(editor.getByLabelText(/^Name/), "Relay");
    await user.type(editor.getByLabelText(/^Proxy address/), "192.0.2.18:8443");
    await user.click(editor.getByRole("button", { name: "Create proxy" }));
    await waitFor(() => expect(proxies.list()[0]).toMatchObject({ protocol: "https", trust_store: "lab-ca" }));
  });
});
