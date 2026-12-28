// "Save mine over it" after a conflict: only the fields edited in the form replace what was saved elsewhere.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ProxyDef, TrustStoreDef } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, type Call } from "@/test/mock-api";
import { LiveApp } from "./app";

const LIST = { items: [], next_cursor: null };

/** Core holding one entity of `kind`; `saved` is what it has now. */
function serve<T extends { id: string }>(kind: "proxies" | "trust-stores", first: T) {
  const core = { saved: first, puts: 0 };
  mockApi([
    { method: "GET", path: `/${kind}`, pure: true, body: () => ({ items: [core.saved], next_cursor: null }) },
    { method: "GET", path: `/${kind}/${first.id}`, pure: true, body: () => core.saved },
    {
      method: "PUT",
      path: `/${kind}/${first.id}`,
      body: (c: Call) => {
        core.saved = c.body as T;
        core.puts += 1;
        return { id: first.id, entity: core.saved, warnings: [] };
      },
    },
    { method: "GET", path: "/references", pure: true, body: { used_by: [], uses: [] } },
    { method: "GET", path: "/edges", pure: true, body: LIST },
    ...["/alerts", "/secrets", ...["/proxies", "/trust-stores"].filter((p) => p !== `/${kind}`)].map((path) => ({
      method: "GET" as const,
      path,
      pure: true,
      body: LIST,
    })),
  ]);
  return core;
}

async function renameThenSaveOver<T extends { id: string }>(
  path: string,
  core: { saved: T; puts: number },
  elsewhere: Partial<T>,
  conflict: string,
) {
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Renamed here" } });
  core.saved = { ...core.saved, ...elsewhere };
  fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
  expect(await screen.findByText(conflict)).toBeInTheDocument();
  expect(core.puts).toBe(0);
  fireEvent.click(screen.getByRole("button", { name: "Save mine over it" }));
  await waitFor(() => expect(core.puts).toBe(1));
}

const PROXY: ProxyDef = {
  id: "egress",
  name: "Egress",
  protocol: "https",
  address: "192.0.2.10:3128",
  reachable_from: { core: true, edges: "all" },
  authentication: { username: "picket", password_secret: "${secret:proxy_pass}" },
};

describe("Save mine over it (#2138)", () => {
  it("keeps a proxy's address, reachability and login saved elsewhere", async () => {
    const core = serve("proxies", PROXY);
    const elsewhere: Partial<ProxyDef> = {
      address: "192.0.2.11:3128",
      reachable_from: { core: true, edges: [] },
      // The other kind of login: no field of the old one may stay beside it.
      authentication: { username_secret: "${secret:proxy_user}", password_secret: "${secret:new_pass}" },
    };
    await renameThenSaveOver("/proxies/egress/settings", core, elsewhere, "Proxy changed elsewhere");
    expect(core.saved).toEqual({ ...PROXY, ...elsewhere, name: "Renamed here" });
  });

  it("keeps a proxy's own protocol fields when the protocol changed elsewhere", async () => {
    const core = serve("proxies", { ...PROXY, tls_server_name: "proxy.example" });
    const elsewhere: Partial<ProxyDef> = { protocol: "socks5", tls_server_name: null };
    await renameThenSaveOver("/proxies/egress/settings", core, elsewhere, "Proxy changed elsewhere");
    expect(core.saved).toEqual({ ...PROXY, ...elsewhere, name: "Renamed here", trust_store: undefined });
  });

  it("keeps a trust store's root setting saved elsewhere", async () => {
    const pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
    const store: TrustStoreDef = { id: "lan-ca", name: "LAN CA", mozilla_roots: true, pem };
    const core = serve("trust-stores", store);
    await renameThenSaveOver("/trust-stores/lan-ca/settings", core, { mozilla_roots: false }, "Trust store changed elsewhere");
    expect(core.saved).toEqual({ ...store, mozilla_roots: false, name: "Renamed here" });
  });
});
