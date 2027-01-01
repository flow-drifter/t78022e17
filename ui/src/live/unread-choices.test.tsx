// A saved choice whose list can't be read is kept and named, and never called missing.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi, reply, type Route } from "@/test/mock-api";
import { viewOf } from "@/test/net-model";
import { LiveApp } from "./app";

const list = (path: string, ...items: unknown[]): Route => ({ path, pure: true, body: { items, next_cursor: null } });
const failing = (path: string): Route => ({
  path,
  refuses: true,
  body: () => reply(503, { error: { code: "unavailable", message: "busy" } }),
});

function open(address: string, routes: Route[]) {
  mockApi(routes);
  window.history.replaceState(null, "", address);
  const qc = makeQueryClient({ retry: false });
  render(<LiveApp queryClient={qc} />);
  return { read: (key: string) => waitFor(() => expect(qc.getQueryState(["config", key])?.status).not.toBe("pending")) };
}

describe("a saved choice whose list can't be read", () => {
  it("is an upstream's trust store", async () => {
    const upstream = { id: "office", name: "Office", protocol: "dot", ip: "192.0.2.1", port: 853, tls_host: "dns.example", trust_store: "office-ca" };
    const routes = [
      list("/upstreams", upstream),
      { path: "/upstreams/office/resolved", body: viewOf("upstream", upstream) },
      { path: "/upstream-presets", body: [] },
    ];
    const page = open("/upstreams/office/settings", [...routes, failing("/trust-stores")]);
    const choice = () => screen.findByRole("combobox", { name: "Trust store" });
    await page.read("trust-stores");
    expect(await choice()).toHaveTextContent(/^office-ca$/);
    cleanup();

    // One that the list doesn't have is missing.
    const again = open("/upstreams/office/settings", [...routes, list("/trust-stores")]);
    await again.read("trust-stores");
    expect(await choice()).toHaveTextContent("office-ca (missing)");
  });

  it("is a proxy's secret", async () => {
    const proxy = {
      id: "egress",
      name: "Egress",
      protocol: "https",
      address: "192.0.2.10:443",
      reachable_from: { core: true, edges: "all" },
      authentication: { username: "svc", password_secret: "${secret:proxy-pass}" },
    };
    open("/proxies/egress/settings", [list("/proxies", proxy), list("/trust-stores"), failing("/secrets")]);
    expect(await screen.findByText("proxy-pass (saved)")).toBeInTheDocument();
    expect(screen.queryByText(/\(missing\)/)).toBeNull();
  });

  it("is the trust store or a bundle of a lookup provider", async () => {
    const provider = {
      id: "risk",
      name: "Risk",
      module: "http_json",
      enabled: true,
      trust_store: "office-ca",
      config: { url: "https://api.example/{domain}", method: "GET", verdict: { path: "$.score", block: ">= 7.0" } },
      scope: { include_bundles: ["ads"], exclude_bundles: [] },
    };
    const routes = [
      list("/lookup-providers", provider),
      { path: "/lookup-providers/risk/resolved", body: { stored: provider, effective: provider, inherited: {}, sources: {}, applies: {}, revision: "r1" } },
      { path: "/lookup-modules", body: [{ id: "http_json", plugin: false, waiting: null, config_schema: {}, presets: [] }] },
      list("/upstream-groups"),
      list("/upstreams"),
      list("/proxies"),
    ];
    const page = open("/lookup-providers/risk/settings", [...routes, failing("/trust-stores"), failing("/bundles")]);
    expect(await screen.findByRole("combobox", { name: "Trust store" })).toHaveTextContent(/^office-ca$/);
    await page.read("bundles");
    expect(await screen.findByText("Could not load bundles")).toBeInTheDocument();
    expect(screen.getByText("ads")).toBeInTheDocument();
    expect(screen.queryByText(/Unavailable/)).toBeNull();
    expect(screen.queryByText("No bundles yet.")).toBeNull();
  });

  it("is the preset of a lookup provider", async () => {
    const provider = { id: "dns1", name: "Filter", module: "dns", enabled: true, preset: { id: "quad9", params: {} }, config: { servers: { group: "g" } } };
    open("/lookup-providers/dns1/settings", [
      list("/lookup-providers", provider),
      { path: "/lookup-providers/dns1/resolved", body: { stored: provider, effective: provider, inherited: {}, sources: {}, applies: {}, revision: "r1" } },
      failing("/lookup-modules"),
      list("/upstream-groups"),
      list("/upstreams"),
      list("/proxies"),
    ]);
    expect(await screen.findByText("Could not load lookup presets")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Lookup preset" })).toHaveTextContent(/^quad9$/);
  });
});
