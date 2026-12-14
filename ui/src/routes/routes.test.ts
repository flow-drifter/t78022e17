import { createMemoryHistory } from "@tanstack/react-router";
import { BoxIcon } from "lucide-react";
import { describe, expect, it } from "vitest";
import { NAV_GROUPS, type NavEntry } from "@/nav/types";
import { navGroups, navItemFor } from "@/components/layout/nav";
import { makeQueryClient } from "@/lib/query-client";
import { createAppRouter } from "@/router";
import { sourceTexts } from "@/test/sources";
import { navEntries } from "./index";

// The route tree and the sidebar as the areas declare them (DESIGN §5, §10).

const router = () => createAppRouter(makeQueryClient({ retry: false }), createMemoryHistory({ initialEntries: ["/"] }));

/** Every source file of the UI, as text. */
const sources = sourceTexts(["**/*.{ts,tsx}"]);

/** The literal targets of links, navigations and redirects in a file: `to="/…"`, `to: "/…"`, `to={"/…"}`. */
function literalTargets(text: string): string[] {
  const found: string[] = [];
  for (const m of text.matchAll(/\bto(?:=\{?|:)\s*(["'])(\/[^"'`]*)\1/g)) found.push(m[2]!);
  return found;
}

describe("links", () => {
  it("every literal link target in the UI is a route", () => {
    const paths = new Set(Object.keys(router().routesByPath));
    const unknown: string[] = [];
    let seen = 0;
    for (const [file, text] of Object.entries(sources)) {
      if (/\.test\.tsx?$/.test(file) || file.startsWith("/src/test/")) continue;
      for (const to of literalTargets(text)) {
        seen += 1;
        if (!paths.has(to)) unknown.push(`${file}: ${to}`);
      }
    }
    // The scan itself works: the UI has hundreds of links.
    expect(seen).toBeGreaterThan(100);
    expect(unknown).toEqual([]);
  });

  it("finds the forms a link target is written in, and leaves other `to`s alone", () => {
    expect(literalTargets(`<Link to="/queries" /> navigate({ to: "/devices/$deviceKey" }) <Link to={"/alerts"} />`)).toEqual(["/queries", "/devices/$deviceKey", "/alerts"]);
    expect(literalTargets(`{ from: a, to: "2026-11-29T00:00:00Z" } to={target} to={\`/x/\${id}\`}`)).toEqual([]);
  });
});

describe("old addresses", () => {
  it.each([
    ["/query-log", "/queries"],
    ["/clients", "/devices"],
  ])("%s goes to %s", async (from, to) => {
    const r = createAppRouter(makeQueryClient({ retry: false }), createMemoryHistory({ initialEntries: [from] }));
    await r.load();
    expect(r.state.location.pathname).toBe(to);
  });

  it("keeps a client's page for any name, also one that reads like a page", async () => {
    const r = createAppRouter(makeQueryClient({ retry: false }), createMemoryHistory({ initialEntries: ["/clients/profile"] }));
    await r.load();
    expect(r.state.location.pathname).toBe("/clients/profile");
    expect(r.state.matches.at(-1)?.routeId).toBe("/clients/$clientName");
  });
});

describe("the sidebar", () => {
  it("every item is a route, once, in a known group", () => {
    const paths = new Set(Object.keys(router().routesByPath));
    const groups = new Set<string>(NAV_GROUPS.map((g) => g.id));
    for (const e of navEntries) {
      expect(paths.has(e.to), e.to).toBe(true);
      expect(groups.has(e.group), `${e.to}: ${e.group}`).toBe(true);
    }
    expect(new Set(navEntries.map((e) => e.to)).size).toBe(navEntries.length);
    expect(new Set(navEntries.map((e) => e.label)).size).toBe(navEntries.length);
  });

  it("lists the groups in their order and each group's items by their order", () => {
    const groups = navGroups();
    const order = NAV_GROUPS.map((g) => g.id as string);
    expect(groups.map((g) => g.id)).toEqual(order.filter((id) => groups.some((g) => g.id === id)));
    expect(groups[0]).toMatchObject({ id: "overview", label: null });
    expect(groups[0]!.items.map((i) => i.to)).toEqual(["/"]);
    for (const g of groups) expect(g.items.map((i) => i.order)).toEqual([...g.items.map((i) => i.order)].sort((a, b) => a - b));
    expect(groups.find((g) => g.id === "protect")!.items.map((i) => i.label)).toEqual(["Networks", "Client Devices", "UniFi Devices", "Profiles"]);
    expect(groups.find((g) => g.id === "investigate")!.items.map((i) => i.label).slice(0, 2)).toEqual(["Queries", "Alerts"]);
  });

  it("an area's new item appears from its declaration alone", () => {
    const extra: NavEntry = { group: "protect", order: 5, to: "/alerts", label: "Schedules", icon: BoxIcon, owns: ["/new/schedule", "/schedules/"] };
    const protect = navGroups([...navEntries, extra]).find((g) => g.id === "protect")!;
    expect(protect.items[0]!.label).toBe("Schedules");
    expect(navItemFor("/new/schedule", [extra])).toBe("/alerts");
    expect(navItemFor("/schedules/night", [extra])).toBe("/alerts");
    expect(navItemFor("/schedules", [extra])).toBeNull();
  });

  it("marks the item a page belongs to: its own, one beneath it, or one it owns", () => {
    expect(navItemFor("/")).toBe("/");
    expect(navItemFor("/queries")).toBe("/queries");
    expect(navItemFor("/devices/02:aa:bb:cc:dd:01")).toBe("/client-devices");
    // A client entry and its create page are reached from Devices.
    expect(navItemFor("/clients/tablet")).toBe("/client-devices");
    expect(navItemFor("/new/client")).toBe("/client-devices");
    expect(navItemFor("/new/profile")).toBe("/profiles");
    // A profile's devices are a page of the profile.
    expect(navItemFor("/profiles/p1/devices")).toBe("/profiles");
    // A path that only starts with an item's letters is not beneath it.
    expect(navItemFor("/queries-old")).toBeNull();
    expect(navItemFor("/no-such-page")).toBeNull();
  });
});
