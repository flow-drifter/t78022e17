import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { T, page } from "@/test/helpers";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { core } from "@/features/profiles/testing";
import { FOUND_SETTINGS, findSettings, holderAt } from "./settings";

const labels = (typed: string, n = 1) => findSettings(typed).slice(0, n).map((s) => s.label);

describe("what is found", () => {
  it("has a part for every setting of a page that is laid out in parts", () => {
    for (const s of FOUND_SETTINGS) if (["profiles", "edges", "feeds", "feed-providers", "lookup-providers"].includes(s.holder?.entity ?? "")) expect(s.search.step, `${s.holder?.one} ${s.path}`).toBeTruthy();
  });

  it("finds by name first, then by place or core's path, then by what it does, and needs every word", () => {
    expect(labels("blocked reply", 2)).toEqual(["Blocked reply", "Blocked reply lifetime"]);
    expect(labels("ack_wait_ms")).toEqual(["Wait for the firewall before answering"]);
    expect(labels("scrape")).toEqual(["Metrics port"]);
    expect(findSettings("blocked scrape")).toEqual([]);
    expect(findSettings("  ")).toEqual([]);
  });

  it("puts the settings of the page that is open first among equals", () => {
    const listener = holderAt("/listeners/l1")?.holder;
    expect(findSettings("tls name")[0]?.holder?.one).toBe("upstream");
    expect(findSettings("tls name", listener)[0]?.holder?.one).toBe("listener");
  });

  it("offers a gate that judges downloads only on feeds that have downloads", () => {
    const limit = FOUND_SETTINGS.find((s) => s.path === "update_gates.max_change_ratio");
    expect(limit?.fits?.({ provider: "hagezi" })).toBe(true);
    expect(limit?.fits?.({ provider: null })).toBe(false);
  });

  it("leaves out what an object cannot show: another protocol's settings, an upstream a preset builds", () => {
    const fits = (entity: string, path: string, object: object) => FOUND_SETTINGS.find((s) => s.holder?.entity === entity && s.path === path)?.fits?.(object);
    expect(fits("listeners", "udp_payload", { proto: "dns" })).toBe(true);
    expect(fits("listeners", "udp_payload", { proto: "doh" })).toBe(false);
    expect(fits("listeners", "api", { proto: "dot" })).toBe(false);
    expect(fits("listeners", "name", { proto: "dot" })).toBe(true);
    expect(fits("upstreams", "ip", { owner: null })).toBe(true);
    expect(fits("upstreams", "ip", { owner: "quad9" })).toBe(false);
  });

  it("finds a listener's setting by core's path and focuses it by its form's", () => {
    expect(findSettings("idle_timeout_ms")[0]).toMatchObject({ label: "Close an idle connection after", path: "idle_timeout_s" });
    expect(labels("mozilla roots")).toEqual(["Trust Mozilla's roots too"]);
  });

  it("knows a page of an object from a list, a trial or a new one", () => {
    expect(holderAt("/profiles/kids")).toMatchObject({ holder: { one: "profile" }, id: "kids" });
    expect(holderAt("/unifi-devices/e1/d1")).toMatchObject({ holder: { one: "edge" }, id: "e1", device: "d1" });
    for (const p of ["/profiles", "/profiles/kids/trials/b", "/new/profile", "/settings"]) expect(holderAt(p)).toBeNull();
  });
});

describe("Find a setting", () => {
  it("opens from any page with Ctrl K, asks which object, and lands on the setting's control in its part", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/profiles");
    await screen.findByRole("link", { name: "Kids" }, T);
    await user.keyboard("{Control>}k{/Control}");
    const box = await screen.findByRole("textbox", { name: "Find a setting" }, T);
    await user.type(box, "blocked reply life");
    const found = screen.getByRole("list", { name: "Settings found" });
    expect(within(found).getByRole("button")).toHaveTextContent("Blocked reply lifetimeProfiles › Blocked replies");
    await user.keyboard("{Enter}");
    const which = await screen.findByRole("textbox", { name: "Search profiles" }, T);
    await user.type(which, "kid");
    await user.keyboard("{ArrowDown}{Enter}");
    await waitFor(() => expect(router.state.location.pathname).toBe("/profiles/kids"), T);
    expect(router.state.location.search).toMatchObject({ tab: "protection", step: "blocked" });
    await waitFor(() => expect(screen.getByLabelText("Blocked reply lifetime")).toHaveFocus(), T);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("stays on the object that is open, keeping its draft", async () => {
    const user = userEvent.setup();
    core();
    const { router } = renderApp("/profiles/kids?tab=settings");
    await user.type(await screen.findByLabelText("Name", undefined, T), " two");
    await user.click(screen.getByRole("button", { name: "Find a setting" }));
    await user.type(await screen.findByRole("textbox", { name: "Find a setting" }, T), "grace");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.getByLabelText("Grace after an answer expires")).toHaveFocus(), T);
    expect(router.state.location.pathname).toBe("/profiles/kids");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("gives the focus back when it is closed without a choice", async () => {
    const user = userEvent.setup();
    core();
    renderApp("/profiles/kids?tab=settings");
    const name = await screen.findByLabelText("Name", undefined, T);
    name.focus();
    await user.keyboard("{Control>}k{/Control}");
    await waitFor(() => expect(screen.getByRole("textbox", { name: "Find a setting" })).toHaveFocus(), T);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(name).toHaveFocus(), T);
  });

  it("says when nothing matches, and when no object has the setting", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/forward-zones", body: page([]) }]);
    renderApp("/profiles");
    await user.click(await screen.findByRole("button", { name: "Find a setting" }, T));
    const box = await screen.findByRole("textbox", { name: "Find a setting" }, T);
    await user.type(box, "xyzzy");
    expect(screen.getByText("No setting matches.")).toBeInTheDocument();
    await user.clear(box);
    await user.type(box, "while the group is down");
    await user.keyboard("{Enter}");
    expect(await screen.findByText("No forward zone has this setting yet.", undefined, T)).toBeInTheDocument();
  });
});
