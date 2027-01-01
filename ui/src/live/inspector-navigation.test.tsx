import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { qk } from "@/api/queries/keys";
import { mockApi } from "@/test/mock-api";
import { emptyProfileSupportRoutes, makeTestProfile, makeTestResolved, renderProfileLive } from "./profile-test-helpers";

const home = makeTestProfile("home", "Home DNS");
const work = makeTestProfile("work", "Work DNS");
const guest = makeTestProfile("guest", "Guest");

function openProfiles(path: string, items = [home, work, guest]) {
  mockApi([
    { path: "/profiles", body: { items, next_cursor: null } },
    { path: "/profiles/home/resolved", body: makeTestResolved(home) },
    { path: "/profiles/work/resolved", body: makeTestResolved(work) },
    { path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
    ...emptyProfileSupportRoutes(),
  ]);
  return renderProfileLive(path);
}

const currentPath = () => location.pathname + location.search;
const closeButton = () => screen.getByRole("button", { name: "Close details" });
const row = (name: string) => within(screen.getByRole("table", { name: "Profiles" })).getByRole("link", { name });

describe("live inspector keyboard navigation and list history", () => {
  it("returns to the same list after switching rows, with a preceding page and working Forward", async () => {
    openProfiles("/overview?window=1h", [home, work]);
    const nav = await screen.findByRole("navigation", { name: "Main navigation" });
    fireEvent.click(within(nav).getByRole("link", { name: "Profiles" }));
    await screen.findByRole("link", { name: "Home DNS" });
    const opener = row("Home DNS");
    expect(opener).toHaveAttribute("href", "/profiles/home?window=1h");
    for (const modifier of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
      let handled = false;
      document.addEventListener("click", (event) => {
        handled = event.defaultPrevented;
        event.preventDefault(); // Suppress jsdom's own attempt to follow the link.
      }, { once: true });
      fireEvent.click(opener, modifier);
      expect(handled).toBe(false);
      expect(currentPath()).toBe("/profiles?window=1h");
    }
    opener.focus();
    // Native Enter activation dispatches a click with zero detail.
    fireEvent.click(opener, { detail: 0 });
    expect(closeButton()).toHaveFocus();
    for (const modifier of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }]) {
      expect(fireEvent.keyDown(closeButton(), { key: "ArrowDown", ...modifier })).toBe(true);
    }
    for (const ime of [{ isComposing: true }, { keyCode: 229 }]) {
      expect(fireEvent.keyDown(closeButton(), { key: "ArrowDown", ...ime })).toBe(true);
      expect(fireEvent.keyDown(closeButton(), { key: "Escape", ...ime })).toBe(true);
    }
    expect(currentPath()).toBe("/profiles/home?window=1h");
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work?window=1h");
    expect(closeButton()).toHaveFocus();
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work?window=1h");
    fireEvent.keyDown(closeButton(), { key: "Escape" });
    await waitFor(() => expect(row("Work DNS")).toHaveFocus());
    expect(currentPath()).toBe("/profiles?window=1h");
    history.back();
    await waitFor(() => expect(currentPath()).toBe("/overview?window=1h"));
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles?window=1h"));
    expect(screen.queryByRole("complementary", { name: "Details" })).toBeNull();
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles/home?window=1h"));
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles/work?window=1h"));
    fireEvent.click(closeButton());
    await waitFor(() => expect(currentPath()).toBe("/profiles?window=1h"));
  });

  it("goes to the next row after a click anywhere on a row, and keeps that row in sight", async () => {
    openProfiles("/profiles");
    fireEvent.click((await screen.findByRole("row", { name: /Guest/ })).querySelectorAll("td")[1]!);
    expect(currentPath()).toBe("/profiles/guest");
    const inSight = vi.mocked(Element.prototype.scrollIntoView);
    inSight.mockClear();
    const workspace = screen.getByRole("main");
    workspace.focus();
    fireEvent.keyDown(workspace, { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/home");
    expect(inSight.mock.contexts).toEqual([screen.getByRole("row", { name: /Home DNS/ })]);
    row("Home DNS").focus();
    fireEvent.keyDown(row("Home DNS"), { key: "ArrowUp" });
    expect(currentPath()).toBe("/profiles/guest");
    // Another row's link, a button or a field keeps its arrow keys.
    for (const control of [row("Work DNS"), screen.getByRole("button", { name: "Columns" })]) {
      control.focus();
      fireEvent.keyDown(control, { key: "ArrowDown" });
      expect(currentPath()).toBe("/profiles/guest");
    }
  });

  it("opens the next record at the same place, once it is there", async () => {
    openProfiles("/profiles");
    fireEvent.click(await screen.findByRole("link", { name: "Home DNS" }));
    const body = () => screen.getByRole("tabpanel");
    await waitFor(() => expect(body().querySelector(".loading, .placeholder")).toBeNull());
    body().scrollTop = 240;
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work");
    await waitFor(() => expect(body().querySelector(".loading, .placeholder")).toBeNull());
    await waitFor(() => expect(body().scrollTop).toBe(240));
  });

  it("starts a new form in its first field", async () => {
    openProfiles("/profiles");
    fireEvent.click(await screen.findByRole("link", { name: "New profile" }));
    await waitFor(() => expect(screen.getByRole("textbox", { name: "Profile name" })).toHaveFocus());
  });

  it("uses the refreshed order, and stops when the selected row disappears", async () => {
    const { qc } = openProfiles("/profiles");
    fireEvent.click(await screen.findByRole("link", { name: "Home DNS" }));
    // By name, whatever order Core sends.
    const renamed = { ...work, name: "Away DNS" };
    qc.setQueryData(qk.config("profiles"), [home, renamed]);
    await waitFor(() => expect(screen.queryByRole("link", { name: "Guest" })).toBeNull());
    fireEvent.keyDown(closeButton(), { key: "ArrowUp" });
    expect(currentPath()).toBe("/profiles/work");
    qc.setQueryData(qk.config("profiles"), [home]);
    await waitFor(() => expect(screen.queryByRole("link", { name: "Away DNS" })).toBeNull());
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work");
    fireEvent.keyDown(closeButton(), { key: "Escape" });
    await waitFor(() => expect(currentPath()).toBe("/profiles"));
    await waitFor(() => expect(screen.getByRole("link", { name: "New profile" })).toHaveFocus());
  });

  it("replaces a directly entered inspector without traversing out of the console", async () => {
    const go = vi.spyOn(history, "go");
    openProfiles("/profiles/home/settings?window=1h");
    await screen.findByRole("link", { name: "Home DNS" });
    fireEvent.click(closeButton());
    expect(currentPath()).toBe("/profiles?window=1h");
    expect(go).not.toHaveBeenCalled();
    expect(row("Home DNS")).toHaveFocus();
  });

  it("goes to the Filter button of a list that has no other control", async () => {
    const alert = { id: 41, kind: "edge_offline", title: "Gateway offline", severity: "warning", type: "operational", area: "health", state: "resolved", first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-19T10:00:00Z", count: 1, details: {} };
    mockApi([
      { path: "/alerts", body: { items: [], next_cursor: null } },
      { path: "/alerts/41", body: { alert, history: [], evidence: [] } },
    ]);
    renderProfileLive("/alerts/41");
    fireEvent.keyDown(await screen.findByRole("button", { name: "Close details" }), { key: "Escape" });
    await waitFor(() => expect(currentPath()).toBe("/alerts"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Filter" })).toHaveFocus());
  });

  it("preserves editing and guards close once, including after a cancelled discard", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    openProfiles("/profiles");
    fireEvent.click(await screen.findByRole("link", { name: "Home DNS" }));
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const input = await screen.findByLabelText("Profile name");
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.change(input, { target: { value: "Unfinished" } });
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/home/settings");
    expect(screen.queryByRole("alertdialog")).toBeNull();
    fireEvent.keyDown(closeButton(), { key: "Escape" });
    fireEvent.click(await screen.findByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(input).toHaveValue("Unfinished");
    fireEvent.click(closeButton());
    fireEvent.click(await screen.findByRole("button", { name: "Discard changes" }));
    await waitFor(() => expect(currentPath()).toBe("/profiles"));
    expect(confirm).not.toHaveBeenCalled();
    await waitFor(() => expect(row("Home DNS")).toHaveFocus());
  });
});
