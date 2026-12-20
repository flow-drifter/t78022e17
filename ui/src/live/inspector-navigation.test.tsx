import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { qk } from "@/api/queries/keys";
import { mockApi } from "@/test/mock-api";
import { emptyProfileSupportRoutes, makeTestProfile, makeTestResolved, renderProfileLive } from "./profile-test-helpers";

const home = makeTestProfile("home", "Home DNS");
const work = makeTestProfile("work", "Work DNS");
const guest = makeTestProfile("guest", "Guest");

function openProfiles(path: string) {
  mockApi([
    { path: "/profiles", body: { items: [home, work, guest], next_cursor: null } },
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
  it("returns to one filtered list after switching rows, with a preceding page and working Forward", async () => {
    openProfiles("/overview");
    const nav = await screen.findByRole("navigation", { name: "Main navigation" });
    fireEvent.click(within(nav).getByRole("link", { name: "Profiles" }));
    await screen.findByRole("link", { name: "Home DNS" });
    fireEvent.change(screen.getByLabelText("Search profiles"), { target: { value: "DNS" } });
    const opener = row("Home DNS");
    expect(opener).toHaveAttribute("href", "/profiles/home?q=DNS");
    for (const modifier of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
      let handled = false;
      document.addEventListener("click", (event) => {
        handled = event.defaultPrevented;
        event.preventDefault(); // Suppress jsdom's own attempt to follow the link.
      }, { once: true });
      fireEvent.click(opener, modifier);
      expect(handled).toBe(false);
      expect(currentPath()).toBe("/profiles?q=DNS");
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
    expect(currentPath()).toBe("/profiles/home?q=DNS");
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work?q=DNS");
    expect(closeButton()).toHaveFocus();
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work?q=DNS");
    fireEvent.keyDown(closeButton(), { key: "Escape" });
    await waitFor(() => expect(row("Work DNS")).toHaveFocus());
    expect(currentPath()).toBe("/profiles?q=DNS");
    history.back();
    await waitFor(() => expect(currentPath()).toBe("/overview"));
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles?q=DNS"));
    expect(screen.queryByRole("complementary", { name: "Details" })).toBeNull();
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles/home?q=DNS"));
    history.forward();
    await waitFor(() => expect(currentPath()).toBe("/profiles/work?q=DNS"));
    fireEvent.click(closeButton());
    await waitFor(() => expect(currentPath()).toBe("/profiles?q=DNS"));
  });

  it("uses the refreshed order, stops when the selected row disappears, and keeps the changed filter", async () => {
    const { qc } = openProfiles("/profiles");
    fireEvent.click(await screen.findByRole("link", { name: "Home DNS" }));
    qc.setQueryData(qk.config("profiles"), [work, home]);
    await waitFor(() => expect(screen.queryByRole("link", { name: "Guest" })).toBeNull());
    fireEvent.keyDown(closeButton(), { key: "ArrowUp" });
    expect(currentPath()).toBe("/profiles/work");
    const search = screen.getByLabelText("Search profiles");
    fireEvent.change(search, { target: { value: "Home" } });
    expect(screen.queryByRole("link", { name: "Work DNS" })).toBeNull();
    fireEvent.keyDown(closeButton(), { key: "ArrowDown" });
    expect(currentPath()).toBe("/profiles/work?q=Home");
    fireEvent.keyDown(closeButton(), { key: "Escape" });
    expect(currentPath()).toBe("/profiles?q=Home");
    expect(search).toHaveFocus();
  });

  it("replaces a directly entered inspector without traversing out of the console", async () => {
    const go = vi.spyOn(history, "go");
    openProfiles("/profiles/home/settings?q=DNS");
    await screen.findByRole("link", { name: "Home DNS" });
    fireEvent.click(closeButton());
    expect(currentPath()).toBe("/profiles?q=DNS");
    expect(go).not.toHaveBeenCalled();
    expect(row("Home DNS")).toHaveFocus();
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
