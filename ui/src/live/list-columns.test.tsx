import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mock-api";
import { emptyProfileSupportRoutes, makeTestProfile, renderProfileLive } from "./profile-test-helpers";

const KEY = "picket.columns.Profiles";

async function openMenu() {
  mockApi([
    { path: "/profiles", body: { items: [makeTestProfile("home", "Home DNS")], next_cursor: null } },
    { path: "/upstream-groups", body: { items: [{ id: "cf", name: "Cloudflare" }], next_cursor: null } },
    ...emptyProfileSupportRoutes(),
  ]);
  const view = renderProfileLive("/profiles");
  await screen.findByRole("link", { name: "Home DNS" });
  fireEvent.click(screen.getByRole("button", { name: "Columns" }));
  return { ...view, menu: within(await screen.findByRole("dialog", { name: "Columns" })) };
}
const table = () => screen.getByRole("table", { name: "Profiles" });

describe("the columns of a list", () => {
  beforeEach(() => localStorage.clear());

  it("switches any but the first column off, keeps the choice, and Reset brings them back", async () => {
    const { menu, unmount } = await openMenu();
    const names = ["Queries", "Upstream group", "Temporary allows", "Assignments"];
    expect(menu.getAllByRole("switch").map((s) => s.getAttribute("aria-label"))).toEqual(names);
    fireEvent.click(menu.getByRole("switch", { name: "Queries" }));
    expect(table()).toHaveClass("hide-2");
    expect(JSON.parse(localStorage.getItem(KEY) ?? "null")).toEqual(["Queries"]);
    unmount();

    const again = await openMenu();
    const queries = again.menu.getByRole("switch", { name: "Queries" });
    expect(queries).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Columns" })).toHaveClass("selected");
    fireEvent.click(again.menu.getByRole("button", { name: "Reset" }));
    expect(queries).toBeChecked();
    expect(table().className).not.toContain("hide-");
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it("shows every column where the kept choice can't be read, and works without storage", async () => {
    localStorage.setItem(KEY, "{broken");
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("refused", "SecurityError");
    });
    const { menu } = await openMenu();
    expect(table().className).not.toContain("hide-");
    fireEvent.click(menu.getByRole("switch", { name: "Queries" }));
    await waitFor(() => expect(table().className).toContain("hide-"));
  });
});
