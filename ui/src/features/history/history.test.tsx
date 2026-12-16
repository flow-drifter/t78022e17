// History: core's change journal for every object, newest first, with what each change replaced.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };
const table = () => screen.findByRole("table", { name: "Changes to the configuration" }, T);

describe("History", () => {
  it("lists each change with its object, time and address, and shows what one change replaced", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/history");
    const rows = within(await table()).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Upstream quad9-ecs");
    expect(rows[1]).toHaveTextContent("127.0.0.1");
    // How long changes are kept, from the settings.
    expect(await screen.findByText(/Changes are kept for .+ \(Settings, Retention\)\./, undefined, T)).toBeInTheDocument();
    await user.click(within(rows[1]!).getByRole("button", { name: "Show the change" }));
    const panel = (await screen.findByRole("heading", { name: "Change to upstream quad9-ecs" }, T)).closest("section") as HTMLElement;
    expect(panel).toHaveTextContent('"Quad9 with ECS"');
    const button = within(rows[1]!).getByRole("button", { name: "Hide the change" });
    expect(button).toHaveAttribute("aria-expanded", "true");
    // The change opens under the list: its button names that region, and the focus moves there.
    const region = document.getElementById(button.getAttribute("aria-controls")!) as HTMLElement;
    expect(region).toContainElement(panel);
    await waitFor(() => expect(region).toHaveFocus(), T);
    // Hiding it from there returns to the row's button, which no longer names a region.
    await user.click(within(panel).getByRole("button", { name: "Hide the change" }));
    expect(screen.queryByRole("heading", { name: "Change to upstream quad9-ecs" })).toBeNull();
    const again = within(rows[1]!).getByRole("button", { name: "Show the change" });
    await waitFor(() => expect(again).toHaveFocus(), T);
    expect(again).not.toHaveAttribute("aria-controls");
    await user.click(again);
    await user.click(within(rows[1]!).getByRole("button", { name: "Hide the change" }));
    expect(screen.queryByRole("heading", { name: "Change to upstream quad9-ecs" })).toBeNull();
  });

  it("keeps its rows and the open change when the next page fails; Retry loads it", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const all = (fixtures["/config-changes"] as { items: { id: number }[] }).items;
    let fail = true;
    mockApi([
      {
        method: "GET",
        path: "/config-changes",
        body: (c: Call) => {
          if (!c.query.get("cursor")) return { items: all.slice(0, 2), next_cursor: "p2" };
          return fail ? reply(500, { error: { code: "internal", message: "journal unreadable" } }) : { items: all.slice(2, 4), next_cursor: null };
        },
      },
    ]);
    renderApp("/history");
    const count = async () => within(await table()).getAllByRole("row").length;
    expect(await count()).toBe(3);
    await user.click(screen.getAllByRole("button", { name: "Show the change" })[0]!);
    const open = await screen.findByRole("heading", { name: /^Change to / }, T);
    await user.click(screen.getByRole("button", { name: "Load older changes" }));
    expect(await screen.findByText(/journal unreadable/, undefined, T)).toBeInTheDocument();
    expect(await count()).toBe(3);
    expect(open).toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole("button", { name: /Retry/ }));
    await waitFor(async () => expect(await count()).toBe(5), T);
    expect(screen.queryByText(/journal unreadable/)).toBeNull();
    expect(screen.getByRole("heading", { name: /^Change to / })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load older changes" })).toBeNull();
  });

  it("says so when nothing is recorded, and is where the old Settings tab leads", async () => {
    mockApi([{ method: "GET", path: "/config-changes", body: { items: [], next_cursor: null } }]);
    const { router } = renderApp("/settings?tab=changes");
    expect(await screen.findByText("No changes are recorded", undefined, T)).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/history");
    expect(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "History" })).toHaveAttribute("href", "/history");
  });
});
