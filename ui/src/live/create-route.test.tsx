import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { makeQueryClient } from "@/lib/query-client";
import { mockApi } from "@/test/mock-api";
import { LiveApp } from "./app";

const EMPTY = { items: [], next_cursor: null };

function open(path: string) {
  window.history.replaceState(null, "", path);
  render(<LiveApp queryClient={makeQueryClient({ retry: false })} />);
}

describe("panels with an address", () => {
  it("opens an upstream's form by its address, closes it without asking while it is untouched, and starts anew", async () => {
    mockApi([
      { path: "/upstreams", body: EMPTY },
      { path: "/upstream-presets", body: [] },
      { path: "/trust-stores", body: EMPTY },
    ]);
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    open("/upstreams/new");
    const panel = () => screen.findByRole("dialog", { name: "New upstream" });
    fireEvent.click(within(await panel()).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(window.location.pathname).toBe("/upstreams"));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();

    // Back discards a draft for good.
    fireEvent.click(await screen.findByRole("link", { name: "New upstream" }));
    fireEvent.change(within(await panel()).getByLabelText("Name"), { target: { value: "Draft" } });
    act(() => window.history.back());
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New upstream" })).not.toBeInTheDocument());
    expect(confirm).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole("link", { name: "New upstream" }));
    expect(within(await panel()).getByLabelText("Name")).toHaveValue("");
    confirm.mockRestore();
  });

  it("asks before it drops what was typed into a new bundle", async () => {
    mockApi([{ path: "/bundles", body: EMPTY }, { path: "/bundle-status", body: [] }, { path: "/feeds", body: EMPTY }]);
    open("/bundles/new");
    const panel = await screen.findByRole("dialog", { name: "New bundle" });
    fireEvent.change(within(panel).getByLabelText("Name"), { target: { value: "Draft" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Close details" }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/bundles/new");
  });
});
