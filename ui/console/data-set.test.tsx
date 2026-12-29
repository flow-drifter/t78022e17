import { Menu } from "@base-ui/react/menu";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DemoDataMenu, saveDataSet, savedDataSet } from "./data-set";

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("the choice of demo data", () => {
  it("is kept for the next load", () => {
    expect(savedDataSet()).toBe("basic");
    saveDataSet("full");
    expect(savedDataSet()).toBe("full");
  });

  it("is Basic where the browser refuses storage", () => {
    const refuse = () => { throw new DOMException("Storage is off", "SecurityError"); };
    vi.stubGlobal("localStorage", { getItem: refuse, setItem: refuse, clear: () => undefined });
    expect(() => saveDataSet("full")).not.toThrow();
    expect(savedDataSet()).toBe("basic");
  });

  it("stays the same after a reset", () => {
    const load = vi.fn();
    render(<Menu.Root open><Menu.Portal><Menu.Positioner><Menu.Popup><DemoDataMenu value="full" load={load} /></Menu.Popup></Menu.Positioner></Menu.Portal></Menu.Root>);
    expect(screen.getByRole("menuitemradio", { name: "Full demo data" }).getAttribute("aria-checked")).toBe("true");
    fireEvent.click(screen.getByRole("menuitem", { name: "Reset demo data" }));
    expect(load).toHaveBeenCalledExactlyOnceWith("full", "Demo data restored");
  });
});
