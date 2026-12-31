import { fullBundle } from "../demo/ids";
import { Menu } from "@base-ui/react/menu";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DemoDataMenu, keepsRecord, saveDataSet, savedDataSet } from "./data-set";
import { session } from "./model";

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

describe("the open record when the demo data changes", () => {
  const basic = session("basic").read();
  const full = session("full").read();

  it("goes when its alert number is another alert's there, both ways", () => {
    const broad = full.alerts.find((a) => a.kind === "broad_block" && a.bundle === fullBundle(2))!;
    expect(basic.alerts.find((a) => a.id === broad.id)?.kind).toMatch(/^(?!broad_block)./);
    expect(keepsRecord("alerts", broad.id, full, basic)).toBe(false);
    expect(keepsRecord("alerts", broad.id, basic, full)).toBe(false);
  });

  it("stays when it is the same alert, or the same data loaded again", () => {
    const held = basic.alerts.find((a) => a.dedupe_key === "feed_held:hagezi-adblock-pro")!;
    expect(keepsRecord("alerts", held.id, basic, full)).toBe(true);
    expect(keepsRecord("alerts", held.id, full, basic)).toBe(true);
    const again = session("full").read();
    expect(full.alerts.filter((a) => !keepsRecord("alerts", a.id, full, again))).toEqual([]);
  });

  it("goes only when missing on the other lists", () => {
    expect(keepsRecord("bundles", "block-common", full, basic)).toBe(true);
    expect(keepsRecord("bundles", fullBundle(2), full, basic)).toBe(false);
    expect(keepsRecord("alerts", full.alerts.find((a) => !basic.alerts.some((b) => b.id === a.id))!.id, full, basic)).toBe(false);
  });
});
