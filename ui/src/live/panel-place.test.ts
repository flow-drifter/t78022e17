import { afterEach, describe, expect, it, vi } from "vitest";
import { keepPanelPlace, readPanelPlace } from "./panel-place";

const fold = (summary: string, open = false) => `<details${open ? " open" : ""}><summary>${summary}</summary></details>`;
const tab = (name: string, content: string) => `<div class="tab-body" data-panel="${name}">${content}</div>`;

const fill = (element: Element, html: string) => element.replaceChildren(document.createRange().createContextualFragment(html));

/** Shows a record in the panel, as a new inspector does. */
function show(content: string) {
  if (!document.querySelector("aside")) {
    fill(document.body, `<aside class="inspector"><button></button><div class="panel-body"></div></aside>`);
  }
  fill(document.querySelector(".panel-body")!, content);
}
const pane = () => document.querySelector<HTMLElement>(".tab-body")!;
const open = () => Array.from(document.querySelectorAll("details[open] > summary"), (summary) => summary.textContent);

/** The place of a record that is scrolled down, with these folds. */
function placeOf(...folds: string[]) {
  show(tab("Timeline", folds.join("")));
  pane().scrollTop = 120;
  return readPanelPlace()!;
}

describe("the place in the panel that the next record opens at", () => {
  afterEach(() => {
    document.body.replaceChildren();
  });

  it("opens the same folds whatever count, state or time their headings have, also those that arrive later", async () => {
    const place = placeOf(
      fold("Attributed rules (3)", true),
      fold("<span><strong>Reply sent</strong><small>answered</small></span><span>12 ms</span>", true),
      fold("<span>DNS endpoints</span>4 of 4 bound"),
    );
    show(tab("Timeline", `<span class="loading"></span>`));
    keepPanelPlace(place, vi.fn());
    expect(pane().scrollTop).toBe(120);
    fill(pane(), [
      fold("Attributed rules (1)"),
      fold("<span><strong>Reply sent</strong></span><span>3 ms</span>"),
      fold("<span>DNS endpoints</span>3 of 4 bound", true),
    ].join(""));
    // The one that opened by itself stays open.
    await vi.waitFor(() => expect(open()).toEqual(["Attributed rules (1)", "Reply sent3 ms", "DNS endpoints3 of 4 bound"]));
  });

  it("opens one of several folds with the same heading by its place", () => {
    const place = placeOf(fold("Scope (1 selected)"), fold("Scope", true));
    show(tab("Timeline", ["Scope", "Scope (2 selected)", "Scope"].map((summary) => fold(summary)).join("")));
    keepPanelPlace(place, vi.fn());
    expect(open()).toEqual(["Scope (2 selected)"]);
  });

  it("leaves another tab alone, where the record doesn't have the one that was open", () => {
    const place = placeOf(fold("Details", true));
    show(tab("Overview", fold("Details")));
    keepPanelPlace(place, vi.fn());
    expect(pane().scrollTop).toBe(0);
    expect(open()).toEqual([]);
  });

  it("ends when the user moves in the panel, but not at its title", async () => {
    const place = placeOf();
    show(tab("Timeline", `<span class="loading"></span>`));
    const left = vi.fn();
    keepPanelPlace(place, left);
    document.querySelector("button")!.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
    expect(left).not.toHaveBeenCalled();
    pane().dispatchEvent(new WheelEvent("wheel", { bubbles: true }));
    expect(left).toHaveBeenCalledOnce();
    pane().scrollTop = 40;
    pane().append(document.createElement("p"));
    await Promise.resolve();
    expect(pane().scrollTop).toBe(40);
  });
});
