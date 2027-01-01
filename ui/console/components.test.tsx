// Shared parts of the console: drafts, fields, charts and input methods.
import { useRef, useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import type { Chart } from "../src/api/types";
import { buildCoreResources, buildEdgePerformance, chartIntervals } from "../src/features/status/metrics";
import { ChartBars, interval as formatInterval, type ChartPoint } from "./charts";
import { hasDraft, useDiscardPrompt } from "./drafts";
import { ListSearch } from "./primitives";
import { CorePerformance, EdgePerformanceView } from "./resource-charts";
import { revealSetting } from "./setting-focus";
import { overlayBlocksShortcut } from "./shell";
import { QueueDepthHistory } from "./status-parts";
import { FilterPanel } from "./table";
import type { TimeSpan } from "./time-span";

const EDGE_HOME = "edge-home";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("draft guards and revealSetting accessibility", () => {
  function DraftHarness({ onProceed }: { onProceed: () => void }) {
    const [dirty, setDirty] = useState(true);
    const [finishing, setFinishing] = useState(false);
    const { guard, clear, dialog } = useDiscardPrompt();
    return (
      <>
        <form data-unsaved={dirty || undefined} data-finishing={finishing || undefined}>
          <button type="button" onClick={() => setDirty(false)}>
            Mark clean
          </button>
          <button type="button" onClick={() => setDirty(true)}>
            Mark dirty
          </button>
          <button type="button" onClick={() => setFinishing(true)}>
            Mark finishing
          </button>
        </form>
        <button type="button" onClick={() => guard(onProceed)}>
          Leave
        </button>
        <button type="button" onClick={clear}>
          Clear pending
        </button>
        {dialog}
      </>
    );
  }

  it("prompts before discarding dirty drafts, respects Keep editing, Discard changes, clear, and bypasses clean or finishing forms", () => {
    const onProceed = vi.fn();
    render(<DraftHarness onProceed={onProceed} />);

    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear pending", hidden: true }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    fireEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(onProceed).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Mark clean" }));
    expect(hasDraft()).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(onProceed).toHaveBeenCalledTimes(2);

    fireEvent.click(screen.getByRole("button", { name: "Mark dirty" }));
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Mark finishing" }));
    expect(hasDraft()).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    expect(onProceed).toHaveBeenCalledTimes(3);
  });

  it("scopes hasDraft and useDiscardPrompt to a container so an outer dirty form does not block a clean child", () => {
    const onProceed = vi.fn();
    function ScopedHarness() {
      const childRef = useRef<HTMLDivElement>(null);
      const [childDirty, setChildDirty] = useState(false);
      const { guard, dialog } = useDiscardPrompt(childRef);
      return (
        <div>
          <form data-unsaved="">
            <input aria-label="Parent field" />
          </form>
          <div ref={childRef}>
            <form data-unsaved={childDirty || undefined}>
              <button type="button" onClick={() => setChildDirty(true)}>
                Dirty child
              </button>
              <button type="button" onClick={() => guard(onProceed)}>
                Dismiss child
              </button>
            </form>
          </div>
          {dialog}
        </div>
      );
    }

    render(<ScopedHarness />);
    expect(hasDraft()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss child" }));
    expect(screen.queryByRole("alertdialog", { name: "Discard unsaved changes?" })).not.toBeInTheDocument();
    expect(onProceed).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Dirty child" }));
    fireEvent.click(screen.getByRole("button", { name: "Dismiss child" }));
    const prompt = screen.getByRole("alertdialog", { name: "Discard unsaved changes?" });
    expect(overlayBlocksShortcut(document.body)).toBe(true);
    expect(onProceed).toHaveBeenCalledTimes(1);
    fireEvent.click(within(prompt).getByRole("button", { name: "Discard changes" }));
    expect(onProceed).toHaveBeenCalledTimes(2);
    expect(overlayBlocksShortcut(document.body)).toBe(false);
  });

  it("revealSetting opens collapsed details ancestors, focuses the matching field, and returns false when absent", () => {
    render(
      <div data-testid="root">
        <details data-testid="group">
          <summary>Advanced</summary>
          <label>
            Change limit (%)
            <input aria-label="Change limit (%)" defaultValue="50" />
          </label>
        </details>
      </div>,
    );
    const root = screen.getByTestId("root");
    const details = screen.getByTestId<HTMLDetailsElement>("group");
    const input = screen.getByLabelText("Change limit (%)");
    input.scrollIntoView = vi.fn();
    input.animate = vi.fn();

    expect(details.open).toBe(false);
    expect(revealSetting(root, "Change limit (%)")).toBe(true);
    expect(details.open).toBe(true);
    expect(document.activeElement).toBe(input);
    expect(revealSetting(root, "Nonexistent field")).toBe(false);
    expect(revealSetting(root, "Nonexistent field", "Change limit (%)")).toBe(true);
    expect(document.activeElement).toBe(input);
  });
});

describe("ListSearch IME composition handling", () => {
  function SearchHarness({
    initial = "",
    onCommit,
  }: {
    initial?: string;
    onCommit: (value: string) => void;
  }) {
    const [value, setValue] = useState(initial);
    return (
      <>
        <ListSearch
          label="Search feeds"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            onCommit(e.target.value);
          }}
        />
        <button type="button" onClick={() => setValue("")}>
          Reset externally
        </button>
        <button type="button" onClick={() => setValue("manual")}>
          Restore manual
        </button>
      </>
    );
  }

  it("defers onChange during IME composition, commits once on compositionend, and ignores cancelled no-op edits", () => {
    const committed: string[] = [];
    render(<SearchHarness onCommit={(v) => committed.push(v)} />);
    const input = screen.getByLabelText<HTMLInputElement>("Search feeds");

    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "に" }, isComposing: true });
    expect(input.value).toBe("に");
    expect(committed).toEqual([]);

    fireEvent.input(input, { target: { value: "にほ" }, isComposing: true });
    expect(input.value).toBe("にほ");
    expect(committed).toEqual([]);

    // Commit via compositionend, followed by a Safari/Firefox-style insertFromComposition input.
    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本" } });
    expect(input.value).toBe("日本");
    expect(committed).toEqual(["日本"]);

    // Subsequent non-IME typing commits immediately.
    fireEvent.change(input, { target: { value: "日本a" } });
    expect(input.value).toBe("日本a");
    expect(committed).toEqual(["日本", "日本a"]);

    // Cancelling composition back to the existing value does not trigger a redundant onChange.
    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "日本aに" }, isComposing: true });
    fireEvent.compositionEnd(input, { data: "", target: { value: "日本a" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本a" } });
    expect(input.value).toBe("日本a");
    expect(committed).toEqual(["日本", "日本a"]);
  });

  it("defers native isComposing inputs without compositionstart and commits once on compositionend or plain change", () => {
    const committed: string[] = [];
    render(<SearchHarness onCommit={(v) => committed.push(v)} />);
    const input = screen.getByLabelText<HTMLInputElement>("Search feeds");

    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    expect(setValue).toBeTypeOf("function");
    setValue?.call(input, "に");
    fireEvent(input, new InputEvent("input", { bubbles: true, isComposing: true }));
    expect(input.value).toBe("に");
    expect(committed).toEqual([]);

    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    fireEvent.input(input, { inputType: "insertFromComposition", target: { value: "日本" } });
    expect(committed).toEqual(["日本"]);
    expect(input.value).toBe("日本");

    // Also commits if a subsequent non-composing change arrives with no compositionend.
    setValue?.call(input, "日本に");
    fireEvent(input, new InputEvent("input", { bubbles: true, isComposing: true }));
    expect(input.value).toBe("日本に");
    expect(committed).toEqual(["日本"]);

    fireEvent.change(input, { target: { value: "日本東京" } });
    expect(committed).toEqual(["日本", "日本東京"]);
    expect(input.value).toBe("日本東京");
  });

  it.each(["during", "after"] as const)(
    "discards an IME completion %s Browser Back and accepts a new composition on the restored input",
    (timing) => {
      const committed: string[] = [];
      window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
      window.history.pushState({ picketIndex: 1 }, "", "/feeds");

      let abandoned: HTMLInputElement | null = null;
      const finish = () => {
        if (!abandoned) return;
        fireEvent.compositionEnd(abandoned, { data: "日本", target: { value: "日本" } });
        fireEvent.input(abandoned, { inputType: "insertFromComposition", target: { value: "日本" } });
        fireEvent.blur(abandoned);
      };
      // Register BEFORE render so the "during" case runs ahead of ListSearch's popstate listener,
      // exercising the sameHistoryEntry + abandoned-input guards before ListSearch unmounts the input.
      const onEarlyPop = () => {
        window.removeEventListener("popstate", onEarlyPop);
        finish();
      };
      if (timing === "during") {
        window.addEventListener("popstate", onEarlyPop);
      }

      try {
        render(<SearchHarness initial="" onCommit={(v) => committed.push(v)} />);

        abandoned = screen.getByLabelText<HTMLInputElement>("Search feeds");
        fireEvent.compositionStart(abandoned);
        fireEvent.input(abandoned, { target: { value: "に" }, isComposing: true });
        expect(abandoned.value).toBe("に");
        expect(committed).toEqual([]);

        // Simulate Browser Back restoring entry 0 (?q=manual) synchronously before popstate fires.
        window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
        fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
        fireEvent.click(screen.getByRole("button", { name: "Restore manual" }));
        if (timing === "after") finish();

        const restored = screen.getByLabelText<HTMLInputElement>("Search feeds");
        expect(restored).not.toBe(abandoned);
        expect(restored.value).toBe("manual");
        expect(committed).toEqual([]);

        fireEvent.compositionStart(restored);
        fireEvent.input(restored, { target: { value: "東京" }, isComposing: true });
        expect(committed).toEqual([]);
        fireEvent.compositionEnd(restored, { data: "東京", target: { value: "東京" } });
        expect(restored.value).toBe("東京");
        expect(committed).toEqual(["東京"]);
      } finally {
        window.removeEventListener("popstate", onEarlyPop);
      }
    },
  );

  it("abandons an active IME composition on Back even when the restored route keeps the same search value", () => {
    const committed: string[] = [];
    window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
    window.history.pushState({ picketIndex: 1 }, "", "/feeds/manual-block?q=manual");
    render(<SearchHarness initial="manual" onCommit={(v) => committed.push(v)} />);

    const abandoned = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(abandoned);
    fireEvent.input(abandoned, { target: { value: "に" }, isComposing: true });
    expect(abandoned.value).toBe("に");

    window.history.replaceState({ picketIndex: 0 }, "", "/feeds?q=manual");
    fireEvent(window, new PopStateEvent("popstate", { state: { picketIndex: 0 } }));
    fireEvent.compositionEnd(abandoned, { data: "日本", target: { value: "日本" } });

    const restored = screen.getByLabelText<HTMLInputElement>("Search feeds");
    expect(restored).not.toBe(abandoned);
    expect(restored.value).toBe("manual");
    expect(committed).toEqual([]);
  });

  it("abandons an active IME composition on external value resets but preserves it across same-entry replaceState", () => {
    const committed: string[] = [];
    window.history.replaceState({ picketIndex: 3 }, "", "/queries?from=1");
    render(<SearchHarness initial="manual" onCommit={(v) => committed.push(v)} />);

    // Same-entry replaceState (such as Follow advancing a relative time window) must not cancel IME.
    let input = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "に" }, isComposing: true });
    window.history.replaceState({ picketIndex: 3 }, "", "/queries?from=2");
    fireEvent.compositionEnd(input, { data: "日本", target: { value: "日本" } });
    expect(committed).toEqual(["日本"]);
    expect(input.value).toBe("日本");

    // External reset (such as Clear filter) detaches the composing input and shows the reset value.
    const composing = screen.getByLabelText<HTMLInputElement>("Search feeds");
    fireEvent.compositionStart(composing);
    fireEvent.input(composing, { target: { value: "にほ" }, isComposing: true });
    fireEvent.click(screen.getByRole("button", { name: "Reset externally" }));
    fireEvent.compositionEnd(composing, { data: "東京", target: { value: "東京" } });

    input = screen.getByLabelText<HTMLInputElement>("Search feeds");
    expect(input).not.toBe(composing);
    expect(input.value).toBe("");
    expect(committed).toEqual(["日本"]);
  });
});

function makeChart(stepS: number, fromMs: number, toMs: number, series: Chart["series"]): Chart {
  return {
    step_s: stepS,
    boundaries: [],
    scopes: {},
    stale_after_s: {},
    range: {
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs).toISOString(),
      clipped: false,
      complete: true,
      retained_from: null,
      step_s: stepS,
    },
    series,
  };
}

describe("charts and queue labels", () => {
  it("announces the exact Shift+Arrow zoom range and preserves pointer drags across Follow updates", () => {
    const stepMs = 15 * 60_000;
    const base0 = Date.parse("2026-12-19T08:00:00Z");
    const makePoints = (start: number): ChartPoint[] =>
      Array.from({ length: 6 }, (_, i) => ({
        time: start + i * stepMs,
        end: start + (i + 1) * stepMs,
        total: (i + 1) * 10,
        parts: [["blue-fill", (i + 1) * 10, "Queries"]],
      }));

    const points1 = makePoints(base0);
    const range1: TimeSpan = { from: base0, to: base0 + 6 * stepMs };
    const select = vi.fn();

    const { rerender } = render(
      <ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />,
    );
    const slider = screen.getByRole("slider", { name: "Queries over time" });
    fireEvent.focus(slider);
    expect(slider.getAttribute("aria-valuetext")).toContain("Queries 10");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Selected range");

    // Shift+ArrowRight extends selection from bucket 0 to bucket 2 and announces the exact zoom range.
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    const expectedSpan = { from: points1[0]!.time, to: points1[2]!.end! };
    const expectedLabel = formatInterval({ time: expectedSpan.from, end: expectedSpan.to });
    expect(slider).toHaveAttribute("aria-valuetext", `Selected range ${expectedLabel}, press Enter to zoom`);

    // Pressing Enter zooms that exact announced range.
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(1);
    expect(select).toHaveBeenLastCalledWith(expectedSpan);

    // Extending and collapsing back to a single point restores the single-point accessible value.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toContain("press Enter to zoom");
    fireEvent.keyDown(slider, { key: "ArrowLeft", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toContain("Queries 10");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Selected range");

    // Selecting the entire range omits "press Enter to zoom" and Enter is a no-op.
    fireEvent.keyDown(slider, { key: "Home" });
    fireEvent.keyDown(slider, { key: "End", shiftKey: true });
    expect(slider.getAttribute("aria-valuetext")).toMatch(/^Selected range /);
    expect(slider.getAttribute("aria-valuetext")).not.toContain("press Enter to zoom");
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(1);

    // A keyboard Shift+Arrow selection survives Follow ticks, stays clamped inside the current parent
    // window, and zooms the exact announced range on Enter.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    fireEvent.keyDown(slider, { key: "ArrowRight", shiftKey: true });
    const followShiftMs = 3_000;
    const pointsFollow = makePoints(base0 + followShiftMs);
    const rangeFollow: TimeSpan = { from: base0 + followShiftMs, to: base0 + 6 * stepMs + followShiftMs };
    rerender(<ChartBars points={pointsFollow} summary="Queries over time" unit="Queries" zoom={{ range: rangeFollow, select }} />);
    const clampedSpan = { from: rangeFollow.from, to: points1[2]!.end! };
    const clampedLabel = formatInterval({ time: clampedSpan.from, end: clampedSpan.to });
    expect(slider).toHaveAttribute("aria-valuetext", `Selected range ${clampedLabel}, press Enter to zoom`);
    fireEvent.keyDown(slider, { key: "Enter" });
    expect(select).toHaveBeenCalledTimes(2);
    expect(select).toHaveBeenLastCalledWith(clampedSpan);

    // Pointer drag during Follow snapshots the pointer-down points and range.
    const base1 = base0 + stepMs;
    const points2 = makePoints(base1);
    const range2: TimeSpan = { from: base1, to: base1 + 6 * stepMs };
    vi.spyOn(slider, "getBoundingClientRect").mockReturnValue({
      x: 0,
      y: 0,
      left: 0,
      top: 0,
      right: 600,
      bottom: 100,
      width: 600,
      height: 100,
      toJSON: () => ({}),
    });
    rerender(<ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />);
    fireEvent.pointerDown(slider, { button: 0, isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 150 });
    // Follow advances the chart mid-drag.
    rerender(<ChartBars points={points2} summary="Queries over time" unit="Queries" zoom={{ range: range2, select }} />);
    fireEvent.pointerMove(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    fireEvent.pointerUp(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    expect(select).toHaveBeenCalledTimes(3);
    expect(select).toHaveBeenLastCalledWith({ from: points1[1]!.time, to: points1[3]!.end! });

    // Losing pointer capture mid-drag releases the snapshot so live updates resume cleanly.
    rerender(<ChartBars points={points1} summary="Queries over time" unit="Queries" zoom={{ range: range1, select }} />);
    fireEvent.pointerDown(slider, { button: 0, isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 150 });
    rerender(<ChartBars points={points2} summary="Queries over time" unit="Queries" zoom={{ range: range2, select }} />);
    expect(slider.getAttribute("aria-valuetext")).toContain(formatInterval(points1[1]!));
    fireEvent.lostPointerCapture(slider, { pointerId: 1 });
    expect(slider.getAttribute("aria-valuetext")).toContain(formatInterval(points2[1]!));
    fireEvent.pointerUp(slider, { isPrimary: true, pointerId: 1, pointerType: "mouse", clientX: 350 });
    expect(select).toHaveBeenCalledTimes(3);
  });

  it("preserves zero hits and zero misses explanation and distinguishes it from missing cache samples", () => {
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const b3 = Date.parse("2026-12-19T08:45:00Z");
    const range: TimeSpan = { from: b0, to: b3 };
    const edgeId = EDGE_HOME;
    const chart = makeChart(900, b0, b3, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 75], [b1 / 1000, 0], [b2 / 1000, null]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 25], [b1 / 1000, 0], [b2 / 1000, null]] },
    ]);
    const intervals = chartIntervals(chart, range, { completedOnly: true, now: b3 });
    const perf = buildEdgePerformance(chart, edgeId, intervals);

    const { rerender } = render(
      <EdgePerformanceView perf={perf} stepS={900} range={range} online hasReported tail={false} onTailChange={() => {}} />,
    );
    const slider = screen.getByRole("slider", { name: "Gateway cache hit rate" });
    const buckets = Array.from(slider.querySelectorAll(".bucket"));
    expect(buckets.map((bucket) => bucket.closest(".missing") !== null)).toEqual([false, false, true]);

    // Bucket 1 (0 hits, 0 misses) explains zero lookups rather than missing data.
    fireEvent.focus(slider);
    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider.getAttribute("aria-valuetext")).toContain("No cache lookups · 0 hits · 0 misses");
    expect(slider.getAttribute("aria-valuetext")).not.toContain("Data unavailable");
    const tip = slider.querySelector(".chart-tip");
    expect(tip).toHaveTextContent("No cache lookups · 0 hits · 0 misses");
    expect(tip).not.toHaveTextContent("Data unavailable");

    // Bucket 2 (missing sample) reports Data unavailable.
    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider.getAttribute("aria-valuetext")).toContain("Data unavailable");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Data unavailable");

    // All-zero-lookup range shows "No cache lookups" empty overlay vs 0% hits showing "No cache hits".
    fireEvent.blur(slider);
    const zeroLookupsChart = makeChart(900, b0, b2, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
    ]);
    const zeroIntervals = chartIntervals(zeroLookupsChart, { from: b0, to: b2 }, { completedOnly: true, now: b2 });
    rerender(
      <EdgePerformanceView
        perf={buildEdgePerformance(zeroLookupsChart, edgeId, zeroIntervals)}
        stepS={900}
        range={{ from: b0, to: b2 }}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );
    expect(screen.getByText("No cache lookups")).toBeInTheDocument();

    const zeroHitsChart = makeChart(900, b0, b2, [
      { name: "cache_hits", labels: {}, edge: edgeId, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "cache_misses", labels: {}, edge: edgeId, points: [[b0 / 1000, 10], [b1 / 1000, 5]] },
    ]);
    rerender(
      <EdgePerformanceView
        perf={buildEdgePerformance(zeroHitsChart, edgeId, zeroIntervals)}
        stepS={900}
        range={{ from: b0, to: b2 }}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );
    expect(screen.getByText("No cache hits")).toBeInTheDocument();
  });

  it("uses consistent active-job labels across the chart, tooltip, filters, and empty state", () => {
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const range: TimeSpan = { from: b0, to: b2 };

    // QueueDepthHistory heading, filters, tooltip, and single-lane isolation match active jobs.
    const queueChart = makeChart(900, b0, b2, [
      { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[b0 / 1000, 4], [b1 / 1000, 1]] },
      { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[b0 / 1000, 2], [b1 / 1000, 3]] },
    ]);
    const intervals = chartIntervals(queueChart, range, { completedOnly: true, now: b2 });
    const { rerender } = render(<QueueDepthHistory chart={queueChart} intervals={intervals} range={range} />);
    expect(screen.getByText("Highest sampled · 6 active")).toBeInTheDocument();

    const lightBtn = screen.getByRole("button", { name: "Light lane" });
    const heavyBtn = screen.getByRole("button", { name: "Heavy lane" });
    const slider = screen.getByRole("slider", { name: /Core active jobs/ });
    fireEvent.focus(slider);
    expect(slider.getAttribute("aria-valuetext")).toContain("Active jobs 6, Light lane 4, Heavy lane 2");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Active jobs6Light lane4Heavy lane2");

    fireEvent.click(heavyBtn);
    expect(screen.getByText("Highest sampled · 3 active")).toBeInTheDocument();
    fireEvent.click(heavyBtn);
    fireEvent.click(lightBtn);
    expect(screen.getByText("Highest sampled · 4 active")).toBeInTheDocument();

    // Empty state uses "No active jobs".
    const zeroChart = makeChart(900, b0, b2, [
      { name: "queue_depth", labels: { queue: "light" }, edge: null, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
      { name: "queue_depth", labels: { queue: "heavy" }, edge: null, points: [[b0 / 1000, 0], [b1 / 1000, 0]] },
    ]);
    rerender(<QueueDepthHistory chart={zeroChart} intervals={intervals} range={range} />);
    fireEvent.blur(screen.getByRole("slider", { name: /Core active jobs/ }));
    expect(screen.getByText("No active jobs")).toBeInTheDocument();
  });

  it("shows all of the plugins' memory alone, and what fits under the host's reading beside Core", () => {
    const mib = 1024 * 1024;
    const from = Date.parse("2026-12-19T08:00:00Z");
    const range: TimeSpan = { from, to: from + 900_000 };
    const line = (name: string, value: number) => ({ name, labels: {}, edge: null, points: [[from / 1000, value * mib] as [number, number]] });
    const chart = makeChart(900, range.from, range.to, [line("core_host_mem_size", 100), line("core_host_mem_available", 60), line("core_rss", 30), line("plugin_mem", 25)]);
    render(<CorePerformance summary={buildCoreResources(chart, chartIntervals(chart, range, { completedOnly: true, now: range.to }))} range={range} />);
    const memory = (of: string) => screen.getByRole("slider", { name: `${of} Memory` }).closest(".edge-metric");
    expect(memory("Host")).toHaveTextContent("40 MiB");
    fireEvent.click(screen.getByRole("button", { name: "Plugins" }));
    expect(memory("Plugins")).toHaveTextContent("25 MiB");
    fireEvent.click(screen.getByRole("button", { name: "Picket Core" }));
    expect(screen.getByRole("slider", { name: /Core.* Memory$/ }).closest(".edge-metric")).toHaveTextContent("40 MiB");
  });

  it("renders amber and blue chart thresholds in CorePerformance and EdgePerformanceView and exposes them on keyboard focus", () => {
    const mib = 1024 * 1024;
    const gib = 1024 * 1024 * 1024;
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const b1 = Date.parse("2026-12-19T08:15:00Z");
    const b2 = Date.parse("2026-12-19T08:30:00Z");
    const range: TimeSpan = { from: b0, to: b2 };

    const coreChart = makeChart(900, b0, b2, [
      { name: "core_host_cpu_busy_ratio", labels: {}, edge: null, points: [[b0 / 1000, 0.25], [b1 / 1000, 0.3]] },
      { name: "core_host_cpu_count", labels: {}, edge: null, points: [[b0 / 1000, 4], [b1 / 1000, 4]] },
      { name: "core_cpu_ms", labels: {}, edge: null, points: [[b0 / 1000, 180_000], [b1 / 1000, 216_000]] },
      { name: "core_host_mem_size", labels: {}, edge: null, points: [[b0 / 1000, 8192 * mib], [b1 / 1000, 8192 * mib]] },
      { name: "core_host_mem_available", labels: {}, edge: null, points: [[b0 / 1000, 6192 * mib], [b1 / 1000, 6092 * mib]] },
      { name: "core_rss", labels: {}, edge: null, points: [[b0 / 1000, 512 * mib], [b1 / 1000, 600 * mib]] },
      { name: "core_cgroup_mem_limit", labels: {}, edge: null, points: [[b0 / 1000, 1024 * mib], [b1 / 1000, 1024 * mib]] },
      { name: "core_disk_size", labels: {}, edge: null, points: [[b0 / 1000, 100 * gib], [b1 / 1000, 100 * gib]] },
      { name: "core_disk_free", labels: {}, edge: null, points: [[b0 / 1000, 50 * gib], [b1 / 1000, 45 * gib]] },
      { name: "core_disk_used", labels: {}, edge: null, points: [[b0 / 1000, 12 * gib], [b1 / 1000, 14 * gib]] },
    ]);
    const coreIntervals = chartIntervals(coreChart, range, { completedOnly: true, now: b2 });
    const coreSummary = buildCoreResources(coreChart, coreIntervals);

    render(
      <CorePerformance
        summary={coreSummary}
        diskAlert={{
          kind: "low_disk",
          freeThresholdBytes: 10 * gib,
          usedThresholdBytes: 90 * gib,
          source: "default",
          delay: null,
          openAlert: undefined,
        }}
        range={range}
      />,
    );

    // Default view shows amber low-disk threshold on Host Disk used and omits blue memory limit on Host Memory.
    const diskSlider = screen.getByRole("slider", { name: "Host Disk used" });
    const amberThreshold = diskSlider.querySelector<HTMLElement>(".chart-threshold.amber");
    expect(amberThreshold).not.toBeNull();
    expect(amberThreshold).toHaveAttribute("title", "Low-disk alert threshold (10.0 GiB free)");
    expect(amberThreshold?.getAttribute("style")).toMatch(/min\((?:calc\()?100% - 1\.5px\)?, 100%\)/);
    expect(diskSlider).toHaveAccessibleDescription("Low-disk alert threshold (10.0 GiB free)");

    const hostMemSlider = screen.getByRole("slider", { name: "Host Memory" });
    expect(hostMemSlider.querySelector(".chart-threshold.blue")).toBeNull();
    expect(hostMemSlider).not.toHaveAttribute("aria-describedby");
    fireEvent.focus(hostMemSlider);
    expect(hostMemSlider.querySelector(".chart-tip")).toHaveTextContent("Host available 6,192 of 8,192 MiB");

    // Isolating "Picket Core" via the native filter button switches to the blue container memory limit.
    const coreFilterBtn = screen.getByRole("button", { name: "Picket Core" });
    expect(coreFilterBtn.tagName).toBe("BUTTON");
    expect(coreFilterBtn).toHaveAttribute("type", "button");
    act(() => coreFilterBtn.focus());
    expect(document.activeElement).toBe(coreFilterBtn);
    fireEvent.click(coreFilterBtn);

    const coreMemSlider = screen.getByRole("slider", { name: "Picket Core Memory" });
    fireEvent.focus(coreMemSlider);
    expect(coreMemSlider.querySelector(".chart-tip")).toHaveTextContent("Host available 6,192 of 8,192 MiB");
    const blueThreshold = coreMemSlider.querySelector<HTMLElement>(".chart-threshold.blue");
    expect(blueThreshold).not.toBeNull();
    expect(blueThreshold).toHaveAttribute("title", "Container memory limit (1.0 GiB)");
    expect(coreMemSlider).toHaveAccessibleDescription("Container memory limit (1.0 GiB)");
    expect(screen.getByRole("slider", { name: "Picket Core Disk used" }).querySelector(".chart-threshold")).toBeNull();
    expect(screen.getByRole("slider", { name: "Picket Core Disk used" })).not.toHaveAttribute("aria-describedby");

    cleanup();

    // EdgePerformanceView renders the blue container memory limit when isolating "Picket Edge".
    const edgeId = EDGE_HOME;
    const edgeChart = makeChart(900, b0, b2, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[b0 / 1000, 0.2], [b1 / 1000, 0.25]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[b0 / 1000, 2], [b1 / 1000, 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[b0 / 1000, 90_000], [b1 / 1000, 108_000]] },
      { name: "cpu_ms.helper", labels: {}, edge: edgeId, points: [[b0 / 1000, 18_000], [b1 / 1000, 18_000]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[b0 / 1000, 2048 * mib], [b1 / 1000, 4096 * mib]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[b0 / 1000, 1048 * mib], [b1 / 1000, 1000 * mib]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[b0 / 1000, 256 * mib], [b1 / 1000, 300 * mib]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: edgeId, points: [[b0 / 1000, 32 * mib], [b1 / 1000, 32 * mib]] },
      { name: "cgroup_mem_limit", labels: {}, edge: edgeId, points: [[b0 / 1000, 512 * mib], [b1 / 1000, 512 * mib]] },
    ]);
    const edgePerf = buildEdgePerformance(edgeChart, edgeId, chartIntervals(edgeChart, range, { completedOnly: true, now: b2 }));

    render(
      <EdgePerformanceView
        perf={edgePerf}
        stepS={900}
        range={range}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const routerMemory = screen.getByRole("slider", { name: "Router Memory" });
    expect(routerMemory.querySelector(".chart-threshold.blue")).toBeNull();
    fireEvent.focus(routerMemory);
    expect(routerMemory.querySelector(".chart-tip")).toHaveTextContent("Router available 1,048 of 2,048 MiB");
    fireEvent.keyDown(routerMemory, { key: "ArrowRight" });
    expect(routerMemory).toHaveAttribute("aria-valuetext", expect.stringContaining("Router available 1,000 of 4,096 MiB"));
    fireEvent.click(screen.getByRole("button", { name: "Picket Edge" }));
    const edgeMemSlider = screen.getByRole("slider", { name: "Picket Edge Memory" });
    const edgeBlueThreshold = edgeMemSlider.querySelector<HTMLElement>(".chart-threshold.blue");
    expect(edgeBlueThreshold).not.toBeNull();
    expect(edgeBlueThreshold).toHaveAttribute("title", "Container memory limit (512 MiB)");
    expect(edgeMemSlider).toHaveAccessibleDescription("Container memory limit (512 MiB)");
  });

  it("supports keyboard navigation on ChartBars across focus, arrows, Home, End, Escape, and active threshold description", () => {
    const b0 = Date.parse("2026-12-19T08:00:00Z");
    const stepMs = 15 * 60_000;
    const points: ChartPoint[] = [10, 25, 40, 60].map((val, i) => ({
      time: b0 + i * stepMs,
      end: b0 + (i + 1) * stepMs,
      total: val,
      parts: [["mint", val, "Used"]],
    }));

    render(
      <ChartBars
        summary="Host Disk used"
        unit="Disk used (GiB)"
        points={points}
        threshold={{ value: 80, label: "Low-disk alert threshold (20 GiB free)", tone: "amber" }}
      />,
    );

    const slider = screen.getByRole("slider", { name: "Host Disk used" });
    expect(slider).toHaveAccessibleDescription("Low-disk alert threshold (20 GiB free)");
    expect(slider.querySelector(".chart-threshold.amber")).not.toBeNull();
    expect(slider.querySelector(".bucket.marked")).toBeNull();
    expect(slider.querySelector(".chart-tip")).toBeNull();

    const buckets = () => Array.from(slider.querySelectorAll(".bucket"));

    fireEvent.focus(slider);
    expect(slider).toHaveAttribute("aria-valuenow", "1");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 10");
    expect(buckets()[0]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)10");

    fireEvent.keyDown(slider, { key: "ArrowRight" });
    expect(slider).toHaveAttribute("aria-valuenow", "2");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 25");
    expect(buckets()[1]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)25");

    fireEvent.keyDown(slider, { key: "End" });
    expect(slider).toHaveAttribute("aria-valuenow", "4");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 60");
    expect(buckets()[3]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)60");

    fireEvent.keyDown(slider, { key: "ArrowLeft" });
    expect(slider).toHaveAttribute("aria-valuenow", "3");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 40");
    expect(buckets()[2]).toHaveClass("marked");
    expect(slider.querySelector(".chart-tip")).toHaveTextContent("Disk used (GiB)40");

    fireEvent.keyDown(slider, { key: "Home" });
    expect(slider).toHaveAttribute("aria-valuenow", "1");
    expect(slider.getAttribute("aria-valuetext")).toContain("Disk used (GiB) 10");
    expect(buckets()[0]).toHaveClass("marked");

    fireEvent.keyDown(slider, { key: "Escape" });
    expect(slider.querySelector(".bucket.marked")).toBeNull();
    expect(slider.querySelector(".chart-tip")).toBeNull();
  });

  it("keeps Picket Edge CPU and memory visible across disabled, recovering, zero-reading, and missing-router-total helper scenarios", () => {
    const mib = 1024 * 1024;
    const edgeId = EDGE_HOME;
    const stepS = 60;
    const t0 = Date.parse("2026-12-19T08:00:00Z");
    const ts = (i: number) => t0 / 1000 + i * stepS;

    // 1. Disabled / absent firewall helper across the entire range.
    const disabledRange: TimeSpan = { from: t0, to: t0 + 2 * stepS * 1000 };
    const disabledChart = makeChart(stepS, disabledRange.from, disabledRange.to, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[ts(0), 0.2], [ts(1), 0.25]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[ts(0), 2], [ts(1), 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[ts(0), 6_000], [ts(1), 9_600]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[ts(0), 2048 * mib], [ts(1), 2048 * mib]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[ts(0), 1048 * mib], [ts(1), 1048 * mib]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[ts(0), 200 * mib], [ts(1), 240 * mib]] },
    ]);
    const disabledPerf = buildEdgePerformance(
      disabledChart,
      edgeId,
      chartIntervals(disabledChart, disabledRange, { completedOnly: true, now: disabledRange.to }),
    );
    render(
      <EdgePerformanceView
        perf={disabledPerf}
        stepS={stepS}
        range={disabledRange}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const disabledCpu = screen.getByRole("slider", { name: "Router CPU" });
    const disabledMem = screen.getByRole("slider", { name: "Router Memory" });
    fireEvent.focus(disabledCpu);
    expect(disabledCpu.getAttribute("aria-valuetext")).toContain("CPU (%) 20, Picket Edge 5, Other + helper 15, Firewall helper not reported");
    fireEvent.focus(disabledMem);
    expect(disabledMem.getAttribute("aria-valuetext")).toContain("Memory (MiB) 1,000, Picket Edge 200, Other + helper 800, Firewall helper not reported");

    const edgeBtn = screen.getByRole("button", { name: "Picket Edge" });
    const helperBtn = screen.getByRole("button", { name: "Firewall helper" });
    const otherBtn = screen.getByRole("button", { name: "Other" });

    // Isolating Picket Edge shows Edge CPU and Memory without gaps.
    fireEvent.click(edgeBtn);
    expect(screen.getByRole("slider", { name: "Picket Edge CPU" }).querySelectorAll(".missing .bucket")).toHaveLength(0);
    expect(screen.getByRole("slider", { name: "Picket Edge Memory" }).querySelectorAll(".missing .bucket")).toHaveLength(0);

    // Combined Picket Edge + Firewall helper must NOT treat absent helper as 0.
    fireEvent.click(helperBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Helper-only shows no readings.
    fireEvent.click(edgeBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Other-only shows no readings.
    fireEvent.click(helperBtn);
    fireEvent.click(otherBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    // Combined Picket Edge + Other must NOT treat unmeasured Other as 0.
    fireEvent.click(edgeBtn);
    expect(screen.getByText("No CPU readings in this time range.")).toBeInTheDocument();
    expect(screen.getByText("No memory readings in this time range.")).toBeInTheDocument();

    cleanup();

    // 2. Mixed 5-step timeline on BOTH CPU and Memory:
    //    step 0: helper absent (disabled/unavailable)
    //    step 1: helper recovered (> 0)
    //    step 2: helper truly zero (0)
    //    step 3: router totals missing, Edge valid, helper absent
    //    step 4: router totals missing, Edge valid, helper valid (> 0)
    const mixedRange: TimeSpan = { from: t0, to: t0 + 5 * stepS * 1000 };
    const mixedChart = makeChart(stepS, mixedRange.from, mixedRange.to, [
      { name: "host_cpu_busy_ratio", labels: {}, edge: edgeId, points: [[ts(0), 0.2], [ts(1), 0.2], [ts(2), 0.2], [ts(3), null], [ts(4), null]] },
      { name: "host_cpu_count", labels: {}, edge: edgeId, points: [[ts(0), 2], [ts(1), 2], [ts(2), 2], [ts(3), 2], [ts(4), 2]] },
      { name: "cpu_ms.edge", labels: {}, edge: edgeId, points: [[ts(0), 6_000], [ts(1), 6_000], [ts(2), 6_000], [ts(3), 7_200], [ts(4), 8_400]] },
      { name: "cpu_ms.helper", labels: {}, edge: edgeId, points: [[ts(0), null], [ts(1), 1_200], [ts(2), 0], [ts(3), null], [ts(4), 2_400]] },
      { name: "host_mem_size", labels: {}, edge: edgeId, points: [[ts(0), 2048 * mib], [ts(1), 2048 * mib], [ts(2), 2048 * mib], [ts(3), null], [ts(4), null]] },
      { name: "mem_available", labels: {}, edge: edgeId, points: [[ts(0), 1048 * mib], [ts(1), 1048 * mib], [ts(2), 1048 * mib], [ts(3), null], [ts(4), null]] },
      { name: "rss", labels: {}, edge: edgeId, points: [[ts(0), 200 * mib], [ts(1), 200 * mib], [ts(2), 200 * mib], [ts(3), 210 * mib], [ts(4), 220 * mib]] },
      { name: "cgroup_mem.helper_rss", labels: {}, edge: edgeId, points: [[ts(0), null], [ts(1), 20 * mib], [ts(2), 0], [ts(3), null], [ts(4), 30 * mib]] },
    ]);
    const mixedPerf = buildEdgePerformance(
      mixedChart,
      edgeId,
      chartIntervals(mixedChart, mixedRange, { completedOnly: true, now: mixedRange.to }),
    );
    render(
      <EdgePerformanceView
        perf={mixedPerf}
        stepS={stepS}
        range={mixedRange}
        online
        hasReported
        tail={false}
        onTailChange={() => {}}
      />,
    );

    const missingFlags = (name: string) =>
      Array.from(screen.getByRole("slider", { name }).querySelectorAll(".bucket")).map((el) =>
        el.closest(".missing") !== null,
      );

    // All-selected: steps 0..2 present, steps 3..4 missing (no router total).
    expect(missingFlags("Router CPU")).toEqual([false, false, false, true, true]);
    expect(missingFlags("Router Memory")).toEqual([false, false, false, true, true]);
    const routerCpu = screen.getByRole("slider", { name: "Router CPU" });
    fireEvent.focus(routerCpu);
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Firewall helper not reported");
    fireEvent.keyDown(routerCpu, { key: "ArrowRight" });
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Picket Edge 5, Firewall helper 1, Other 14");
    expect(routerCpu.getAttribute("aria-valuetext")).not.toContain("Firewall helper not reported");
    fireEvent.keyDown(routerCpu, { key: "ArrowRight" });
    expect(routerCpu.getAttribute("aria-valuetext")).toContain("Picket Edge 5, Firewall helper 0, Other 15");
    expect(routerCpu.getAttribute("aria-valuetext")).not.toContain("Firewall helper not reported");
    fireEvent.blur(routerCpu);

    const fEdge = screen.getByRole("button", { name: "Picket Edge" });
    const fHelper = screen.getByRole("button", { name: "Firewall helper" });
    const fOther = screen.getByRole("button", { name: "Other" });

    // Process-only ["Picket Edge"]: ALL 5 steps visible on BOTH CPU and Memory (including absent-helper and missing-router steps).
    fireEvent.click(fEdge);
    expect(missingFlags("Picket Edge CPU")).toEqual([false, false, false, false, false]);
    expect(missingFlags("Picket Edge Memory")).toEqual([false, false, false, false, false]);

    // Combined ["Picket Edge", "Firewall helper"]: steps 0 & 3 are missing gaps; steps 1, 2 (zero helper), and 4 (missing router total) are present.
    fireEvent.click(fHelper);
    expect(missingFlags("Picket Edge + Firewall helper CPU")).toEqual([true, false, false, true, false]);
    expect(missingFlags("Picket Edge + Firewall helper Memory")).toEqual([true, false, false, true, false]);

    // Helper-only ["Firewall helper"]: steps 0 & 3 missing; step 2 (truly zero) is NOT missing and reads 0.
    fireEvent.click(fEdge);
    expect(missingFlags("Firewall helper CPU")).toEqual([true, false, false, true, false]);
    expect(missingFlags("Firewall helper Memory")).toEqual([true, false, false, true, false]);
    const helperCpu = screen.getByRole("slider", { name: "Firewall helper CPU" });
    fireEvent.focus(helperCpu);
    fireEvent.keyDown(helperCpu, { key: "ArrowRight" });
    fireEvent.keyDown(helperCpu, { key: "ArrowRight" });
    expect(helperCpu.getAttribute("aria-valuetext")).toContain("CPU (%) 0");
    expect(helperCpu.getAttribute("aria-valuetext")).not.toContain("Data unavailable");
    const helperMem = screen.getByRole("slider", { name: "Firewall helper Memory" });
    fireEvent.focus(helperMem);
    fireEvent.keyDown(helperMem, { key: "ArrowRight" });
    fireEvent.keyDown(helperMem, { key: "ArrowRight" });
    expect(helperMem.getAttribute("aria-valuetext")).toContain("Memory (MiB) 0");
    expect(helperMem.getAttribute("aria-valuetext")).not.toContain("Data unavailable");

    // Other-only ["Other"]: steps 0, 3, 4 missing; steps 1 & 2 present.
    fireEvent.click(fHelper);
    fireEvent.click(fOther);
    expect(missingFlags("Other CPU")).toEqual([true, false, false, true, true]);
    expect(missingFlags("Other Memory")).toEqual([true, false, false, true, true]);

    // Combined ["Other", "Picket Edge"]: steps 0, 3, 4 missing (never fabricates Other); steps 1 & 2 present.
    fireEvent.click(fEdge);
    expect(missingFlags("Other + Picket Edge CPU")).toEqual([true, false, false, true, true]);
    expect(missingFlags("Other + Picket Edge Memory")).toEqual([true, false, false, true, true]);
  });
});

describe("input method candidate keys", () => {
  const composing = [{ isComposing: true }, { isComposing: false, keyCode: 229 }];

  it.each(["profile", "device"] as const)("leaves a single %s match alone until ordinary Enter", (kind) => {
    const options = Array.from({ length: 7 }, (_, index) => {
      const id = `entry-${index}`;
      return { id, label: id, text: id };
    });
    const change = vi.fn();
    render(<FilterPanel groups={[{ kind, options }]} selected={{}} onChange={change} clear={() => {}} />);
    const input = screen.getByRole("searchbox");
    fireEvent.change(input, { target: { value: "entry-4" } });
    fireEvent.compositionStart(input);
    fireEvent.compositionEnd(input);
    for (const ime of composing) expect(fireEvent.keyDown(input, { key: "Enter", ...ime })).toBe(true);
    expect(change).not.toHaveBeenCalled();
    expect(input).toHaveValue("entry-4");
    expect(screen.getByRole("button", { name: "entry-4" })).toHaveAttribute("aria-pressed", "false");
    fireEvent.keyDown(input, { key: "Enter" });
    expect(change).toHaveBeenCalledExactlyOnceWith(kind, "entry-4");
  });

});
