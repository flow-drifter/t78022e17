import { useContext, useState } from "react";
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createKeyedRows, PatternRows, reconcileKeyedRows, spliceKeyedRows } from "./manage";
import { InlineEdit } from "./actions";
import { ClearErrorContext, withUniqueKeys } from "./shared";
import type { Field } from "./catalog";

const patternField: Field = { key: "pattern", label: "File patterns", type: "patterns" };

function PatternRowsHarness({ initial }: { initial: string[] }) {
  const [rows, setRows] = useState(initial);
  return (
    <div>
      <PatternRows field={patternField} rows={rows} saved={initial} change={setRows} />
      <button type="button" onClick={() => setRows([...rows].reverse())}>
        Reverse
      </button>
    </div>
  );
}

function ErrorClearingHarness() {
  const [source, setSource] = useState<"text" | "secret">("text");
  function SourceToggle() {
    const clearError = useContext(ClearErrorContext);
    return (
      <div className="source-heading">
        <fieldset className="segments" aria-label="Source">
          <button
            type="button"
            aria-pressed={source === "text"}
            onClick={() => {
              if (source !== "text") clearError?.();
              setSource("text");
            }}
          >
            Text
          </button>
          <button
            type="button"
            aria-pressed={source === "secret"}
            onClick={() => {
              if (source !== "secret") clearError?.();
              setSource("secret");
            }}
          >
            Secret
          </button>
        </fieldset>
      </div>
    );
  }
  return (
    <InlineEdit
      dirty
      cancel={() => {}}
      apply={() => {
        throw Error("Missing credential");
      }}
    >
      <SourceToggle />
    </InlineEdit>
  );
}

describe("PatternRows stable row identity and focus", () => {
  it("preserves row IDs when editing, pasting, removing and reordering", () => {
    const initial = createKeyedRows(["*.txt", "*.hosts", "*.list"]);
    expect(initial.items.map((r) => r.id)).toEqual([0, 1, 2]);

    const edited = spliceKeyedRows(initial, 1, ["*.adblock"]);
    expect(edited.items).toEqual([
      { id: 0, text: "*.txt" },
      { id: 1, text: "*.adblock" },
      { id: 2, text: "*.list" },
    ]);

    const removed = spliceKeyedRows(edited, 0, []);
    expect(removed.items).toEqual([
      { id: 1, text: "*.adblock" },
      { id: 2, text: "*.list" },
    ]);

    const pasted = spliceKeyedRows(removed, 0, ["*.adblock", "*.rpz"]);
    expect(pasted.items).toEqual([
      { id: 1, text: "*.adblock" },
      { id: 3, text: "*.rpz" },
      { id: 2, text: "*.list" },
    ]);

    const reordered = reconcileKeyedRows(pasted, ["*.list", "*.rpz", "*.adblock"]);
    expect(reordered.items.map((r) => r.id)).toEqual([2, 3, 1]);
  });

  it("preserves DOM input identity and focus across edits, deletions and reordering", () => {
    render(<PatternRowsHarness initial={["alpha.txt", "beta.txt", "gamma.txt"]} />);
    const first = screen.getByLabelText("File patterns 1");
    const second = screen.getByLabelText("File patterns 2");
    const third = screen.getByLabelText("File patterns 3");

    second.focus();
    expect(document.activeElement).toBe(second);
    fireEvent.change(second, { target: { value: "beta-updated.txt" } });
    expect(screen.getByLabelText("File patterns 2")).toBe(second);
    expect(document.activeElement).toBe(second);

    fireEvent.click(screen.getByLabelText("Remove pattern 1"));
    expect(screen.getByLabelText("File patterns 1")).toBe(second);
    expect(screen.getByLabelText("File patterns 2")).toBe(third);
    expect(first.isConnected).toBe(false);

    third.focus();
    fireEvent.click(screen.getByText("Reverse"));
    expect(screen.getByLabelText("File patterns 1")).toBe(third);
    expect(screen.getByLabelText("File patterns 2")).toBe(second);
  });

  it("moves focus to the adjacent remove button or Add button when removing a row via keyboard", async () => {
    render(<PatternRowsHarness initial={["alpha.txt", "beta.txt", "gamma.txt"]} />);
    const removeFirst = screen.getByLabelText("Remove pattern 1");
    removeFirst.focus();
    expect(document.activeElement).toBe(removeFirst);

    fireEvent.click(removeFirst);
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByLabelText("Remove pattern 1"));
    });

    const removeSecond = screen.getByLabelText("Remove pattern 2");
    removeSecond.focus();
    fireEvent.click(removeSecond);
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByLabelText("Remove pattern 1"));
    });

    const removeLast = screen.getByLabelText("Remove pattern 1");
    fireEvent.click(removeLast);
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("button", { name: /Add pattern/ }));
    });
  });

  it("clears InlineEdit submission error when switching source toggle buttons via ClearErrorContext", () => {
    render(<ErrorClearingHarness />);
    fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
    expect(screen.getByRole("alert").textContent).toContain("Missing credential");

    fireEvent.click(screen.getByRole("button", { name: "Text" }));
    expect(screen.getByRole("alert").textContent).toContain("Missing credential");

    fireEvent.click(screen.getByRole("button", { name: "Secret" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("deduplicates repeated keys deterministically in withUniqueKeys", () => {
    const entries = withUniqueKeys(["a", "b", "a", "a"], (item) => item);
    expect(entries.map((entry) => entry.key)).toEqual(["a", "b", "a#1", "a#2"]);
  });
});
