// Regression tests for issue #1013:
// - Verifying Collection pagination preserves an open dirty editor (per #995/#1028) and guards only when leaving it.
// - Preserving untouched custom range instants (milliseconds and New York autumn DST 2nd 01:30) and making ambiguous offsets clear.
// - Binding CopyValue clipboard feedback to the copied value across value changes, late completion, and unmount.
import { useState } from "react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { Collection } from "./collections";
import { CopyValue } from "./copy";
import { useDiscardPrompt } from "./drafts";
import { preset, session, type Data } from "./model";
import { TimePicker } from "./period";

const originalClipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");

function setClipboardMock(writeText: (text: string) => Promise<void>) {
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
}

function makeDeferred() {
  let resolve!: () => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeManyProfilesData(count: number): Data {
  const data = session().read();
  const base = data.profiles[0]!;
  const profiles = Array.from({ length: count }, (_, idx) => {
    const n = String(idx + 1).padStart(3, "0");
    return {
      ...structuredClone(base),
      id: `office-${n}`,
      name: `Office profile ${n}`,
      dns_name: `office-${n}`,
    };
  });
  return { ...data, profiles };
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  if (originalClipboard) {
    Object.defineProperty(navigator, "clipboard", originalClipboard);
  } else {
    Reflect.deleteProperty(navigator, "clipboard");
  }
  window.history.replaceState(null, "", "/");
  window.location.hash = "";
});

describe("Collection pagination with an open dirty editor (#995/#1013)", () => {
  function PagedCollectionHarness({ data, initialId }: { data: Data; initialId: string }) {
    const [selectedId, setSelectedId] = useState<string | undefined>(initialId);
    const [listPage, setListPage] = useState<number | undefined>();
    const [draftText, setDraftText] = useState("unsaved-edit");
    const { guard, dialog } = useDiscardPrompt();
    const select = (nextId?: string) => {
      if (nextId !== selectedId) guard(() => setSelectedId(nextId));
    };
    return (
      <>
        <Collection
          page="profiles"
          data={data}
          range={preset(24)}
          rowLink={(rowId) => ({
            href: `#profiles/${rowId}`,
            onClick: (e) => {
              e.preventDefault();
              select(rowId);
            },
          })}
          zoomed={false}
          following={false}
          pause={() => {}}
          onZoom={() => {}}
          id={selectedId}
          select={select}
          search=""
          listPage={listPage}
          setListPage={setListPage}
          updateScope={() => {}}
          order={() => {}}
        />
        {selectedId && (
          <form data-testid="editor" data-unsaved={draftText !== "" || undefined}>
            <span>Editing {selectedId}</span>
            <input aria-label="Draft value" value={draftText} onChange={(e) => setDraftText(e.target.value)} />
          </form>
        )}
        {dialog}
      </>
    );
  }

  it("keeps the open dirty editor intact while paging and guards only when switching to another row", () => {
    const data = makeManyProfilesData(60);
    render(<PagedCollectionHarness data={data} initialId="office-005" />);

    expect(screen.getByText(/Showing 1–50 of 60 profiles/)).toBeInTheDocument();
    expect(screen.getByTestId("editor")).toHaveTextContent("Editing office-005");

    // Paging keeps the selected row's dirty editor open without prompting (per #995/#1028).
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.queryByText("Discard unsaved changes?")).not.toBeInTheDocument();
    expect(screen.getByText(/Showing 51–60 of 60 profiles/)).toBeInTheDocument();
    expect(screen.getByTestId("editor")).toHaveTextContent("Editing office-005");
    expect(screen.getByLabelText<HTMLInputElement>("Draft value").value).toBe("unsaved-edit");

    // Choosing a different row on page 2 triggers the discard guard.
    fireEvent.click(screen.getByRole("link", { name: "Office profile 055" }));
    expect(screen.getByText("Discard unsaved changes?")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByTestId("editor")).toHaveTextContent("Editing office-005");
    expect(screen.getByText(/Showing 51–60 of 60 profiles/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Office profile 055" }));
    fireEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(screen.getByTestId("editor")).toHaveTextContent("Editing office-055");
  });
});

describe("Custom time range instant preservation and DST ambiguity (#1013)", () => {
  it("preserves To milliseconds and the second 01:30 during New York autumn DST when editing only From, and makes ambiguous offsets explicit", () => {
    const previousTz = process.env.TZ;
    process.env.TZ = "America/New_York";
    vi.useFakeTimers();
    try {
      // 2026-11-01 in America/New_York: 01:00–01:59 occurs twice (UTC-04:00 EDT then UTC-05:00 EST).
      const now = Date.parse("2026-11-01T07:00:00.000Z"); // 02:00:00 UTC-05:00
      vi.setSystemTime(now);

      const originalFrom = Date.parse("2026-11-01T04:00:00.123Z"); // 00:00:00.123 UTC-04:00
      const originalTo = Date.parse("2026-11-01T06:30:00.456Z"); // 2nd 01:30:00.456 UTC-05:00
      const apply = vi.fn();

      render(<TimePicker range={{ from: originalFrom, to: originalTo }} apply={apply} />);

      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));

      const fromInput = screen.getByLabelText<HTMLInputElement>("From");
      const toInput = screen.getByLabelText<HTMLInputElement>("To");
      expect(fromInput.value).toMatch(/^2026-11-01T00:00(:00)?$/);
      expect(toInput.value).toMatch(/^2026-11-01T01:30(:00)?$/);

      // Ambiguous initial To clearly indicates UTC-05:00 (the second occurrence).
      const toOffsets = screen.getByRole("group", { name: "To offset" });
      expect(within(toOffsets).getByRole("button", { name: "UTC-04:00" })).toHaveAttribute("aria-pressed", "false");
      expect(within(toOffsets).getByRole("button", { name: "UTC-05:00" })).toHaveAttribute("aria-pressed", "true");
      expect(screen.getByText("Repeated local time (UTC-05:00)")).toBeInTheDocument();

      // Toggling To offset away and back without changing the text restores the original .456 ms instant.
      fireEvent.click(within(toOffsets).getByRole("button", { name: "UTC-04:00" }));
      fireEvent.click(within(toOffsets).getByRole("button", { name: "UTC-05:00" }));

      // Edit ONLY From to an unambiguous time: To must keep .456 ms and the second 01:30 (UTC-05:00).
      fireEvent.change(fromInput, { target: { value: "2026-11-01T00:15:00" } });
      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(apply).toHaveBeenLastCalledWith({
        from: Date.parse("2026-11-01T04:15:00.000Z"),
        to: originalTo,
      });

      // Re-open Custom and edit ONLY From to the ambiguous 01:30: offset controls appear clearly for From.
      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));
      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-11-01T01:30:00" } });

      const fromOffsets = screen.getByRole("group", { name: "From offset" });
      expect(within(fromOffsets).getByRole("button", { name: "UTC-04:00" })).toHaveAttribute("aria-pressed", "true");
      expect(within(fromOffsets).getByRole("button", { name: "UTC-05:00" })).toHaveAttribute("aria-pressed", "false");
      expect(screen.getByText("Repeated local time (UTC-04:00)")).toBeInTheDocument();

      // Applying with From at first 01:30 (UTC-04:00) keeps To at exact second 01:30.456 (UTC-05:00).
      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(apply).toHaveBeenLastCalledWith({
        from: Date.parse("2026-11-01T05:30:00.000Z"),
        to: originalTo,
      });

      // Re-open Custom, pick 01:15 and switch From explicitly to UTC-05:00 (second occurrence).
      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));
      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-11-01T01:15:00" } });
      const secondFromOffsets = screen.getByRole("group", { name: "From offset" });
      fireEvent.click(within(secondFromOffsets).getByRole("button", { name: "UTC-05:00" }));
      expect(within(secondFromOffsets).getByRole("button", { name: "UTC-05:00" })).toHaveAttribute("aria-pressed", "true");
      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(apply).toHaveBeenLastCalledWith({
        from: Date.parse("2026-11-01T06:15:00.000Z"),
        to: originalTo,
      });

      // Editing ONLY To preserves originalFrom (including .123 ms).
      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));
      const nextToOffsets = screen.getByRole("group", { name: "To offset" });
      fireEvent.click(within(nextToOffsets).getByRole("button", { name: "UTC-04:00" }));
      fireEvent.click(screen.getByRole("button", { name: "Apply" }));
      expect(apply).toHaveBeenLastCalledWith({
        from: originalFrom,
        to: Date.parse("2026-11-01T05:30:00.000Z"),
      });
    } finally {
      if (previousTz === undefined) delete process.env.TZ;
      else process.env.TZ = previousTz;
    }
  });

  it("rejects nonexistent spring-forward local times during New York DST", () => {
    const previousTz = process.env.TZ;
    process.env.TZ = "America/New_York";
    vi.useFakeTimers();
    try {
      // 2026-03-08 in America/New_York: 02:00 jumps to 03:00 (02:30 does not exist).
      const now = Date.parse("2026-03-08T09:00:00.000Z"); // 05:00 UTC-04:00
      vi.setSystemTime(now);
      const apply = vi.fn();

      render(<TimePicker range={preset(6, now)} apply={apply} />);
      fireEvent.click(screen.getByRole("button", { name: "Time range" }));
      fireEvent.click(screen.getByRole("button", { name: "Custom" }));

      fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-03-08T02:30:00" } });
      expect(screen.getByText(/skipped by a clock change/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
    } finally {
      if (previousTz === undefined) delete process.env.TZ;
      else process.env.TZ = previousTz;
    }
  });
});

describe("CopyValue value-bound clipboard feedback (#1013)", () => {
  it("clears Copied when the value changes and ignores late clipboard resolution, rejection, or unmount", async () => {
    const first = makeDeferred();
    const writeText = vi.fn(() => first.promise);
    setClipboardMock(writeText);

    const { rerender, unmount } = render(<CopyValue value="https://dns.example/dns-query/kids" label="Copy DoH URL" />);

    // 1. Late resolution after value changes must not show Copied beside the new value.
    fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" }));
    expect(writeText).toHaveBeenCalledWith("https://dns.example/dns-query/kids");

    rerender(<CopyValue value="https://dns.example/dns-query/teens" label="Copy DoH URL" />);
    await act(async () => {
      first.resolve();
      await Promise.resolve();
    });
    expect(screen.getByRole("status")).toHaveTextContent("");

    // 2. Late rejection after value changes must not show an error beside the new value.
    const second = makeDeferred();
    writeText.mockImplementationOnce(() => second.promise);
    fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" }));
    rerender(<CopyValue value="https://dns.example/dns-query/family" label="Copy DoH URL" />);
    await act(async () => {
      second.reject(new Error("denied"));
      await Promise.resolve();
    });
    expect(screen.getByRole("status")).toHaveTextContent("");

    // 3. Immediate copy feedback disappears as soon as the value changes.
    writeText.mockResolvedValueOnce(undefined);
    fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Copied");
    });

    rerender(<CopyValue value="https://dns.example/dns-query/guests" label="Copy DoH URL" />);
    expect(screen.getByRole("status")).toHaveTextContent("");

    rerender(<CopyValue value="https://dns.example/dns-query/family" label="Copy DoH URL" />);
    expect(screen.getByRole("status")).toHaveTextContent("");

    // 4. Late completion after unmount settles cleanly without updating state.
    const third = makeDeferred();
    writeText.mockImplementationOnce(() => third.promise);
    fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" }));
    unmount();
    await act(async () => {
      third.resolve();
      await Promise.resolve();
    });
  });
});
