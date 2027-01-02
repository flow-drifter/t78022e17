import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CopyValue } from "./copy";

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

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  if (originalClipboard) Object.defineProperty(navigator, "clipboard", originalClipboard);
  else Reflect.deleteProperty(navigator, "clipboard");
});

describe("CopyValue value-bound clipboard feedback", () => {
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

  it("says so when the browser refuses", async () => {
    setClipboardMock(() => Promise.reject(new Error("denied")));
    render(<CopyValue value="https://dns.example/dns-query/kids" label="Copy DoH URL" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" }));
    expect(await screen.findByText("The browser did not allow copying: select the text instead.")).toBeInTheDocument();
  });

  it("says Copied for four seconds after the last copy", async () => {
    vi.useFakeTimers();
    setClipboardMock(() => Promise.resolve());
    render(<CopyValue value="https://dns.example/dns-query/kids" label="Copy DoH URL" />);
    const copy = () => act(async () => void fireEvent.click(screen.getByRole("button", { name: "Copy DoH URL" })));
    const pass = (ms: number) => act(() => void vi.advanceTimersByTime(ms));
    await copy();
    pass(3_000);
    await copy();
    pass(3_999);
    expect(screen.getByRole("status")).toHaveTextContent("Copied");
    pass(1);
    expect(screen.getByRole("status")).toHaveTextContent("");
  });
});
