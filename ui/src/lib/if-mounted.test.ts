import { renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { useIfMounted } from "./if-mounted";

describe("useIfMounted", () => {
  it("passes a call on while mounted and drops it afterwards", () => {
    const fn = vi.fn();
    const hook = renderHook(() => useIfMounted());
    const wrapped = hook.result.current(fn);
    wrapped(1);
    hook.unmount();
    wrapped(2);
    expect(fn.mock.calls).toEqual([[1]]);
  });
});
