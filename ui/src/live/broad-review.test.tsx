import { act, render, renderHook, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ApiError } from "@/api/errors";
import { BroadReviewNote, useBroadReview } from "./broad-review";

describe("useBroadReview", () => {
  it("holds a review only for exactly the draft and base core reviewed", () => {
    const review = { total: 1, more: false, rules: [{ feed: "a", rule: "||com^", line: 1, breadth: "broad" }] };
    const { result } = renderHook(() => useBroadReview());
    act(() => {
      expect(() => result.current.take(new ApiError(409, "broad_blocks_review", "", [], null, undefined, review), ["v1", "text"])).toThrow(
        /^Not saved/,
      );
    });
    expect(result.current.reviewOf(["v1", "text"])).toEqual(review);
    // Edited while the save was on its way, or saved over someone else's change.
    expect(result.current.reviewOf(["v1", "edited"])).toBeNull();
    expect(result.current.reviewOf(["v2", "text"])).toBeNull();
    // Any other refusal is the form's own to handle.
    expect(() => result.current.take(new ApiError(409, "conflict", "changed"), ["v1", "text"])).not.toThrow();
  });
});

describe("BroadReviewNote", () => {
  it("says when core couldn't compare every rule", () => {
    const rules = [{ feed: "a", rule: "||com^", line: 1, breadth: "broad" as const }];
    const { rerender } = render(<BroadReviewNote review={{ total: 3, more: false, rules }} />);
    expect(screen.getByText("This change makes 3 broad blocks effective")).toBeTruthy();
    expect(screen.queryByText(/too many rules/)).toBeNull();
    rerender(<BroadReviewNote review={{ total: 3, more: true, rules }} />);
    expect(screen.getByText("This change may make 3 or more broad blocks effective")).toBeTruthy();
    expect(screen.getByText(/too many rules/)).toBeTruthy();
    rerender(<BroadReviewNote review={{ total: 0, more: true, rules: [] }} />);
    expect(screen.getByText("This change may make broad blocks effective")).toBeTruthy();
  });
});
