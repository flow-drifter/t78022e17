import { expect } from "vitest";
import type { Call } from "./mock-api";

/** The hidden ID of a record made in a form, where a body is compared. */
export const GENERATED_ID = expect.stringMatching(
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
) as string;

/** The hidden ID that the last record added at a path was sent with, to find it where another record names it. */
export function createdId(calls: readonly Call[], path: string): string {
  const id = (calls.findLast((c) => c.method === "POST" && c.path === path)?.body as { id?: string } | undefined)?.id ?? "";
  expect(id).toEqual(GENERATED_ID);
  return id;
}
