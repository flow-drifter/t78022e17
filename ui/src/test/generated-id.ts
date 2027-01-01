import { expect } from "vitest";

/** The hidden ID of a record made in a form, where a body is compared. */
export const GENERATED_ID = expect.stringMatching(
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
) as string;
