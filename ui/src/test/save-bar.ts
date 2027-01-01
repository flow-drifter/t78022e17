import { waitFor, within } from "@testing-library/react";

/** The buttons of a card's or page's form, which a full page shows across its bottom. */
export function saveBar(at: Element) {
  const form = at.closest("form") ?? at.querySelector("form");
  const button = document.querySelector(`button[type="submit"][form="${form?.id}"]`);
  const bar = button?.closest<HTMLElement>(".inline-footer");
  if (!bar) throw new Error("This form shows no buttons");
  return within(bar);
}

/**
 * Waits until no form is being saved. Its request is sent long before: until the answer is in and the page has read
 * the new values, the fields are locked, and then the draft is dropped. An event that a test fires at a locked field
 * still arrives, unlike a user's, and is lost with the draft.
 */
export const saveEnded = () =>
  waitFor(() => {
    if (document.querySelector("fieldset.saving-fields:disabled")) throw new Error("A form is still being saved");
  });
