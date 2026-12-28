import { within } from "@testing-library/react";

/** The buttons of a card's or page's form, which a full page shows across its bottom. */
export function saveBar(at: Element) {
  const form = at.closest("form") ?? at.querySelector("form");
  const button = document.querySelector(`button[type="submit"][form="${form?.id}"]`);
  const bar = button?.closest<HTMLElement>(".inline-footer");
  if (!bar) throw new Error("This form shows no buttons");
  return within(bar);
}
