import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect } from "vitest";

/** Points at the button of this name, and expects the hint that says what it does. */
export async function expectHint(button: string, hint: RegExp) {
  const trigger = screen.getByRole("button", { name: button });
  fireEvent.mouseEnter(trigger);
  fireEvent.mouseMove(trigger);
  expect(await screen.findByRole("tooltip")).toHaveTextContent(hint);
  fireEvent.mouseLeave(trigger);
  await waitFor(() => expect(screen.queryByRole("tooltip")).not.toBeInTheDocument());
}
