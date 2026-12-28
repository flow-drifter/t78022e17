import { fireEvent, screen, within } from "@testing-library/react";

export async function openFeedTransfer() {
  const menu = await screen.findByRole("button", { name: "Import / export" });
  if (menu.getAttribute("aria-expanded") !== "true") fireEvent.click(menu);
  return within(await screen.findByRole("dialog", { name: "Import / export" }));
}

/** Import or an export of an open feed's Records. */
export async function clickFeedTransfer(name: string) {
  const menu = await openFeedTransfer();
  fireEvent.click(menu.getByRole("button", { name }));
}

/** The whole file of an open manual feed. */
export async function openFeedText() {
  fireEvent.click(await screen.findByRole("button", { name: "Edit as text" }));
}
