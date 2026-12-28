import { fireEvent, screen, within } from "@testing-library/react";

export async function openFeedFiles() {
  const files = await screen.findByRole("button", { name: "Files" });
  if (files.getAttribute("aria-expanded") !== "true") fireEvent.click(files);
  return within(await screen.findByRole("dialog", { name: "Files" }));
}

export async function clickFeedFileAction(name: string) {
  const files = await openFeedFiles();
  fireEvent.click(files.getByRole("button", { name }));
}
