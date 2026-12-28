import { fireEvent, screen, within } from "@testing-library/react";

/** Turns options of a list that takes several on or off. */
export async function toggleChoices(label: string | RegExp, ...options: (string | RegExp)[]) {
  fireEvent.click(await screen.findByRole("combobox", { name: label }));
  for (const name of options) fireEvent.click(await screen.findByRole("option", { name }));
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
}

/** Chooses a value that a list with a search does not have, by typing it. */
export async function typeChoice(label: string, text: string, scope: HTMLElement = document.body) {
  fireEvent.click(await within(scope).findByRole("combobox", { name: label }));
  fireEvent.change(screen.getByRole("combobox", { name: /^Search / }), { target: { value: text } });
  fireEvent.click(await screen.findByRole("option", { name: /^\+ Add / }));
  const done = screen.queryByRole("button", { name: "Done" });
  if (done) fireEvent.click(done);
}
