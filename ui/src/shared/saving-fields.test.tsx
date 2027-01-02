import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useContext, useState } from "react";
import { describe, expect, it } from "vitest";
import { ClearErrorContext, InlineEdit, Toggle } from "./primitives";

/** A form whose save the test finishes, and that clears its draft then, as the settings forms do. */
function heldSave() {
  let finish!: (error?: Error) => void;
  const save = () =>
    new Promise<void>((resolve, reject) => {
      finish = (error) => (error ? reject(error) : resolve());
    });
  function Form({ saving = false }: Readonly<{ saving?: boolean }>) {
    const [draft, setDraft] = useState<string | null>(null);
    const [enabled, setEnabled] = useState(false);
    return (
      <>
        <InlineEdit dirty={draft !== null} saving={saving} cancel={() => setDraft(null)} apply={() => save().then(() => setDraft(null))}>
          <input aria-label="Name" value={draft ?? "saved"} onChange={(e) => setDraft(e.target.value)} />
          <Toggle label="Enabled" value={enabled} onChange={setEnabled} />
        </InlineEdit>
        <button type="button">Elsewhere</button>
      </>
    );
  }
  return { Form, finish: (error?: Error) => act(async () => finish(error)) };
}

/** Edits the name, selects a part of it backwards and saves with Enter. */
function editAndSave() {
  const name = screen.getByRole<HTMLInputElement>("textbox", { name: "Name" });
  name.focus();
  fireEvent.change(name, { target: { value: "edited" } });
  name.setSelectionRange(1, 3, "backward");
  fireEvent.submit(name.form!);
  return name;
}

describe("fields while their draft is saved (#2055)", () => {
  it.each([
    ["finishes", undefined],
    ["fails", new Error("Core refused it.")],
  ])("takes no edit until the save %s, then has the focus and caret back", async (_, error) => {
    const { Form, finish } = heldSave();
    render(<Form />);
    const name = editAndSave();
    expect(name).toBeDisabled();
    // A switch is no native control, so a disabled fieldset alone doesn't stop it.
    const enabled = screen.getByRole("switch", { name: "Enabled" });
    fireEvent.click(enabled);
    expect(enabled).not.toBeChecked();
    // What a browser does to a field that is disabled.
    name.blur();

    await finish(error);
    expect(name).toBeEnabled();
    expect(name).toHaveFocus();
    if (error) {
      expect(name).toHaveValue("edited");
      expect([name.selectionStart, name.selectionEnd, name.selectionDirection]).toEqual([1, 3, "backward"]);
      expect(screen.getByText("Core refused it.")).toBeInTheDocument();
    }
    fireEvent.click(enabled);
    expect(enabled).toBeChecked();
  });

  it("leaves the focus where the user moved it meanwhile", async () => {
    const { Form, finish } = heldSave();
    render(<Form />);
    const name = editAndSave();
    const elsewhere = screen.getByRole("button", { name: "Elsewhere" });
    elsewhere.focus();
    await finish();
    expect(name).toBeEnabled();
    expect(elsewhere).toHaveFocus();
  });

  it("does the same for a save that the form's own button didn't start", async () => {
    const { Form } = heldSave();
    const { rerender } = render(<Form />);
    const name = screen.getByRole("textbox", { name: "Name" });
    fireEvent.change(name, { target: { value: "edited" } });
    rerender(<Form saving />);
    expect(name).toBeDisabled();
    expect(screen.getByRole("button", { name: "Apply Changes" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    rerender(<Form />);
    await waitFor(() => expect(name).toBeEnabled());
  });
});

it("forgets why a save failed once a choice in the form changes", async () => {
  function Source() {
    const clearError = useContext(ClearErrorContext);
    return <button type="button" onClick={clearError}>Secret</button>;
  }
  const refuse = () => {
    throw new Error("Missing credential");
  };
  render(<InlineEdit dirty cancel={() => {}} apply={refuse}><Source /></InlineEdit>);
  fireEvent.click(screen.getByRole("button", { name: "Apply Changes" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Missing credential");
  fireEvent.click(screen.getByRole("button", { name: "Secret" }));
  expect(screen.queryByRole("alert")).toBeNull();
});
