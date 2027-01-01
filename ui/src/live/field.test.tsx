import { cleanup, render, screen } from "@testing-library/react";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SettingInput, SettingLabel } from "../../console/primitives";
import { revealSetting } from "../../console/setting-focus";
import { Field } from "./field";

afterEach(cleanup);

const UI = path.resolve(import.meta.dirname, "../..");

describe("the mark of an optional field", () => {
  it("stands after the caption and is part of the control's name", () => {
    render(
      <>
        <Field label="Description" optional>
          <textarea />
        </Field>
        <Field label="Match reason" help="Shown with the query." optional>
          <input aria-label="Rule 1 reason" />
        </Field>
        <Field label="Name">
          <input aria-label="Name" />
        </Field>
      </>,
    );
    const mark = screen.getByText("Description").querySelector(".optional-mark");
    expect(mark).toHaveTextContent("(optional)");
    expect(screen.getByRole("textbox", { name: "Description (optional)" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Rule 1 reason (optional)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Help for Match reason" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Name" })).toBeInTheDocument();
  });

  it("keeps a unit beside its value, and the field can still be found by its label", () => {
    const { container } = render(
      <>
        <Field label="Spool limit (MiB)" optional>
          <SettingInput aria-label="Spool limit (MiB)" />
        </Field>
        <SettingLabel label="Folder" optional />
      </>,
    );
    expect(screen.getByText("MiB")).toHaveAttribute("aria-hidden", "true");
    expect(screen.getByText("Folder")).toHaveTextContent("Folder (optional)");
    expect(revealSetting(container, "Spool limit (MiB)")).toBe(true);
    expect(screen.getByRole("textbox", { name: "Spool limit (MiB) (optional)" })).toHaveFocus();
  });

  it("is written in no label, help or placeholder", () => {
    const sources = ["src", "console"].flatMap((dir) =>
      readdirSync(path.join(UI, dir), { recursive: true, encoding: "utf8" })
        .filter((file) => /\.tsx?$/.test(file) && !/\.(test|d)\.tsx?$/.test(file))
        .map((file) => path.join(dir, file)),
    );
    const typed = sources.flatMap((file) =>
      readFileSync(path.join(UI, file), "utf8")
        .split("\n")
        .flatMap((line, i) => (/\(optional\b|(?:["'`>]|^\s*)Optional /.test(line) ? [`${file}:${i + 1} ${line.trim()}`] : [])),
    );
    // The mark itself, and setting search, which finds a field by its name without it.
    const own = ["console/primitives.tsx", "console/setting-focus.ts"];
    expect(typed.filter((line) => !own.some((file) => line.startsWith(file)))).toEqual([]);
  });
});
