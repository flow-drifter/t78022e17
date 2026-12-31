import { expect, it } from "vitest";
import { moduleChoices } from "./plugins";

it("tells modules with the same name apart by their id", () => {
  const choices = moduleChoices([
    { id: "github", name: "GitHub", plugin: false },
    { id: "github_two", name: "github", plugin: true },
    { id: "office_lists", name: null, plugin: true },
  ]);
  expect(choices).toEqual([
    { value: "github", label: "GitHub (github)" },
    { value: "github_two", label: "github (github_two) · plugin" },
    { value: "office_lists", label: "office_lists · plugin" },
  ]);
});
