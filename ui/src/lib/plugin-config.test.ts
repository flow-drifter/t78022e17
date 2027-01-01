import { describe, expect, it } from "vitest";
import {
  applyPluginEdits,
  changesNothing,
  editOf,
  fieldFor,
  pluginConfigErrors,
  pluginFieldError,
  pluginFields,
  rawOf,
  shownOf,
  untouchedSwitches,
  type PluginField,
} from "./plugin-config";

const SCHEMA = {
  $defs: { Mode: { type: "string", enum: ["fast", "full"], description: "How it reads." } },
  properties: {
    api_url: { type: "string", description: "Where the list is." },
    key: { type: ["string", "null"], format: "password" },
    mode: { $ref: "#/$defs/Mode", default: "fast", title: "Reading" },
    level: { oneOf: [{ const: 1, title: "Low" }, { const: 2, title: "High" }] },
    days: { type: "integer", minimum: 1, maximum: 30, default: 7 },
    ratio: { anyOf: [{ type: "number" }, { type: "null" }] },
    strict: { type: "boolean" },
    tags: { type: "array", items: { type: "string" } },
    kinds: { type: "array", items: { $ref: "#/$defs/Mode" } },
    headers: { type: "object", additionalProperties: { type: "string" } },
    limits: { type: "object", properties: { size: { type: "integer" } } },
    keys: { type: "array", items: { type: "string", format: "password" } },
  },
  required: ["api_url", "strict"],
};

const field = (key: string): PluginField => {
  const found = pluginFields(SCHEMA).find((f) => f.key === key);
  if (!found) throw new Error(`no field ${key}`);
  return found;
};
const stores = (key: string, raw: Parameters<typeof editOf>[1], inherited?: unknown) => editOf(field(key), raw, inherited).value;
const refuses = (key: string, raw: Parameters<typeof editOf>[1]) => editOf(field(key), raw).error;

describe("the settings form of a plugin", () => {
  it("has a control for each kind of setting, and JSON for any other", () => {
    expect(pluginFields(SCHEMA).map((f) => [f.key, f.kind])).toEqual([
      ["api_url", "text"],
      ["key", "secret"],
      ["mode", "choice"],
      ["level", "choice"],
      ["days", "number"],
      ["ratio", "number"],
      ["strict", "switch"],
      ["tags", "list"],
      ["kinds", "choices"],
      ["headers", "map"],
      ["limits", "json"],
      // One field can't pick several secrets, and none may stand there in clear without a hint.
      ["keys", "json"],
    ]);
  });

  it("takes labels, help, defaults and what is required from the schema", () => {
    expect(field("api_url")).toMatchObject({ label: "API URL", help: "Where the list is.", required: true, fallback: undefined });
    expect(field("mode")).toMatchObject({ label: "Reading", help: "How it reads.", fallback: "fast", required: false });
    expect(field("level").options.map((o) => o.label)).toEqual(["Low", "High"]);
    expect(field("ratio")).toMatchObject({ nullable: true, integer: false });
  });

  it("has no fields for a schema that it can't read", () => {
    for (const schema of [undefined, null, true, {}, { properties: [] }]) expect(pluginFields(schema)).toEqual([]);
    const looped = { $defs: { A: { $ref: "#/$defs/A" } }, properties: { a: { $ref: "#/$defs/A" }, b: { $ref: "https://example/x" } } };
    expect(pluginFields(looped).map((f) => f.kind)).toEqual(["json", "json"]);
  });

  it("stores what was typed in the type that the setting has", () => {
    expect(stores("api_url", " https://lists.example ")).toBe("https://lists.example");
    expect(stores("level", "2")).toBe(2);
    expect(stores("days", "12")).toBe(12);
    expect(stores("strict", true)).toBe(true);
    expect(stores("tags", "one\n\n two \n")).toEqual(["one", "two"]);
    expect(stores("kinds", ['"full"'])).toEqual(["full"]);
    expect(stores("headers", [{ id: "a", name: " Accept ", value: "text/plain" }])).toEqual({ Accept: "text/plain" });
    expect(stores("limits", '{"size": 5}')).toEqual({ size: 5 });
  });

  it("takes an emptied setting out, or stores null or an empty text where that says more", () => {
    expect(stores("days", "")).toBeUndefined();
    expect(stores("key", "")).toBeNull();
    expect(stores("tags", "")).toEqual([]);
    const optional = { ...field("api_url"), required: false };
    expect(editOf(optional, "").value).toBeUndefined();
    expect(editOf(optional, "", "https://preset.example").value).toBe("");
  });

  it("says in words what is wrong", () => {
    expect(refuses("api_url", " ")).toBe("Enter a value for API URL.");
    expect(refuses("days", "1.5")).toBe("Days: enter a whole number.");
    expect(refuses("days", "0")).toBe("Days: enter 1 or more.");
    expect(refuses("days", "31")).toBe("Days: enter 30 or less.");
    expect([stores("days", "1"), stores("days", "30")]).toEqual([1, 30]);
    // JSON would round it.
    expect(editOf({ ...field("days"), max: undefined }, "9007199254740993").error).toBe("Days: this number is too large.");
    expect(refuses("ratio", "much")).toBe("Ratio: enter a number.");
    expect(refuses("limits", "{size")).toBe("Limits: this isn't valid JSON.");
    expect(refuses("headers", [{ id: "a", name: "", value: "x" }])).toBe("Headers: enter a name in each row.");
    expect(refuses("headers", [{ id: "a", name: "A", value: "x" }, { id: "b", name: "A ", value: "y" }])).toBe("Headers: use each name only once.");
  });

  it("edits a stored value that its control can't show as JSON, so that nothing is lost", () => {
    for (const [key, value] of [["tags", ["two\nlines"]], ["tags", [1]], ["tags", ["a", " b"]], ["tags", ["a", ""]], ["mode", "gone"], ["kinds", ["fast", "gone"]], ["kinds", "fast"], ["days", "12"], ["headers", { a: 1 }], ["headers", { " a": "1" }], ["headers", { a: "1\n2" }], ["api_url", 5], ["api_url", "two\nlines"]] as const) {
      const shown = fieldFor(field(key), value);
      expect(shown.kind, key).toBe("json");
      expect(editOf(shown, rawOf(shown, value)).value).toEqual(value);
    }
    expect(fieldFor(field("days"), null).kind).toBe("number");
    expect(fieldFor(field("kinds"), ["full", "fast"]).kind).toBe("choices");
  });

  it("keeps an edit as JSON when another build has another control for the setting", () => {
    const edit = editOf(field("api_url"), "typed");
    expect(shownOf(field("api_url"), undefined, edit)).toMatchObject({ field: { kind: "text" }, raw: "typed" });
    const { field: other, raw } = shownOf(field("headers"), { Accept: "x" }, edit);
    expect([other.kind, raw]).toEqual(["json", '"typed"']);
    // What is typed there next stays as it is typed.
    expect(shownOf(field("headers"), { Accept: "x" }, editOf(other, "{")).raw).toBe("{");
  });

  it("shows each stored value so that it stores the same again", () => {
    const stored = { api_url: "https://lists.example", key: "${secret:list}", mode: "full", level: 2, days: 3, ratio: 0.5, strict: true, tags: ["a", "b"], kinds: ["fast"], headers: { Accept: "x" }, limits: { size: 1 } };
    for (const [key, value] of Object.entries(stored)) {
      expect(changesNothing(editOf(field(key), rawOf(field(key), value)), value), key).toBe(true);
    }
  });

  it("tells an entry that is null from one that is missing", () => {
    const limits = (raw: string) => editOf(field("limits"), raw);
    expect(changesNothing(limits('{"size": null}'), {})).toBe(false);
    expect(changesNothing(limits("{}"), { size: null })).toBe(false);
    // Emptied, a setting without a value has none still.
    expect(changesNothing(editOf(field("key"), ""), undefined)).toBe(true);
  });

  it("changes only what was edited, also beside settings that the schema doesn't know", () => {
    const edits = { days: editOf(field("days"), "9"), key: editOf({ ...field("key"), nullable: false }, "") };
    expect(applyPluginEdits({ old_name: [1, { deep: true }], days: 3, key: "${secret:a}" }, edits)).toEqual({ old_name: [1, { deep: true }], days: 9 });
    expect(() => applyPluginEdits({}, { days: editOf(field("days"), "x") })).toThrow("Days: enter a number.");
  });

  it("stores of an object only the entries that it doesn't inherit, at any depth", () => {
    const store = (inherited: unknown, stored: Record<string, unknown>, value: unknown) =>
      applyPluginEdits(stored, { limits: { ...editOf(field("limits"), JSON.stringify(value)), inherited } });
    const inherited = { nested: { minimum: 80, strict: true }, other: { a: 1 } };
    expect(store(inherited, { limits: { nested: { minimum: 90 } } }, { nested: { minimum: 95, strict: true }, other: { a: 1 } })).toEqual({ limits: { nested: { minimum: 95 } } });
    expect(store(inherited, {}, { nested: { minimum: 80, strict: false, more: { b: 2 } }, other: { a: 1 } })).toEqual({ limits: { nested: { strict: false, more: { b: 2 } } } });
    // An own one stays, also with the same value.
    expect(store(inherited, { limits: { nested: { minimum: 80 } } }, { nested: { minimum: 80, strict: true }, other: [1] })).toEqual({ limits: { nested: { minimum: 80 }, other: [1] } });
  });

  it("asks a new provider for what is required, and an old one only for what was edited", () => {
    expect(pluginConfigErrors(SCHEMA, {}, {}, true)).toEqual({ "config.api_url": "Enter a value for API URL." });
    expect(pluginConfigErrors(SCHEMA, {}, {}, false)).toEqual({});
    expect(pluginConfigErrors(undefined, {}, { days: editOf(field("days"), "x") }, false)).toEqual({ "config.days": "Days: enter a number." });
    // The switch shows that it is off, so that is what a new provider gets.
    expect(untouchedSwitches(SCHEMA, {})).toEqual({ strict: false });
    expect(untouchedSwitches(SCHEMA, { strict: editOf(field("strict"), true) })).toEqual({});
  });

  it("shows a refusal of a part of a setting at the setting", () => {
    const errors = { "config.limits.size": "too large", "config.tags[1]": "unknown", "config.day": "other" };
    expect(pluginFieldError(errors, "limits")).toBe("too large");
    expect(pluginFieldError(errors, "tags")).toBe("unknown");
    expect(pluginFieldError(errors, "days")).toBeUndefined();
  });
});
