// The settings form of a plugin's module, from the JSON Schema that the plugin gives of its settings
// (`download-modules`, `config_schema`). A form can only show what it knows: any other type is edited as JSON.
import { humanize } from "./format";
import { sameJson } from "../features/lists/inherit";
import { isPlainObject as isObject, omitKey, pickKeys } from "./merge";

type Json = Record<string, unknown>;

export type PluginFieldKind = "text" | "number" | "switch" | "choice" | "choices" | "list" | "map" | "secret" | "json";

export interface PluginOption {
  /** The value as JSON: an enum can hold more than strings. */
  value: string;
  label: string;
}

export interface PluginField {
  key: string;
  label: string;
  help: string | undefined;
  kind: PluginFieldKind;
  required: boolean;
  /** Takes `null`, which an emptied field then stores. */
  nullable: boolean;
  /** What the module uses without a value. Undefined: it names none. */
  fallback: unknown;
  options: readonly PluginOption[];
  integer: boolean;
  min: number | undefined;
  max: number | undefined;
}

export type MapRow = Readonly<{ id: string; name: string; value: string }>;
/** What a control holds while it is edited. */
export type PluginRaw = string | boolean | readonly string[] | readonly MapRow[];

export interface PluginEdit {
  /** The control that it was made in: another build of the plugin may want another one. */
  kind: PluginFieldKind;
  raw: PluginRaw;
  /** What a save stores. Undefined takes the setting out. */
  value: unknown;
  /** Why it can't be saved. */
  error?: string;
  /** Only its text differs from what is saved, as while a list gets a new line. A save leaves the setting as it is. */
  same?: boolean;
  /** What the setting is without a value of its own. */
  inherited?: unknown;
}
export type PluginEdits = Readonly<Record<string, PluginEdit>>;

const asText = (value: unknown) => (typeof value === "string" && value.trim() ? value.trim() : undefined);
const asNumber = (value: unknown) => (typeof value === "number" ? value : undefined);

/** The part of `root` that a local reference such as `#/$defs/Part` names. */
function referenced(root: Json, ref: unknown): Json {
  if (typeof ref !== "string" || !ref.startsWith("#/")) return {};
  let at: unknown = root;
  for (const part of ref.slice(2).split("/")) {
    const key = part.replaceAll("~1", "/").replaceAll("~0", "~");
    at = isObject(at) && Object.hasOwn(at, key) ? at[key] : undefined;
  }
  return isObject(at) ? at : {};
}

const takesNull = (branch: Json) => branch.type === "null" || (Object.hasOwn(branch, "const") && branch.const === null);

/** Follows references and unwraps "this or null". What stands beside a reference counts before what it names. */
function resolved(root: Json, node: unknown, depth = 0): { of: Json; nullable: boolean } {
  if (!isObject(node) || depth > 8) return { of: {}, nullable: false };
  if (typeof node.$ref === "string") {
    const { $ref, ...beside } = node;
    const target = resolved(root, referenced(root, $ref), depth + 1);
    return { of: { ...target.of, ...beside }, nullable: target.nullable };
  }
  for (const word of ["anyOf", "oneOf"] as const) {
    const branches = node[word];
    if (!Array.isArray(branches)) continue;
    const others = branches.filter((b): b is Json => isObject(b) && !takesNull(b));
    if (others.length === 1 && branches.length === 2) {
      const target = resolved(root, others[0], depth + 1);
      return { of: { ...target.of, ...omitKey(node, word) }, nullable: true };
    }
  }
  if (!Array.isArray(node.type)) return { of: node, nullable: false };
  const types = node.type.filter((t) => t !== "null");
  return { of: types.length === 1 ? { ...node, type: types[0] } : node, nullable: types.length < node.type.length };
}

const option = (value: unknown, title?: unknown): PluginOption => ({
  value: JSON.stringify(value),
  label: asText(title) ?? (typeof value === "string" ? value : JSON.stringify(value)),
});

/** The values a setting is limited to: `enum`, or a `oneOf` of single values, each with its title. */
function optionsOf(root: Json, of: Json): PluginOption[] {
  if (Array.isArray(of.enum)) return of.enum.filter((v) => v !== null).map((v) => option(v));
  const branches = of.oneOf ?? of.anyOf;
  if (!Array.isArray(branches)) return [];
  const each = branches.map((branch) => {
    const { of: one } = resolved(root, branch);
    if (Object.hasOwn(one, "const")) return [option(one.const, one.title)];
    return Array.isArray(one.enum) ? one.enum.map((v) => option(v)) : [];
  });
  return each.every((some) => some.length > 0) ? each.flat() : [];
}

const isSecret = (of: Json) => of.format === "password";

function scalarKind(of: Json): PluginFieldKind | undefined {
  if (of.type === "string") return isSecret(of) ? "secret" : "text";
  if (of.type === "integer" || of.type === "number") return "number";
  return of.type === "boolean" ? "switch" : undefined;
}

function arrayShape(root: Json, of: Json): { kind: PluginFieldKind; options: PluginOption[] } {
  const items = resolved(root, of.items).of;
  const options = optionsOf(root, items);
  if (options.length > 0) return { kind: "choices", options };
  return { kind: items.type === "string" && !isSecret(items) ? "list" : "json", options };
}

function shapeOf(root: Json, of: Json): { kind: PluginFieldKind; options: PluginOption[] } {
  const options = optionsOf(root, of);
  if (options.length > 0) return { kind: "choice", options };
  if (of.type === "array") return arrayShape(root, of);
  if (of.type === "object" && !isObject(of.properties)) {
    const values = resolved(root, of.additionalProperties);
    const texts = values.of.type === "string" && !values.nullable && !isSecret(values.of);
    return { kind: texts ? "map" : "json", options };
  }
  return { kind: scalarKind(of) ?? "json", options };
}

const CAPITALS = new Set(["api", "csv", "dns", "http", "https", "id", "ip", "json", "tls", "url", "xml"]);

/** A setting's name as words: `api_url` reads "API URL". */
export const nameAsLabel = (key: string) =>
  humanize(key).replace(/[A-Za-z]+/g, (word) => (CAPITALS.has(word.toLowerCase()) ? word.toUpperCase() : word)) || key;

/** `schema` with the settings `keys` only. */
export function onlySettings(schema: unknown, keys: readonly string[]): unknown {
  if (!isObject(schema) || !isObject(schema.properties)) return {};
  return {
    ...schema,
    properties: pickKeys(schema.properties, keys),
    required: Array.isArray(schema.required) ? schema.required.filter((key) => keys.includes(String(key))) : [],
  };
}

/** The settings that `schema` describes, in its order. */
export function pluginFields(schema: unknown): PluginField[] {
  if (!isObject(schema) || !isObject(schema.properties)) return [];
  const required = new Set(Array.isArray(schema.required) ? schema.required : []);
  return Object.entries(schema.properties).map(([key, node]) => {
    const { of, nullable } = resolved(schema, node);
    return {
      key,
      label: asText(of.title) ?? nameAsLabel(key),
      help: asText(of.description),
      ...shapeOf(schema, of),
      required: required.has(key),
      nullable,
      // Null says that there is no value. That is no default to show.
      fallback: of.default ?? undefined,
      integer: of.type === "integer",
      min: asNumber(of.minimum),
      max: asNumber(of.maximum),
    };
  });
}

const allTexts = (values: readonly unknown[]) => values.every((v) => typeof v === "string");
const oneLine = (text: string) => !/[\r\n]/.test(text);

function fits(field: PluginField, value: unknown): boolean {
  switch (field.kind) {
    case "text":
      // The control has one line, and a browser drops the breaks.
      return typeof value === "string" && oneLine(value);
    case "secret":
      return typeof value === "string";
    case "number":
      return typeof value === "number";
    case "switch":
      return typeof value === "boolean";
    case "choice":
      return field.options.some((o) => o.value === JSON.stringify(value));
    case "choices":
      return Array.isArray(value) && value.every((v) => field.options.some((o) => o.value === JSON.stringify(v)));
    case "list":
      // The control has one text on each line.
      return Array.isArray(value) && allTexts(value) && value.every((v: string) => v.trim() === v && v !== "" && oneLine(v));
    case "map":
      return isObject(value) && Object.entries(value).every(([name, text]) => name.trim() === name && name !== "" && oneLine(name) && typeof text === "string" && oneLine(text));
    case "json":
      return true;
  }
}

/** The field with a control that can show `value`. A stored value that its own can't is edited as JSON. */
export function fieldFor(field: PluginField, value: unknown): PluginField {
  return value === undefined || value === null || fits(field, value) ? field : { ...field, kind: "json" };
}

/** The field and what its control shows: the edit, or `value` without one. An edit of another control is shown as JSON. */
export function shownOf(described: PluginField, value: unknown, edit: PluginEdit | undefined): { field: PluginField; raw: PluginRaw } {
  const field = fieldFor(described, value);
  if (!edit) return { field, raw: rawOf(field, value) };
  if (edit.kind === field.kind) return { field, raw: edit.raw };
  return { field: { ...field, kind: "json" }, raw: edit.kind === "json" ? edit.raw : JSON.stringify(edit.value ?? null) };
}

/** What the control shows for `value`. */
export function rawOf(field: PluginField, value: unknown): PluginRaw {
  const missing = value === undefined || value === null;
  switch (field.kind) {
    case "switch":
      return value === true;
    case "list":
      return missing ? "" : (value as string[]).join("\n");
    case "choices":
      return missing ? [] : (value as unknown[]).map((v) => JSON.stringify(v));
    case "map":
      return missing ? [] : Object.entries(value as Record<string, string>).map(([name, text]) => ({ id: name, name, value: text }));
    case "choice":
      return missing ? "" : JSON.stringify(value);
    case "json":
      return missing ? "" : JSON.stringify(value, null, 2);
    case "number":
      return typeof value === "number" ? String(value) : "";
    default:
      return missing ? "" : (value as string);
  }
}

type Parsed = { value: unknown } | { error: string };

function parseNumber(field: PluginField, text: string): Parsed {
  const value = Number(text);
  if (!Number.isFinite(value)) return { error: `${field.label}: enter a number.` };
  if (field.integer && !Number.isInteger(value)) return { error: `${field.label}: enter a whole number.` };
  if (field.min !== undefined && value < field.min) return { error: `${field.label}: enter ${field.min} or more.` };
  if (field.max !== undefined && value > field.max) return { error: `${field.label}: enter ${field.max} or less.` };
  if (field.integer && !Number.isSafeInteger(value)) return { error: `${field.label}: this number is too large.` };
  return { value };
}

function parseMap(field: PluginField, rows: readonly MapRow[]): Parsed {
  const names = rows.map((row) => row.name.trim());
  if (names.includes("")) return { error: `${field.label}: enter a name in each row.` };
  if (new Set(names).size < names.length) return { error: `${field.label}: use each name only once.` };
  return { value: Object.fromEntries(rows.map((row) => [row.name.trim(), row.value])) };
}

function parseJson(field: PluginField, text: string): Parsed {
  try {
    return { value: JSON.parse(text) as unknown };
  } catch {
    return { error: `${field.label}: this isn't valid JSON.` };
  }
}

/** What an emptied field stores. A default needs an explicit empty text to be replaced by one. */
function emptied(field: PluginField, inherited: unknown): Parsed {
  if (field.required) return { error: `Enter a value for ${field.label}.` };
  if (field.nullable) return { value: null };
  return { value: field.kind === "text" && inherited !== undefined ? "" : undefined };
}

function parseText(field: PluginField, text: string, inherited: unknown): Parsed {
  const trimmed = text.trim();
  if (trimmed === "") return field.kind === "list" && !field.required ? { value: [] } : emptied(field, inherited);
  switch (field.kind) {
    case "number":
      return parseNumber(field, trimmed);
    case "choice":
    case "json":
      return parseJson(field, trimmed);
    case "list":
      return { value: trimmed.split("\n").map((line) => line.trim()).filter(Boolean) };
    default:
      return { value: trimmed };
  }
}

/** Reads what a control holds. `inherited` is what the setting is without a value of its own. */
export function editOf(field: PluginField, raw: PluginRaw, inherited?: unknown): PluginEdit {
  let parsed: Parsed;
  if (typeof raw === "boolean") parsed = { value: raw };
  else if (typeof raw === "string") parsed = parseText(field, raw, inherited);
  else if (field.kind === "map") parsed = parseMap(field, raw as readonly MapRow[]);
  else parsed = { value: (raw as readonly string[]).map((v) => JSON.parse(v) as unknown) };
  const { kind } = field;
  return "error" in parsed ? { kind, raw, value: undefined, error: parsed.error } : { kind, raw, value: parsed.value };
}

/** Whether `edit` stores just what is there already. */
export const changesNothing = (edit: PluginEdit, saved: unknown) => !edit.error && sameJson(edit.value ?? null, saved ?? null);

/** `value` without the entries that it only inherits: Core merges an object entry by entry, so they follow the default. */
function ownEntries(value: unknown, inherited: unknown, stored: unknown): unknown {
  if (!isObject(value) || !isObject(inherited)) return value;
  const own = isObject(stored) ? stored : {};
  const inherits = (name: string, entry: unknown) => Object.hasOwn(inherited, name) && sameJson(entry, inherited[name]) && !Object.hasOwn(own, name);
  const kept = Object.entries(value).filter(([name, entry]) => !inherits(name, entry));
  return Object.fromEntries(kept.map(([name, entry]) => [name, ownEntries(entry, inherited[name], own[name])]));
}

/** `config` with the edits. Everything that wasn't edited stays, also what the schema doesn't know. */
export function applyPluginEdits(config: Record<string, unknown>, edits: PluginEdits): Record<string, unknown> {
  const next = { ...config };
  for (const [key, edit] of Object.entries(changingEdits(edits))) {
    if (edit.error) throw new Error(edit.error);
    if (edit.value === undefined) Reflect.deleteProperty(next, key);
    else next[key] = ownEntries(edit.value, edit.inherited, config[key]);
  }
  return next;
}

/** The edits that a save stores. */
export const changingEdits = (edits: PluginEdits): PluginEdits => Object.fromEntries(Object.entries(edits).filter(([, edit]) => !edit.same));

/** The edits of settings that `schema` has: another build of the plugin can have come since they were made. */
export const knownEdits = (schema: unknown, edits: PluginEdits): PluginEdits => pickKeys(edits, pluginFields(schema).map((f) => f.key));

/** Why the edited settings can't be saved, by field. A new provider's settings that are missing count too. */
export function pluginConfigErrors(schema: unknown, config: Record<string, unknown>, edits: PluginEdits, isNew: boolean): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const [key, edit] of Object.entries(edits)) if (edit.error) errors[`config.${key}`] = edit.error;
  if (!isNew) return errors;
  for (const field of pluginFields(schema)) {
    const { key, required, fallback, nullable } = field;
    // A switch always shows a value. One that nobody touched is off.
    if (!required || nullable || field.kind === "switch" || fallback !== undefined || Object.hasOwn(edits, key) || Object.hasOwn(config, key)) continue;
    errors[`config.${key}`] = `Enter a value for ${field.label}.`;
  }
  return errors;
}

/** The switches that a new provider needs a value of and that nobody touched. */
export function untouchedSwitches(schema: unknown, edits: PluginEdits): Record<string, false> {
  const fields = pluginFields(schema).filter((f) => f.kind === "switch" && f.required && f.fallback === undefined && !Object.hasOwn(edits, f.key));
  return Object.fromEntries(fields.map((f) => [f.key, false]));
}

/** What Core or the plugin refused about the setting `key`, also about a part of it. */
export function pluginFieldError(errors: Record<string, string>, key: string): string | undefined {
  const path = `config.${key}`;
  return errors[path] ?? Object.entries(errors).find(([field]) => field.startsWith(path + ".") || field.startsWith(path + "["))?.[1];
}
