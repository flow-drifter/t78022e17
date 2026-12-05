// The one generic form component (core.md §12): feed and lookup provider `Config` forms, the
// lookup-provider settings form, module preset parameters and the entity forms are rendered
// from JSON Schema, so a new module needs no UI code. Field warnings: `x-picket-warning`
// (providers.md §1). Descriptions become tooltips.
import * as React from "react";
import { AlertTriangleIcon, ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { InfoTip } from "@/components/common/info-tip";
import { RichText } from "@/components/common/text";
import { TagInput } from "@/components/common/tag-input";
import { useDraft } from "@/components/common/drafts";
import { humanize } from "@/lib/format";
import { CREDENTIAL_HEADERS, SCHEME_HEADERS, fieldSecretKind, headerSecretKind, withoutSecretSyntax, type SecretKind } from "@/lib/secret-refs";
import { displayValue } from "@/lib/text";
import { deepEqual } from "@/lib/merge";
import { cn } from "@/lib/utils";
import {
  activeWarning,
  classify,
  defaultValue,
  deref,
  isReadOnly,
  joinPath,
  matchVariant,
  tagValue,
  variantLabel,
  type Classified,
  type FieldErrors,
  type JSONSchema,
  type SchemaObject,
  type SchemaRoot,
} from "@/lib/schema";

export interface FieldRenderProps {
  path: string;
  name: string;
  label: string;
  id: string;
  c: Classified;
  value: unknown;
  onChange: (v: unknown) => void;
  required: boolean;
  error?: string;
  disabled: boolean;
  /** The whole form's value, for a control that depends on another field. */
  form: unknown;
  /** The control the form would render without the override. */
  renderDefault: () => React.ReactNode;
}

/**
 * Renders a field in place of the form's control. The form's label points at the control with
 * the field's `id`; an override that renders a group of controls instead sets `block`, so the
 * label names the group (see `blockOverride`).
 */
export type FieldOverride = ((p: FieldRenderProps) => React.ReactNode) & { block?: boolean };

/** An override that renders a group of controls (labelled by the field's name, not `for` one control). */
export const blockOverride = (render: (p: FieldRenderProps) => React.ReactNode): FieldOverride => Object.assign(render, { block: true });

/**
 * A field that takes a stored secret, as the page shows it (`features/secrets`): always a secret
 * (`secret`), or typed text with a secret as the other choice (`text-or-secret`). The value is
 * what the setting stores; the page maps a chosen secret to it.
 */
export interface SecretControlProps {
  /** The control's id: the field's label points at it. */
  id: string;
  /** The field's name, for the picker's own words. */
  label: string;
  value: string;
  /** The value to store; null clears it. */
  onChange: (v: string | null) => void;
  kind: SecretKind;
  /** The field may be empty. */
  optional: boolean;
  disabled: boolean;
  invalid: boolean;
  describedBy?: string;
  placeholder?: string;
  maxLength?: number;
  /** A credential header: a scheme word (`Bearer`) may come before the secret. */
  scheme?: boolean;
  /** Why the field takes only a secret, under it. */
  note?: string;
}

/**
 * The secret fields a form shows, given by the page (a form without them shows text boxes). A
 * field takes a secret when its description names a secret reference, as does each value of a
 * map whose description does (request headers); `lib/secret-refs` says which kind.
 */
export const SecretControlContext = React.createContext<((p: SecretControlProps) => React.ReactNode) | null>(null);

/** A value of a map whose values take secrets: the map's label and description, and the value's key. */
const SecretScope = React.createContext<SecretScopeValue | null>(null);

const takesSecret = (s: SchemaObject | undefined) => /\$\{secret/.test(s?.description ?? "");

function scalarText(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
  if (v === null || v === undefined) return "";
  return JSON.stringify(v);
}

interface Ctx {
  root: SchemaRoot;
  errors: FieldErrors;
  overrides: Record<string, FieldOverride>;
  hidden: Set<string>;
  readOnly: Set<string>;
  labels: Record<string, string>;
  placeholders: Record<string, string>;
  disabled: boolean;
  mode: "create" | "edit";
  idPrefix: string;
  form: unknown;
}

const CtxContext = React.createContext<Ctx | null>(null);

export interface SchemaFormProps {
  schema: JSONSchema;
  root?: SchemaRoot;
  value: unknown;
  onChange: (v: unknown) => void;
  errors?: FieldErrors;
  overrides?: Record<string, FieldOverride>;
  /** Field paths not shown. */
  hidden?: string[];
  /** Field paths shown but not editable. */
  readOnly?: string[];
  /** Labels by path, replacing the humanised property name. */
  labels?: Record<string, string>;
  /** Placeholders of text fields by path (e.g. the id a create form takes from the name). */
  placeholders?: Record<string, string>;
  /** Top-level fields first, in this order; the rest follow. */
  order?: string[];
  disabled?: boolean;
  /** `create` hides read-only fields core sets; `edit` shows them. */
  mode?: "create" | "edit";
  idPrefix?: string;
  className?: string;
}

export function SchemaForm({
  schema,
  root,
  value,
  onChange,
  errors = {},
  overrides = {},
  hidden = [],
  readOnly = [],
  labels = {},
  placeholders,
  order,
  disabled = false,
  mode = "edit",
  idPrefix,
  className,
}: SchemaFormProps) {
  const autoId = React.useId();
  const rootDoc = React.useMemo(() => root ?? (typeof schema === "object" ? (schema as SchemaRoot) : {}), [root, schema]);
  const ctx = React.useMemo<Ctx>(
    () => ({
      root: rootDoc,
      errors,
      overrides,
      hidden: new Set(hidden),
      readOnly: new Set(readOnly),
      labels,
      placeholders: placeholders ?? {},
      disabled,
      mode,
      idPrefix: idPrefix ?? `sf${autoId.replace(/:/g, "")}`,
      form: value,
    }),
    [rootDoc, errors, overrides, hidden, readOnly, labels, placeholders, disabled, mode, idPrefix, autoId, value],
  );
  const c = classify(schema, rootDoc);
  return (
    <CtxContext.Provider value={ctx}>
      <div className={cn("space-y-4", className)}>
        {c.kind === "object" ? (
          <ObjectFields c={c} value={value} onChange={onChange} path="" order={order} depth={0} />
        ) : (
          <Field schema={schema} name="" path="" value={value} onChange={onChange} required depth={0} />
        )}
      </div>
    </CtxContext.Provider>
  );
}

function useCtx(): Ctx {
  const c = React.useContext(CtxContext);
  if (!c) throw new Error("SchemaForm field outside a SchemaForm");
  return c;
}

const KIND_RANK: Record<string, number> = {
  string: 1,
  enum: 1,
  integer: 1,
  number: 1,
  boolean: 2,
  array: 3,
  map: 4,
  any: 4,
  union: 5,
  object: 6,
};

function orderKeys(props: Record<string, JSONSchema>, root: SchemaRoot, required: Set<string>, first?: string[]): string[] {
  const keys = Object.keys(props);
  const pinned = ["id", "name", ...(first ?? [])];
  const rank = (k: string) => {
    const i = pinned.indexOf(k);
    if (i >= 0) return -100 + i;
    const c = classify(props[k], root);
    return (KIND_RANK[c.kind] ?? 9) * 2 - (required.has(k) ? 1 : 0);
  };
  return keys.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}

function ObjectFields({
  c,
  value,
  onChange,
  path,
  order,
  depth,
}: {
  c: Classified;
  value: unknown;
  onChange: (v: unknown) => void;
  path: string;
  order?: string[];
  depth: number;
}) {
  const ctx = useCtx();
  const obj = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as Record<string, unknown>;
  const props = c.schema.properties ?? {};
  const required = new Set(c.schema.required ?? []);
  const keys = orderKeys(props, ctx.root, required, order);
  return (
    <div className="grid grid-cols-1 gap-x-4 gap-y-4 md:grid-cols-2">
      {keys.map((k) => {
        const p = joinPath(path, k);
        if (ctx.hidden.has(p)) return null;
        const ps = deref(props[k], ctx.root);
        if (isReadOnly(ps) && ctx.mode === "create") return null;
        const kc = classify(props[k], ctx.root);
        const wide = ["object", "array", "map", "union", "any"].includes(kc.kind) || (kc.kind === "string" && isMultiline(k, kc.schema));
        return (
          <div key={k} className={cn("min-w-0", wide && "md:col-span-2")}>
            <Field
              schema={props[k]}
              name={k}
              path={p}
              value={obj[k]}
              required={required.has(k)}
              depth={depth + 1}
              onChange={(v) => {
                const next = { ...obj };
                if (v === undefined) Reflect.deleteProperty(next, k);
                else next[k] = v;
                onChange(next);
              }}
            />
          </div>
        );
      })}
    </div>
  );
}

/** An array edited as tags (strings or numbers): one input, so its label points at it. */
function isTagArray(c: Classified, root: SchemaRoot): boolean {
  if (c.kind !== "array") return false;
  const k = classify(c.schema.items, root).kind;
  return k === "string" || k === "number" || k === "integer";
}

function isMultiline(name: string, s: SchemaObject): boolean {
  return (
    name === "trust_store" ||
    /\bPEM\b/.test(s.description ?? "") ||
    (s.maxLength !== undefined && s.maxLength > 512) ||
    s.format === "textarea"
  );
}

/** A field's control id: the form's prefix and the field's path. */
const fieldId = (prefix: string, path: string) => `${prefix}-${path.replace(/[^a-zA-Z0-9_-]/g, "_") || "root"}`;

export function Field({
  schema,
  name,
  path,
  value,
  onChange,
  required,
  depth,
  labelOverride,
}: {
  schema: JSONSchema | undefined;
  name: string;
  path: string;
  value: unknown;
  onChange: (v: unknown) => void;
  required: boolean;
  depth: number;
  labelOverride?: string;
}) {
  const ctx = useCtx();
  const c = classify(schema, ctx.root);
  const id = fieldId(ctx.idPrefix, path);
  const ctxLabel = Object.hasOwn(ctx.labels, path) ? ctx.labels[path] : undefined;
  const label = labelOverride ?? ctxLabel ?? (c.schema.title && c.schema.title !== "Config" ? c.schema.title : humanize(name));
  const error = Object.hasOwn(ctx.errors, path) ? ctx.errors[path] : undefined;
  const ro = ctx.readOnly.has(path) || isReadOnly(c.schema);
  const disabled = ctx.disabled || ro;
  const renderDefault = () =>
    ro ? (
      <ReadOnlyValue value={value} />
    ) : (
      <Control c={c} id={id} name={name} label={label} path={path} value={value} onChange={onChange} required={required} disabled={disabled} depth={depth} error={error} />
    );
  const override = Object.hasOwn(ctx.overrides, path) ? ctx.overrides[path] : undefined;
  const control = override
    ? override({ path, name, label, id, c, value, onChange, required, error, disabled, form: ctx.form, renderDefault })
    : renderDefault();
  if (!name) return <>{control}</>;
  const warning = activeWarning(c.schema, value);
  const block = ["object", "array", "map", "union", "any"].includes(c.kind) && !isTagArray(c, ctx.root);
  return (
    <FieldShell
      id={id}
      label={label}
      name={name}
      description={c.schema.description}
      required={required && !c.nullable && c.schema.default === undefined}
      error={error}
      warning={warning}
      inline={c.kind === "boolean" && !override}
      block={override ? !!override.block : block}
    >
      {control}
    </FieldShell>
  );
}

export function FieldShell({
  id,
  label,
  name,
  description,
  required,
  error,
  warning,
  inline,
  block,
  children,
}: {
  id: string;
  label: string;
  name?: string;
  description?: string;
  required?: boolean;
  error?: string;
  warning?: string | null;
  inline?: boolean;
  block?: boolean;
  children: React.ReactNode;
}) {
  const head = (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
      {block ? (
        <span className="text-sm font-medium" id={`${id}-label`}>
          {label}
        </span>
      ) : (
        <label htmlFor={id} className="text-sm font-medium" id={`${id}-label`}>
          {label}
        </label>
      )}
      {required && (
        <span className="text-destructive" aria-hidden>
          *
        </span>
      )}
      {name && name !== label && <code className="font-mono text-caption text-muted-foreground">{name}</code>}
      <InfoTip text={withoutSecretSyntax(description)} label={`About ${label}`} />
    </div>
  );
  return (
    <div className="space-y-1.5" data-field={name}>
      {inline ? (
        <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
          {head}
          {children}
        </div>
      ) : (
        <>
          {head}
          {children}
        </>
      )}
      {warning && (
        <div role="alert" className="flex items-start gap-2 rounded-md border border-warning/60 bg-warning/10 p-2 text-xs">
          <AlertTriangleIcon className="mt-px size-3.5 shrink-0 text-warning" aria-hidden />
          <RichText text={warning} />
        </div>
      )}
      {error && (
        <p id={`${id}-error`} className="text-xs text-destructive" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function ReadOnlyValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <p className="text-sm text-muted-foreground">—</p>;
  if (typeof value === "object") {
    return <pre className="overflow-auto rounded-md bg-muted p-2 font-mono text-xs">{displayValue(value)}</pre>;
  }
  return <p className="font-mono text-sm break-all">{displayValue(value)}</p>;
}

interface ControlProps {
  c: Classified;
  id: string;
  name: string;
  /** The field's label (empty for a nameless field: an array item, a map value). */
  label: string;
  path: string;
  value: unknown;
  onChange: (v: unknown) => void;
  required: boolean;
  disabled: boolean;
  depth: number;
  error?: string;
}

function Control(p: ControlProps) {
  const { c } = p;
  const complex = ["object", "array", "map", "union", "any"].includes(c.kind);
  if (c.nullable && complex) return <NullableControl {...p} />;
  return <BaseControl {...p} />;
}

/**
 * A nullable complex value (a block of settings that may be off, such as a `dns` provider's self
 * test), switched as every on/off setting is: the switch is named by the field's label, says
 * "On: …" or "Off", and shows the block's fields while on. Off is `null`, which a page that
 * inherits values keeps as set here (over a preset's block), with its provenance and Reset.
 */
function NullableControl(p: ControlProps) {
  const ctx = useCtx();
  const isSet = p.value !== null && p.value !== undefined;
  // The block's label names the switch (a nameless value, an array item, says what it is).
  const named = p.name ? { "aria-labelledby": `${p.id}-label` } : { "aria-label": p.label || "Value" };
  return (
    <div className="space-y-2" data-slot="optional-block">
      <span className="flex items-center gap-2 text-body">
        <Switch
          {...named}
          aria-describedby={`${p.id}-state`}
          checked={isSet}
          disabled={p.disabled}
          onCheckedChange={(on) => {
            if (on) {
              const d = defaultValue({ ...p.c.schema, nullable: false, default: undefined }, ctx.root);
              p.onChange(d ?? (p.c.kind === "array" ? [] : {}));
            } else p.onChange(null);
          }}
        />
        <span id={`${p.id}-state`}>{isSet ? "On: with the settings below" : "Off"}</span>
      </span>
      {isSet && <BaseControl {...p} />}
    </div>
  );
}

function BaseControl(p: ControlProps) {
  const { c, id, value, onChange, disabled, error } = p;
  const describedBy = error ? `${id}-error` : undefined;
  switch (c.kind) {
    case "boolean":
      return (
        <Switch
          id={id}
          // An omitted boolean is core's default, so the switch shows that and not "off": a new
          // feed's `enabled` is on unless it is turned off.
          checked={value === undefined ? c.schema.default === true : value === true}
          disabled={disabled}
          onCheckedChange={(v) => onChange(v)}
          aria-describedby={describedBy}
        />
      );
    case "enum":
      return <EnumControl {...p} />;
    case "string":
      return <StringControl {...p} />;
    case "number":
    case "integer":
      return <NumberControl {...p} />;
    case "array":
      return <ArrayControl {...p} />;
    case "object":
      return (
        <div className={cn("rounded-md border p-3", p.depth > 2 && "bg-muted/30")} role="group" aria-labelledby={`${id}-label`}>
          <ObjectFields c={c} value={value} onChange={onChange} path={p.path} depth={p.depth} />
        </div>
      );
    case "map":
      return <MapControl {...p} />;
    case "union":
      return <UnionControl {...p} />;
    default:
      return <JsonControl {...p} />;
  }
}

const NULL_KEY = "__unset__";

function EnumControl({ c, id, value, onChange, disabled, error }: ControlProps) {
  const options = c.options ?? [];
  const idx = options.findIndex((o) => o.value === value);
  const current = idx >= 0 ? String(idx) : c.nullable || value === undefined ? NULL_KEY : "";
  const selected = idx >= 0 ? options[idx] : undefined;
  return (
    <div className="space-y-1">
      <Select
        value={current}
        disabled={disabled}
        onValueChange={(v) => onChange(v === NULL_KEY ? (c.nullable ? null : undefined) : options[Number(v)]?.value)}
      >
        <SelectTrigger id={id} className="w-full" aria-invalid={!!error || undefined}>
          <SelectValue placeholder="Choose…" />
        </SelectTrigger>
        <SelectContent>
          {(c.nullable || value === undefined) && (
            <SelectItem value={NULL_KEY}>
              <span className="text-muted-foreground">{c.nullable ? "Not set (default)" : "Choose…"}</span>
            </SelectItem>
          )}
          {options.map((o, i) => (
            <SelectItem key={i} value={String(i)}>
              <span className="font-mono">{o.label}</span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {selected?.description && (
        <p className="text-xs text-muted-foreground">
          <RichText text={withoutSecretSyntax(selected.description)} />
        </p>
      )}
    </div>
  );
}

type SecretScopeValue = { field: string; description?: string; key: string };

/** How a text field takes a stored secret, if it does: a map's value by its key (a header), another field by its description. */
function secretKindOf(scope: SecretScopeValue | null, s: SchemaObject): SecretKind | null {
  if (scope) return headerSecretKind(scope.key, scope.description);
  return takesSecret(s) ? fieldSecretKind(s.description) : null;
}

/** Why a header's value is always a stored secret: it carries a credential, or the module sends no other header in clear. */
function headerNote(scope: SecretScopeValue | null, kind: SecretKind): string | undefined {
  if (!scope || kind !== "secret") return undefined;
  const key = displayValue(scope.key);
  if ((CREDENTIAL_HEADERS as readonly string[]).includes(scope.key.trim().toLowerCase())) return `${key} carries a credential, so its value is always a stored secret.`;
  return `This module sends ${key} only with a stored secret as its value.`;
}

/** A text field's placeholder: the page's, "Not set" for a nullable one without a default, its first example, or a duration's form. */
function placeholderOf(c: Classified, given: string | undefined): string | undefined {
  const s = c.schema;
  if (given !== undefined) return given;
  if (c.nullable && s.default === undefined) return "Not set";
  if (s.examples?.[0] !== undefined) return scalarText(s.examples[0]);
  return s.__ref === "#/components/schemas/Duration" ? "e.g. 30s, 5m, 24h, 7d" : undefined;
}

/** What an emptied text field stores: null where null is allowed, nothing where it was not given, else the empty text. */
function emptied(c: Classified, value: unknown): string | null | undefined {
  if (c.nullable) return null;
  return value === undefined || value === null ? undefined : "";
}

function StringControl({ c, id, name, label, path, value, onChange, required, disabled, error }: ControlProps) {
  const s = c.schema;
  const { placeholders } = useCtx();
  const given = Object.hasOwn(placeholders, path) ? placeholders[path] : undefined;
  const secretControl = React.useContext(SecretControlContext);
  const mapValue = React.useContext(SecretScope);
  const str = scalarText(value);
  const set = (v: string) => onChange(v === "" ? emptied(c, value) : v);
  const placeholder = placeholderOf(c, given);
  const kind = secretKindOf(mapValue, s);
  if (secretControl && kind) {
    const scoped = mapValue ? `${mapValue.field}: ${displayValue(mapValue.key)}` : humanize(name);
    return secretControl({
      id,
      label: label || scoped,
      value: str,
      onChange: (v) => set(v ?? ""),
      kind,
      optional: c.nullable || (!required && s.default === undefined),
      disabled,
      invalid: !!error,
      describedBy: error ? `${id}-error` : undefined,
      placeholder,
      maxLength: s.maxLength,
      note: headerNote(mapValue, kind),
      scheme: kind === "secret" && !!mapValue && (SCHEME_HEADERS as readonly string[]).includes(mapValue.key.trim().toLowerCase()),
    });
  }
  if (isMultiline(name, s)) {
    return (
      <Textarea
        id={id}
        value={str}
        disabled={disabled}
        placeholder={placeholder}
        rows={5}
        className="font-mono text-xs"
        aria-invalid={!!error || undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(e) => set(e.target.value)}
      />
    );
  }
  const input = (
    <Input
      id={id}
      value={str}
      disabled={disabled}
      placeholder={placeholder}
      maxLength={s.maxLength}
      aria-invalid={!!error || undefined}
      aria-describedby={error ? `${id}-error` : undefined}
      spellCheck={false}
      autoComplete="off"
      type={/password|secret/i.test(name) && !kind ? "password" : "text"}
      onChange={(e) => set(e.target.value)}
    />
  );
  return input;
}

function NumberControl({ c, id, value, onChange, disabled, error }: ControlProps) {
  const [draft, setDraft] = React.useState<string>(scalarText(value));
  const last = React.useRef(value);
  React.useEffect(() => {
    if (value !== last.current) {
      last.current = value;
      setDraft(scalarText(value));
    }
  }, [value]);
  const s = c.schema;
  return (
    <Input
      id={id}
      inputMode={c.kind === "integer" ? "numeric" : "decimal"}
      value={draft}
      disabled={disabled}
      // An omitted field gets the schema's default from core, even when null is allowed;
      // only an explicit null is "Not set".
      placeholder={value !== null && s.default != null ? scalarText(s.default) : c.nullable ? "Not set" : undefined}
      aria-invalid={!!error || undefined}
      aria-describedby={error ? `${id}-error` : undefined}
      onChange={(e) => {
        const t = e.target.value;
        setDraft(t);
        let next: unknown;
        if (t.trim() === "") next = c.nullable ? null : undefined;
        else {
          const n = Number(t);
          next = Number.isNaN(n) ? t : n;
        }
        last.current = next;
        onChange(next);
      }}
    />
  );
}

function ArrayControl(p: ControlProps) {
  const ctx = useCtx();
  const { c, id, value, onChange, disabled, error } = p;
  const items: unknown[] = Array.isArray(value) ? (value as unknown[]) : [];
  const ic = classify(c.schema.items, ctx.root);
  if (ic.kind === "enum" && ic.options) {
    return (
      <div className="flex flex-wrap gap-3 rounded-md border p-2" role="group" aria-labelledby={`${id}-label`}>
        {ic.options.map((o, i) => {
          const checked = items.includes(o.value);
          return (
            <label key={i} className="flex items-center gap-1.5 text-sm">
              <Checkbox
                checked={checked}
                disabled={disabled}
                onCheckedChange={(on) => onChange(on ? [...items, o.value] : items.filter((x) => x !== o.value))}
              />
              <span className="font-mono text-xs">{o.label}</span>
            </label>
          );
        })}
      </div>
    );
  }
  if (ic.kind === "string" || ic.kind === "number" || ic.kind === "integer") {
    return (
      <TagInput
        id={id}
        value={items.map((x) => scalarText(x))}
        disabled={disabled}
        invalid={!!error}
        aria-describedby={error ? `${id}-error` : undefined}
        placeholder="Type and press Enter"
        onChange={(v) => onChange(ic.kind === "string" ? v : v.map((x) => Number(x)).filter((n) => !Number.isNaN(n)))}
      />
    );
  }
  return (
    <ObjectArrayItems
      c={c}
      id={id}
      path={p.path}
      items={items}
      onChange={onChange}
      disabled={disabled}
      depth={p.depth + 1}
      root={ctx.root}
    />
  );
}

export interface ObjectArrayItemsProps {
  /** The array field; `c.schema.items` describes each item. */
  c: Classified;
  id: string;
  path: string;
  items: unknown[];
  onChange: (v: unknown[]) => void;
  disabled: boolean;
  /** The depth each item's fields render at. */
  depth: number;
  root: SchemaRoot;
  emptyText?: string;
  addLabel?: string;
  /** The heading of an item's card; "#n" when not given. */
  heading?: (item: unknown, i: number) => React.ReactNode;
  removeLabel?: (i: number) => string;
}

/**
 * A reorderable list of object items, each in its own card with move and remove buttons.
 * Rows are keyed by index, which matches their field paths, so after a move the focus is put
 * back on the moved row's button by hand: React would otherwise leave it on the row's old place.
 */
export function ObjectArrayItems({
  c,
  id,
  path,
  items,
  onChange,
  disabled,
  depth,
  root,
  emptyText = "None.",
  addLabel = "Add",
  heading = (_item, i) => <span className="tabular-nums">#{i + 1}</span>,
  removeLabel = (i) => `Remove item ${i + 1}`,
}: ObjectArrayItemsProps) {
  const focusAfterMove = React.useRef<string | null>(null);
  React.useEffect(() => {
    const target = focusAfterMove.current;
    if (target === null) return;
    focusAfterMove.current = null;
    document.getElementById(target)?.focus();
  });
  const move = (i: number, d: number) => {
    const next = [...items];
    const [x] = next.splice(i, 1);
    const to = i + d;
    next.splice(to, 0, x);
    // Keep the same button focused on the moved row, or its other move button once it reaches an end.
    const up = d < 0 ? to > 0 : to === next.length - 1;
    focusAfterMove.current = `${id}-${up ? "up" : "down"}-${to}`;
    onChange(next);
  };
  return (
    // The group carries the field's id: a field label pointing here names the list without
    // activating any of its buttons.
    <div id={id} className="space-y-2" role="group" aria-labelledby={`${id}-label`}>
      {items.length === 0 && <p className="text-xs text-muted-foreground">{emptyText}</p>}
      {items.map((item, i) => (
        <div key={i} className="rounded-md border p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-muted-foreground">{heading(item, i)}</span>
            {!disabled && (
              <div className="flex gap-1">
                <Button id={`${id}-up-${i}`} variant="ghost" size="icon-sm" aria-label="Move up" disabled={i === 0} onClick={() => move(i, -1)}>
                  <ArrowUpIcon />
                </Button>
                <Button id={`${id}-down-${i}`} variant="ghost" size="icon-sm" aria-label="Move down" disabled={i === items.length - 1} onClick={() => move(i, 1)}>
                  <ArrowDownIcon />
                </Button>
                <Button variant="ghost" size="icon-sm" aria-label={removeLabel(i)} onClick={() => onChange(items.filter((_, j) => j !== i))}>
                  <Trash2Icon />
                </Button>
              </div>
            )}
          </div>
          <Field
            schema={c.schema.items}
            name=""
            path={joinPath(path, i)}
            value={item}
            required
            depth={depth}
            onChange={(v) => onChange(items.map((x, j) => (j === i ? v : x)))}
          />
        </div>
      ))}
      {!disabled && (
        <Button
          aria-labelledby={`${id}-add`}
          variant="outline"
          size="sm"
          onClick={() => onChange([...items, defaultValue(c.schema.items, root) ?? {}])}
          disabled={c.schema.maxItems !== undefined && items.length >= c.schema.maxItems}
        >
          <PlusIcon aria-hidden />
          <span id={`${id}-add`}>{addLabel}</span>
        </Button>
      )}
    </div>
  );
}

/** A map value's scope for a stored secret (its field, the field's description and its key), or none: the same object while they stay the same. */
function MapValueScope({ on, field, description, valueKey, children }: { on: boolean; field: string; description?: string; valueKey: string; children: React.ReactNode }) {
  const scope = React.useMemo(() => (on ? { field, description, key: valueKey } : null), [on, field, description, valueKey]);
  return <SecretScope.Provider value={scope}>{children}</SecretScope.Provider>;
}

function MapControl(p: ControlProps) {
  const ctx = useCtx();
  const { c, id, value, onChange, disabled } = p;
  const obj = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as Record<string, unknown>;
  const entries = Object.entries(obj);
  const vs: JSONSchema | undefined = c.schema.additionalProperties === true ? {} : c.schema.additionalProperties;
  const [newKey, setNewKey] = React.useState("");
  // A key typed but not added is a draft (components/common/drafts.tsx).
  useDraft(newKey.trim() !== "");
  // Request headers: each a name and a value that takes a stored secret (`lib/secret-refs`).
  const secretValues = takesSecret(c.schema);
  return (
    <div className="space-y-2 rounded-md border p-3" role="group" aria-labelledby={`${id}-label`}>
      {entries.length === 0 && <p className="text-xs text-muted-foreground">None.</p>}
      {secretValues && entries.length > 0 && (
        <div aria-hidden className="grid grid-cols-[minmax(6rem,12rem)_1fr_auto] gap-2 text-caption text-muted-foreground" data-slot="map-heads">
          <span>Name</span>
          <span>Value</span>
          <span className="w-8" />
        </div>
      )}
      {entries.map(([k, v]) => {
        const path = joinPath(p.path, k);
        const vid = fieldId(ctx.idPrefix, path);
        return (
          <div key={k} className="grid grid-cols-[minmax(6rem,12rem)_1fr_auto] items-start gap-2">
            {/* The value's label: its key, named with its field for assistive technology (a value that is a group takes it by id). */}
            <label htmlFor={vid} id={`${vid}-label`} className="truncate pt-2" title={k}>
              <span className="sr-only">{p.label ? `${p.label}: ${displayValue(k)}` : displayValue(k)}</span>
              <code className="font-mono text-xs" aria-hidden>
                {displayValue(k)}
              </code>
            </label>
            <MapValueScope on={secretValues} field={p.label} description={c.schema.description} valueKey={k}>
              <Field schema={vs} name="" path={path} value={v} required depth={p.depth + 1} onChange={(nv) => onChange({ ...obj, [k]: nv })} />
            </MapValueScope>
            {!disabled && (
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Remove ${k}`}
                onClick={() => {
                  const next = { ...obj };
                  Reflect.deleteProperty(next, k);
                  onChange(next);
                }}
              >
                <Trash2Icon />
              </Button>
            )}
          </div>
        );
      })}
      {!disabled && (
        <div className="flex gap-2">
          <Input
            value={newKey}
            placeholder={secretValues ? "New header" : "New key"}
            aria-label={secretValues ? "New header" : "New key"}
            className="max-w-xs"
            onChange={(e) => setNewKey(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.preventDefault();
            }}
          />
          <Button
            variant="outline"
            size="sm"
            disabled={!newKey.trim() || Object.hasOwn(obj, newKey.trim())}
            onClick={() => {
              onChange({ ...obj, [newKey.trim()]: defaultValue(vs, ctx.root) ?? "" });
              setNewKey("");
            }}
          >
            <PlusIcon /> Add
          </Button>
        </div>
      )}
    </div>
  );
}

function UnionControl(p: ControlProps) {
  const ctx = useCtx();
  const { c, id, value, onChange, disabled } = p;
  const variants = c.variants ?? [];
  const current = matchVariant(c, value);
  const v = current >= 0 ? variants[current] : undefined;
  const choose = (i: number) => {
    const target = variants[i];
    if (!target) return;
    let next = defaultValue(target, ctx.root);
    if (c.tag) {
      // Keep fields both variants share.
      const base = (next && typeof next === "object" ? next : {}) as Record<string, unknown>;
      const old = (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
      for (const k of Object.keys(target.properties ?? {})) {
        if (k !== c.tag && old[k] !== undefined) base[k] = old[k];
      }
      base[c.tag] = tagValue(target, c.tag);
      next = base;
    } else if (target.const !== undefined) {
      next = target.const;
    }
    onChange(next);
  };
  const isScalarVariant = v && (v.const !== undefined || v.enum !== undefined || v.type === "string");
  return (
    <div className="space-y-3 rounded-md border p-3">
      <Select value={current >= 0 ? String(current) : ""} disabled={disabled} onValueChange={(x) => choose(Number(x))}>
        <SelectTrigger id={id} className="w-full sm:w-auto" aria-label={`${p.name || "Value"}: kind`}>
          <SelectValue placeholder="Choose…" />
        </SelectTrigger>
        <SelectContent>
          {variants.map((vv, i) => (
            <SelectItem key={i} value={String(i)}>
              {c.tag ? scalarText(tagValue(vv, c.tag)) : variantLabel(vv, i)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {v?.description && (
        <p className="text-xs text-muted-foreground">
          <RichText text={withoutSecretSyntax(v.description)} />
        </p>
      )}
      {v && !isScalarVariant && (
        <Field
          schema={c.tag ? { ...v, properties: Object.fromEntries(Object.entries(v.properties ?? {}).filter(([k]) => k !== c.tag)) } : v}
          name=""
          path={p.path}
          value={value}
          required
          depth={p.depth + 1}
          onChange={(nv) =>
            onChange(c.tag && nv && typeof nv === "object" ? { ...nv, [c.tag]: tagValue(v, c.tag) } : nv)
          }
        />
      )}
    </div>
  );
}

/**
 * Free-form JSON (a schema without a type): edited as text, applied when it parses. Text that
 * doesn't parse leaves the value as it was and makes the control invalid, so its form isn't
 * submitted (the browser's constraint validation) while the text on screen isn't what would be saved;
 * it is a draft meanwhile (components/common/drafts.tsx). The text follows the value when the value
 * changes, not when it is only copied (a merge keeping the form's changes).
 */
function JsonControl({ id, value, onChange, disabled }: ControlProps) {
  const [text, setText] = React.useState(() => (value === undefined ? "" : JSON.stringify(value, null, 2)));
  const [bad, setBad] = React.useState<string | null>(null);
  useDraft(bad !== null);
  const last = React.useRef(value);
  const area = React.useRef<HTMLTextAreaElement>(null);
  React.useEffect(() => {
    area.current?.setCustomValidity(bad ? `Not valid JSON: ${bad}` : "");
  }, [bad]);
  React.useEffect(() => {
    if ((value === undefined) !== (last.current === undefined) || !deepEqual(value, last.current)) {
      last.current = value;
      setText(value === undefined ? "" : JSON.stringify(value, null, 2));
      setBad(null);
    }
  }, [value]);
  return (
    <div className="space-y-1">
      <Textarea
        ref={area}
        id={id}
        value={text}
        disabled={disabled}
        rows={Math.min(14, Math.max(3, text.split("\n").length))}
        className="font-mono text-xs"
        spellCheck={false}
        aria-invalid={!!bad || undefined}
        onChange={(e) => {
          setText(e.target.value);
          if (e.target.value.trim() === "") {
            setBad(null);
            last.current = undefined;
            onChange(undefined);
            return;
          }
          try {
            const v = JSON.parse(e.target.value) as unknown;
            setBad(null);
            last.current = v;
            onChange(v);
          } catch (err) {
            setBad(err instanceof Error ? err.message : "Not valid JSON");
          }
        }}
      />
      <p className={cn("text-xs", bad ? "text-destructive" : "text-muted-foreground")}>{bad ? `Not valid JSON: ${bad}` : "JSON"}</p>
    </div>
  );
}
