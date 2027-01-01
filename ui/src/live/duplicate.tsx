import { useState, type ReactNode } from "react";
import { Copy } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ResolvedView } from "@/api/types";
import { generateEntityId } from "@/lib/ids";
import { isPlainObject } from "@/lib/merge";
import { escapeControl } from "@/lib/text";
import { Note } from "../../console/primitives";
import { asRecord } from "./helpers";
import { InspectorShell } from "./inspector-shell";

/** What the form for a copy starts from: `read` as it was when the form opened, or undefined while nothing can be read. */
export function useCopySeed<T extends object>(open: boolean, read: (() => T) | undefined): T | undefined {
  const [seed, setSeed] = useState<T>();
  if (!open && seed) setSeed(undefined);
  if (open && !seed && read) setSeed(read());
  return open ? seed : undefined;
}

/** The settings a copy is made from, or why it can't be. Neither while they are read: a copy would miss the last save. */
export function copySource(query: Readonly<{ data: ResolvedView | undefined; error: unknown; isFetching: boolean }>): {
  view?: ResolvedView;
  problem?: string;
} {
  if (query.isFetching) return {};
  if (query.error) return { problem: errorMessage(query.error) };
  if (query.data && !isPlainObject(query.data.stored)) return { problem: "Core could not read what is set here." };
  return { view: query.data };
}

/** The same for a kind whose list has all that is set: the records, or why none can be copied. */
export function copyableList<T>(query: Readonly<{ data: readonly T[] | undefined; error: unknown; isFetching: boolean }>): {
  data?: readonly T[];
  problem?: string;
} {
  if (query.isFetching) return {};
  return query.error ? { problem: errorMessage(query.error) } : { data: query.data };
}

/** The row above Delete that opens the form for a copy. */
export function DuplicateSection({
  noun,
  dirty,
  problem,
  onDuplicate,
}: Readonly<{
  noun: string;
  dirty: boolean;
  /** Why the settings can't be copied. */
  problem?: string;
  onDuplicate: () => void;
}>) {
  if (problem) {
    return (
      <Note severity="warning" title={`This ${noun} can’t be duplicated now`}>
        <p>{problem}</p>
      </Note>
    );
  }
  return (
    <div className="delete-row">
      <button
        type="button"
        className="action text-link"
        disabled={dirty}
        title={
          dirty
            ? "Apply or cancel changes before duplicating"
            : `Copy this ${noun}'s settings into a new ${noun} with a fresh ID`
        }
        onClick={onDuplicate}
      >
        <Copy size={15} /> Duplicate {noun}
      </button>
    </div>
  );
}

/** Holds the form for a copy, in the inspector of the original. It takes what `CreatePanel` takes. */
export function CopyPanel({
  title,
  onClose,
  children,
}: Readonly<{ title: string; onClose: () => void; children: (close: () => void) => ReactNode }>) {
  return (
    <InspectorShell title={title} dismiss={onClose}>
      <div className="tab-body">{children(onClose)}</div>
    </InspectorShell>
  );
}

type Named = Readonly<{ id?: string; name?: string }>;
const folded = (name: string) => name.trim().toLowerCase();

/** A name for a copy that no other record has: "Quad9 copy", then "Quad9 copy 2". */
export function copyName(source: Named, records: readonly Named[]): string {
  const taken = new Set(records.map((r) => folded(r.name ?? "")));
  const base = (source.name || source.id || "").replace(/ copy(?: \d+)?$/, "");
  for (let n = 1; ; n += 1) {
    const suffix = n === 1 ? " copy" : ` copy ${n}`;
    // A feed provider's name has room for 100 characters.
    const name = base.slice(0, 100 - suffix.length).trimEnd() + suffix;
    if (!taken.has(folded(name))) return name;
  }
}

/** Why a copy can't have this name, if so. */
export function copyNameProblem(noun: string, name: string, records: readonly Named[]): string | undefined {
  if (!name.trim()) return `Enter a name for the ${noun}.`;
  return records.some((r) => folded(r.name ?? "") === folded(name)) ? `Another ${noun} has this name.` : undefined;
}

/** `id`, or the next one like it that no other record has. */
export function freeId(id: string, records: readonly Named[]): string {
  const taken = new Set(records.map((r) => r.id));
  let free = id;
  let n = 1;
  while (taken.has(free)) {
    n += 1;
    free = `${id.slice(0, 44)}-${n}`.replace(/-{2,}/, "-");
  }
  return free;
}

/** What Core shows in place of a credential that an old release stored in clear. It refuses a save with it. */
const PLACEHOLDER = "<redacted>";

/** `value` with each setting that holds a placeholder left empty, and the paths of those. */
function withoutPlaceholders(value: unknown, path: readonly string[] = []): { value: unknown; missing: string[][] } {
  if (typeof value === "string" && value.includes(PLACEHOLDER)) return { value: "", missing: [[...path]] };
  if (Array.isArray(value)) {
    const items = value.map((item, i) => withoutPlaceholders(item, [...path, String(i)]));
    return { value: items.map((item) => item.value), missing: items.flatMap((item) => item.missing) };
  }
  if (!isPlainObject(value)) return { value, missing: [] };
  const fields = Object.entries(value).map(([key, field]) => [key, withoutPlaceholders(field, [...path, key])] as const);
  return {
    value: Object.fromEntries(fields.map(([key, field]) => [key, field.value])),
    missing: fields.flatMap(([, field]) => field.missing),
  };
}

export interface ProviderCopy<T> {
  provider: T & { id: string; name: string };
  resolved: ResolvedView;
  /** The paths of the secrets that only the original has. */
  missing: string[][];
}

/**
 * A provider and its settings as they are read, as those of a new one: what the original sets, the copy sets, and
 * what it inherits, the copy inherits. `own` is what the copy has of its own.
 */
export function providerCopy<T extends Named>(source: T, view: ResolvedView, records: readonly Named[], own: Partial<T> = {}): ProviderCopy<T> {
  const mine = { ...own, id: generateEntityId(), name: copyName(source, records) };
  const { value: stored, missing } = withoutPlaceholders(view.stored);
  const effective = { ...asRecord(withoutPlaceholders(view.effective).value), ...mine };
  return {
    provider: { ...source, ...effective },
    resolved: { ...view, revision: null, stored: { ...asRecord(stored), ...mine }, effective },
    missing,
  };
}

const secretName = (path: readonly string[]) => escapeControl(path.filter((key) => key !== "config").join(" › "));

/** Asks for the secrets that the copy can't take over. */
export function MissingSecretsNote({ missing }: Readonly<{ missing: readonly string[][] }>) {
  if (missing.length === 0) return null;
  return (
    <Note severity="warning" title="Enter these values again">
      <p>
        Core keeps them hidden, so the copy doesn’t have them: {missing.map(secretName).join(", ")}.
      </p>
    </Note>
  );
}

/** Which of the `missing` secrets `body` still leaves empty, if any. One that was removed isn't needed. */
export function missingSecretProblem(body: unknown, missing: readonly string[][]): string | undefined {
  const empty = missing.filter((path) => path.reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], body) === "");
  return empty.length > 0 ? `Enter a value for ${empty.map(secretName).join(", ")}.` : undefined;
}
