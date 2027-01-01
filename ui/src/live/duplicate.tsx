import { useState, type ReactNode } from "react";
import { Copy } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ResolvedView } from "@/api/types";
import { isPlainObject } from "@/lib/merge";
import { Note } from "../../console/primitives";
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
