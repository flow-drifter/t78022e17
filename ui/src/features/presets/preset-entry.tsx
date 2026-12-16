// One entry of the preset picker (features/presets/preset-picker.tsx), the same for every kind of
// preset, and the parts entries share. Feed presets add their install to it
// (features/feed-providers/preset-installs.tsx).
import * as React from "react";
import { ChevronDownIcon } from "lucide-react";
import { Mono } from "@/components/patterns/text";
import { deref, type SchemaObject, type SchemaRoot } from "@/lib/schema";
import { cn } from "@/lib/utils";
import { isPlain } from "@/features/lists/inherit";
import { presetAnchor, type PresetKind } from "./search";

/** The preset the address opens the picker on: its entry is brought into view with its details open. */
export const Target = React.createContext<string | undefined>(undefined);

/**
 * One preset's entry, at its anchor: its name, what it is, what uses it, `action` (Use, Install) and,
 * behind Details, `details`. They are drawn once opened: what a preset sets is asked of core.
 */
export function PresetEntry({ kind, id, title, module, description, badges, usedBy, action, details, children }: { kind: PresetKind; id: string; title: string; module?: string; description: React.ReactNode; badges?: React.ReactNode; usedBy: React.ReactNode; action: React.ReactNode; details: () => React.ReactNode; children?: React.ReactNode }) {
  const anchor = presetAnchor(kind, id, module);
  const wanted = React.useContext(Target) === anchor;
  const [open, setOpen] = React.useState(wanted);
  const at = React.useRef<HTMLLIElement>(null);
  const [was, setWas] = React.useState(wanted);
  if (was !== wanted) {
    setWas(wanted);
    if (wanted) setOpen(true);
  }
  React.useEffect(() => {
    if (wanted) at.current?.scrollIntoView({ block: "start" });
  }, [wanted]);
  const panel = `${anchor}-details`;
  return (
    <li ref={at} id={anchor} className={cn("-mx-3 scroll-mt-4 space-y-2 px-3 py-4", wanted && "rounded-md ring-2 ring-primary ring-inset")}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1">
          <h4 className="flex flex-wrap items-center gap-2 text-body font-medium">
            {title} <span className="font-mono text-small font-normal text-muted-foreground">{id}</span>
            {badges}
          </h4>
          <div className="text-small text-muted-foreground">{description}</div>
        </div>
        {action}
      </div>
      {children}
      <div className="flex flex-wrap items-baseline gap-x-1.5 text-small">
        <span className="text-muted-foreground">Used by:</span> {usedBy}
      </div>
      <button type="button" aria-expanded={open} aria-controls={panel} aria-label={`Details of the preset ${title}`} onClick={() => setOpen(!open)} className="inline-flex items-center gap-1 rounded-sm text-small underline-offset-2 hover:underline">
        <ChevronDownIcon className={cn("size-3.5 transition-transform", open && "rotate-180")} aria-hidden /> Details
      </button>
      {open && <div id={panel}>{details()}</div>}
    </li>
  );
}

export const Entries = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <ul aria-label={label} className="divide-y">
    {children}
  </ul>
);

/** A parameter's values in words. */
const VALUE_WORDS: Record<string, string> = { dot: "DNS over TLS", doh: "DNS over HTTPS", v4a: "first IPv4 address", v4b: "second IPv4 address", v6a: "first IPv6 address", v6b: "second IPv6 address" };

/** A preset's parameters from its schema: name, what it takes, its default, and whether it must be given. */
export function Params({ schema }: { schema: unknown }) {
  const root = (isPlain(schema) ? schema : {}) as SchemaRoot;
  const obj = root as SchemaObject;
  const required = new Set(obj.required ?? []);
  const props = Object.entries(obj.properties ?? {});
  if (props.length === 0) return <p className="text-small text-muted-foreground">No parameters.</p>;
  return (
    <ul className="space-y-1 text-small" data-slot="preset-params-list">
      {props.map(([key, p]) => {
        const s = deref(p, root);
        const choices = [...(s.enum ?? []), ...(s.oneOf ?? []).map((v) => deref(v, root).const)].filter((x): x is string => typeof x === "string");
        return (
          <li key={key}>
            <Mono>{key}</Mono> {required.has(key) ? <span className="font-medium">(required)</span> : null}
            {choices.length > 0 ? <span className="text-muted-foreground"> · one of {choices.map((c) => `${c} (${VALUE_WORDS[c] ?? c})`).join(", ")}</span> : null}
            {typeof s.default === "string" || typeof s.default === "number" || typeof s.default === "boolean" ? <span className="text-muted-foreground"> · default {String(s.default)}</span> : null}
            {s.description && choices.length === 0 ? <span className="block text-muted-foreground">{s.description.replace(/`/g, "")}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}

/** What names a preset, as links; a state when nothing does. */
export function UsedBy({ items, known }: { items: { key: string; node: React.ReactNode }[]; known: boolean }) {
  if (!known) return <p className="text-small text-muted-foreground">Not known yet.</p>;
  if (items.length === 0) return <p className="text-small text-muted-foreground" data-slot="used-by-none">Nothing names it.</p>;
  return (
    <ul className="flex flex-wrap gap-x-3 gap-y-1 text-small" data-slot="used-by">
      {items.map((i) => (
        <li key={i.key}>{i.node}</li>
      ))}
    </ul>
  );
}
