import * as React from "react";
import { LockIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PROVENANCE } from "@/lib/terms";
import { cn } from "@/lib/utils";
import { Details } from "./page";
import { Field, FieldRows, ROW, STACKED, type ControlProps } from "./field";

/** Where an effective value comes from (terminology §4 "Setting provenance"). */
export type Provenance =
  | { source: "override"; /** The value it would inherit, in words. */ inherited?: string; /** The preset that gives it; none: Picket's default. */ preset?: string }
  | { source: "preset"; preset: string; /** The preset's id, shown beside its title. */ id?: string }
  | { source: "default" }
  | { source: "managed"; reason: string };

/** The words for a value an object keeps a copy of: nothing is inherited. */
const COPIED: Partial<Record<Provenance["source"], string>> = { override: "Changed", default: "Default" };

/**
 * The source of a value in words: Overridden, Inherited from its preset (with
 * the preset's id where it is known), Picket default, Managed by Picket. Never "Not set".
 * `copied` is a value of an object that stores its defaults as a copy (a listener, a bundle's sizing):
 * Changed or Default, since it does not follow a later release's default.
 */
export function ProvenanceTag({ provenance, copied, className }: { provenance: Provenance; copied?: boolean; className?: string }) {
  let words: React.ReactNode = (copied && COPIED[provenance.source]) || (PROVENANCE[provenance.source]?.label ?? provenance.source);
  if (provenance.source === "preset") {
    const { preset, id } = provenance;
    words = (
      <>
        {words} preset {preset}
        {id && id !== preset && <span className="font-mono"> ({id})</span>}
      </>
    );
  }
  return (
    <span data-provenance={provenance.source} className={cn("text-caption text-muted-foreground", provenance.source === "override" && "font-semibold text-foreground", className)}>
      {provenance.source === "managed" && <LockIcon className="mr-1 inline size-3 align-[-2px]" aria-hidden />}
      {words}
    </span>
  );
}

/** Where the value an override replaced comes from, in words. */
const from = (p: Extract<Provenance, { source: "override" }>) => (p.preset ? `from preset ${p.preset}` : "Picket default");

/**
 * Under an overridden setting: **Inherit**, which takes the override out, and the value that comes
 * back with where it is from ("Answer anyway, Picket default"). `copied`: it writes the default over
 * the copy the object keeps.
 */
export function InheritAction({ label, provenance, onReset, copied }: { label: string; provenance?: Provenance; onReset?: () => void; copied?: boolean }) {
  if (provenance?.source !== "override" || !onReset) return null;
  const { inherited } = provenance;
  const back = copied || inherited === undefined ? inherited : `${inherited}, ${from(provenance)}`;
  const name = `${copied ? "Use the default for" : "Inherit"} ${label}`;
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
      <Button type="button" variant="outline" size="sm" className="h-7 px-2.5 text-caption" onClick={onReset} aria-label={back === undefined ? name : `${name}: ${back}`}>
        {copied ? "Use the default" : "Inherit"}
      </Button>
      {back !== undefined && <span className="min-w-0 wrap-anywhere text-caption text-muted-foreground">{back}</span>}
    </span>
  );
}

/** Where a live setting's value comes from (#12), as `data-live`. */
export function liveState(live: boolean | undefined, provenance: Provenance | undefined): "inherited" | "override" | undefined {
  if (!live || !provenance || provenance.source === "managed") return undefined;
  return provenance.source === "override" ? "override" : "inherited";
}

/** An inherited value reads muted in its control; an override is marked by its row (`patterns/field.tsx`). */
export const inheritedClass = "[&_[role=combobox]]:text-muted-foreground [&_input]:text-muted-foreground [&_textarea]:text-muted-foreground";

/**
 * A block of controls that is one setting (a module's setting drawn from its schema, with its own
 * label and help): its source and Inherit under it, and the mark of an override. `inside` names the
 * parts of it that are overridden, when not the whole is.
 */
export function SettingBlock({ label, path, provenance, onReset, inside = [], without, children }: { label: string; path: string; provenance: Provenance; onReset?: () => void; inside?: string[]; /** What applies once the override is out, when no inherited value is known. */ without?: string; children: React.ReactNode }) {
  const rows = React.useContext(FieldRows);
  const state = liveState(true, provenance);
  const override = provenance.source === "override";
  return (
    <div data-live={state} data-path={path} className={cn("space-y-1.5", rows ? "relative border-t pt-4 first:border-t-0 first:pt-0" : STACKED.row, override && (rows ? ROW : STACKED).mark, state === "inherited" && inheritedClass)}>
      {/* The block's own controls keep the stacked layout: they are parts of one setting. */}
      <FieldRows value={false}>{children}</FieldRows>
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1" data-slot="origin" data-path={path}>
        <ProvenanceTag provenance={provenance} />
        {override && inside.length > 0 && <span className="text-caption text-muted-foreground">({inside.join(", ")})</span>}
        <InheritAction label={label} provenance={provenance} onReset={onReset} />
        {override && onReset && provenance.inherited === undefined && without && <span className="text-caption text-muted-foreground">{without}</span>}
      </div>
    </div>
  );
}

/**
 * One setting (DESIGN §6.3): its name with the value's source under it, what it does, the value in
 * effect, and Inherit when it is overridden. A managed setting shows its value read-only with the
 * reason, rather than a control whose edits core would refuse. The control gets its id, help and
 * error through `children(control)` (patterns/field.tsx).
 *
 * Every inheritable value stays editable: an inherited one shows muted, and typing overrides it.
 */
export function SettingField({
  label,
  help,
  id,
  provenance,
  onReset,
  error,
  children,
  effective,
  details,
  className,
  required,
  copied,
}: {
  label: string;
  /** One or two sentences: what the setting does and where it applies. Always visible, not a tooltip. */
  help?: React.ReactNode;
  id?: string;
  provenance?: Provenance;
  /** Takes the override out so the inherited value applies. Offered only for an overridden value. */
  onReset?: () => void;
  error?: string | null;
  /** The control, given the props to spread on it. Left out for a managed setting: `effective` is shown instead. */
  children?: (control: ControlProps) => React.ReactNode;
  /** The value in effect, in words, when the control alone does not show it (or there is none). */
  effective?: React.ReactNode;
  /** What else the value in effect means, under Details. */
  details?: readonly React.ReactNode[];
  className?: string;
  required?: boolean;
  /** The object stores its defaults as a copy: the value does not follow a later default. */
  copied?: boolean;
}) {
  const managed = provenance?.source === "managed";
  const state = liveState(!copied, provenance);
  return (
    <Field
      label={label}
      help={help}
      id={id}
      error={managed ? null : error}
      required={required}
      live={state}
      className={cn(state === "inherited" && inheritedClass, className)}
      source={provenance && <ProvenanceTag provenance={provenance} copied={copied} />}
      after={
        <>
          {!managed && effective && <p className="text-small text-muted-foreground">{effective}</p>}
          {details && <Details items={details} />}
          {!managed && <InheritAction label={label} provenance={provenance} onReset={onReset} copied={copied} />}
        </>
      }
    >
      {(control) =>
        managed ? (
          // Read-only, and still the thing the label names (a label's `for` names only form controls,
          // so the group points back at it): focusable so its reason can be read.
          <div {...control} aria-labelledby={`${control.id}-label`} tabIndex={0} role="group" className="rounded-md border border-dashed bg-muted/50 px-3 py-2 text-body">
            <div>{effective ?? "—"}</div>
            <div className="mt-0.5 text-caption text-muted-foreground">{provenance.reason}</div>
          </div>
        ) : (
          children?.(control)
        )
      }
    </Field>
  );
}
