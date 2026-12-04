import * as React from "react";
import { LockIcon, RotateCcwIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PROVENANCE } from "@/lib/terms";
import { cn } from "@/lib/utils";
import { Field, type ControlProps } from "./field";

/** Where an effective value comes from (terminology §4 "Setting provenance"). */
export type Provenance =
  | { source: "override"; /** What applies when this is reset, in words. */ inherited?: string; /** Where that comes from. */ inheritedFrom?: string }
  | { source: "preset"; preset: string }
  | { source: "default" }
  | { source: "managed"; reason: string };

function provenanceLabel(p: Provenance): string {
  if (p.source === "preset") return `${PROVENANCE.preset?.label ?? "From preset"} ${p.preset}`;
  return PROVENANCE[p.source]?.label ?? p.source;
}

/**
 * The provenance of a value as words beside it: Set here, From preset …, Default, Managed by
 * Picket. Never "Not set".
 */
export function ProvenanceTag({ provenance, className }: { provenance: Provenance; className?: string }) {
  return (
    <span data-provenance={provenance.source} className={cn("inline-flex items-center gap-1 text-caption text-muted-foreground", provenance.source === "override" && "font-medium text-foreground", className)}>
      {provenance.source === "managed" && <LockIcon className="size-3" aria-hidden />}
      {provenanceLabel(provenance)}
    </span>
  );
}

/**
 * One setting (DESIGN §6.3): its label, what it does, the value in effect, where that value comes
 * from, and Reset when it is set here. A managed setting shows its value read-only with the
 * reason, rather than a control whose edits core would refuse. The control gets its id, help and
 * error through `children(control)` (patterns/field.tsx).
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
  className,
}: {
  label: string;
  /** One or two sentences: what the setting does and where it applies. Always visible, not a tooltip. */
  help?: React.ReactNode;
  id?: string;
  provenance?: Provenance;
  /** Removes the value set here so the inherited one applies. Offered only for "Set here". */
  onReset?: () => void;
  error?: string | null;
  /** The control, given the props to spread on it. Left out for a managed setting: `effective` is shown instead. */
  children?: (control: ControlProps) => React.ReactNode;
  /** The value in effect, in words, when the control alone does not show it (or there is none). */
  effective?: React.ReactNode;
  className?: string;
}) {
  const managed = provenance?.source === "managed";
  return (
    <Field
      label={label}
      help={help}
      id={id}
      error={managed ? null : error}
      className={className}
      aside={
        <span className="flex items-center gap-2">
          {provenance && <ProvenanceTag provenance={provenance} />}
          {provenance?.source === "override" && onReset && (
            <Button type="button" variant="ghost" size="sm" className="px-1.5 text-caption" onClick={onReset} aria-label={`Reset ${label}`}>
              <RotateCcwIcon className="size-3" /> Reset
            </Button>
          )}
        </span>
      }
      after={
        <>
          {!managed && effective && <p className="text-small text-muted-foreground">{effective}</p>}
          {provenance?.source === "override" && provenance.inherited !== undefined && (
            <p className="text-caption text-muted-foreground">
              {provenance.inheritedFrom ?? "Default"} would be {provenance.inherited}.
            </p>
          )}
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
