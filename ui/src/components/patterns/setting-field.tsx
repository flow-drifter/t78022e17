import * as React from "react";
import { LockIcon, RotateCcwIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PROVENANCE } from "@/lib/terms";
import { cn } from "@/lib/utils";
import { Field, type ControlProps } from "./field";

/** Where an effective value comes from (terminology §4 "Setting provenance"). */
export type Provenance =
  | { source: "override"; /** What applies when this is reset, in words. */ inherited?: string; /** Where that comes from. */ inheritedFrom?: string }
  | { source: "preset"; preset: string; /** The preset's id, shown beside its title. */ id?: string }
  | { source: "default" }
  | { source: "managed"; reason: string };

function provenanceLabel(p: Provenance): string {
  if (p.source === "preset") return `${PROVENANCE.preset?.label ?? "From preset"} ${p.preset}`;
  return PROVENANCE[p.source]?.label ?? p.source;
}

/**
 * The provenance of a value as words beside it: Set here, From preset … (with the preset's id
 * where it is known), Default, Managed by Picket. Never "Not set".
 */
export function ProvenanceTag({ provenance, className }: { provenance: Provenance; className?: string }) {
  const id = provenance.source === "preset" && provenance.id && provenance.id !== provenance.preset ? provenance.id : null;
  return (
    <span
      data-provenance={provenance.source}
      className={cn(
        "text-caption text-muted-foreground",
        provenance.source === "override" && "rounded-sm bg-primary/10 px-1.5 font-medium text-foreground",
        className,
      )}
    >
      {provenance.source === "managed" && <LockIcon className="mr-1 inline size-3 align-[-2px]" aria-hidden />}
      {provenanceLabel(provenance)}
      {id && <span className="font-mono"> ({id})</span>}
    </span>
  );
}

/** The longest inherited value Reset says in its own words; a longer one is said under the control. */
const SHORT = 40;

/**
 * What Reset brings back, in its own words (#12, DESIGN §6.3 "Live defaults"): "Reset to 853 from
 * the preset Quad9", or plain "Reset" when there is nothing to say or the value is too long to
 * fit a button (it is then said under the control).
 */
function resetWords(p: Extract<Provenance, { source: "override" }>): string {
  if (p.inherited === undefined || p.inherited.length > SHORT) return "Reset";
  const from = p.inheritedFrom ? `from ${lowerFirst(p.inheritedFrom)}` : "(default)";
  return `Reset to ${p.inherited} ${from}`;
}

const lowerFirst = (s: string) => (s.startsWith("The ") ? `t${s.slice(1)}` : s);

/** Where a live setting's value comes from (#12), as `data-live` and the classes that mark it: an override with an accent bar, an inherited value muted. */
export function liveState(live: boolean | undefined, provenance: Provenance | undefined): "inherited" | "override" | undefined {
  if (!live || !provenance || provenance.source === "managed") return undefined;
  return provenance.source === "override" ? "override" : "inherited";
}

export function liveClass(state: "inherited" | "override" | undefined): string | undefined {
  if (state === "override") return "border-l-2 border-primary pl-3";
  if (state === "inherited") return "[&_[role=combobox]]:text-muted-foreground [&_input]:text-muted-foreground [&_textarea]:text-muted-foreground";
  return undefined;
}

/** A setting's source and, when it is set here, Reset (saying what it brings back for a live one): what goes beside its label. */
export function ProvenanceAside({ label, provenance, onReset, live }: { label: string; provenance?: Provenance; onReset?: () => void; live?: boolean }) {
  const override = provenance?.source === "override" ? provenance : null;
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
      {provenance && <ProvenanceTag provenance={provenance} />}
      {override && onReset && (
        <Button type="button" variant="ghost" size="sm" className="h-auto min-w-0 px-1.5 py-0.5 text-left text-caption whitespace-normal" onClick={onReset} aria-label={live ? `Reset ${label}${resetWords(override).slice("Reset".length)}` : `Reset ${label}`}>
          <RotateCcwIcon className="size-3" /> {live ? resetWords(override) : "Reset"}
        </Button>
      )}
    </span>
  );
}

/**
 * One setting (DESIGN §6.3): its label, what it does, the value in effect, where that value comes
 * from, and Reset when it is set here. A managed setting shows its value read-only with the
 * reason, rather than a control whose edits core would refuse. The control gets its id, help and
 * error through `children(control)` (patterns/field.tsx).
 *
 * `live` is an entity with live defaults (#12): every inheritable value stays editable; an
 * inherited one shows muted with where it comes from, and typing makes it an override, which
 * stands out with an accent bar, "Set here" and a Reset that says what it brings back.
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
  required,
  live,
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
  required?: boolean;
  /** The setting is one of an entity with live defaults (#12): inherited values muted, overrides marked. */
  live?: boolean;
}) {
  const managed = provenance?.source === "managed";
  const override = provenance?.source === "override" ? provenance : null;
  const state = liveState(live, provenance);
  const longInherited = override?.inherited !== undefined && (!live || override.inherited.length > SHORT);
  return (
    <Field
      label={label}
      help={help}
      id={id}
      error={managed ? null : error}
      required={required}
      live={state}
      className={cn(liveClass(state), className)}
      aside={<ProvenanceAside label={label} provenance={provenance} onReset={onReset} live={live} />}
      after={
        <>
          {!managed && effective && <p className="text-small text-muted-foreground">{effective}</p>}
          {longInherited && (
            <p className="text-caption text-muted-foreground">
              {override.inheritedFrom ?? "Default"} would be {override.inherited}.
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
