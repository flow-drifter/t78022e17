import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * What a field hands its control (DESIGN §6.3, §8): the id its label points at, the ids of its
 * help and error texts, and whether the value is refused. Spread it on the focusable element
 * (`<Input {...control} />`, a select's trigger), so a screen reader announces the label, the
 * help and the error with the control, not with a wrapper around it.
 */
export interface ControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
  "aria-required"?: true;
}

/**
 * Each pair of fields shares two rows, one for labels and help and one for controls and
 * messages. Outside a multi-column FieldGrid the two groups use display: contents so
 * each Field keeps its usual layout.
 */
export function FieldGrid({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("grid gap-3 sm:grid-cols-2 sm:*:row-span-2 sm:*:grid-rows-subgrid sm:*:*:grid", className)}>
      {children}
    </div>
  );
}

/**
 * A labelled control with its help always visible and its error beside it. `children` is a
 * function of the control's props; the field never wraps the control in a described-by div.
 */
export function Field({
  label,
  help,
  error,
  required,
  aside,
  after,
  id: idProp,
  live,
  children,
  className,
}: {
  label: React.ReactNode;
  /** One or two sentences: what the setting does and where it applies. Not a tooltip. */
  help?: React.ReactNode;
  error?: string | null;
  required?: boolean;
  /** Shown at the end of the label's line: provenance, Reset. */
  aside?: React.ReactNode;
  /** Shown under the control: the effective value in words, what is inherited. */
  after?: React.ReactNode;
  /** The control's id, when a test or a link needs a stable one. */
  id?: string;
  /** A setting with live defaults (#12): whether its value is inherited or set here (`data-live`). */
  live?: "inherited" | "override";
  children: (control: ControlProps) => React.ReactNode;
  className?: string;
}) {
  const own = React.useId();
  const id = idProp ?? own;
  const helpId = help ? `${id}-help` : undefined;
  const errId = error ? `${id}-error` : undefined;
  const control: ControlProps = { id };
  const describedBy = [helpId, errId].filter(Boolean).join(" ");
  if (describedBy) control["aria-describedby"] = describedBy;
  if (error) control["aria-invalid"] = true;
  if (required) control["aria-required"] = true;
  return (
    <div data-slot="field" data-invalid={error ? "" : undefined} data-live={live} className={cn("grid min-w-0 max-w-3xl gap-1.5", className)}>
      <div className="contents content-start gap-1.5">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <span>
            <label id={`${id}-label`} htmlFor={id} className="text-body font-medium">
              {label}
            </label>
            {/* Beside the label, not in it: the control's name stays the label's text; `aria-required` says the rest. */}
            {required && (
              <span aria-hidden className="text-small text-muted-foreground">
                {" "}
                (required)
              </span>
            )}
          </span>
          {aside}
        </div>
        {help && (
          <p id={helpId} className="text-small text-muted-foreground">
            {help}
          </p>
        )}
      </div>
      <div className="contents content-start gap-1.5">
        {children(control)}
        {after}
        {error && (
          <p id={errId} role="alert" className="text-small text-critical-foreground">
            {error}
          </p>
        )}
      </div>
    </div>
  );
}
