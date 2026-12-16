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
    <FieldRows value={false}>
      <div className={cn("grid gap-3 sm:grid-cols-2 sm:*:row-span-2 sm:*:grid-rows-subgrid sm:*:*:grid", className)}>{children}</div>
    </FieldRows>
  );
}

/**
 * Whether fields are rows of a form section (`patterns/form.tsx`): the name, with the value's source
 * under it, on the left, and the help and the control on the right, so a section's names and
 * sources read down one column. Where the section is narrow (a phone, a dialog) the two stack.
 */
export const FieldRows = React.createContext(false);

/** The mark of an override, at the section's edge beside its row. */
export const markClass = "before:absolute before:top-4 before:bottom-0 before:-left-4 before:w-[3px] before:bg-primary first:before:top-0";

/** A row's frame and its two sides; `override` marks it at the section's edge. */
export function rowClasses(rows: boolean, override: boolean) {
  return rows
    ? {
        row: cn("relative grid min-w-0 gap-x-8 gap-y-1.5 border-t pt-4 first:border-t-0 first:pt-0 @2xl:grid-cols-[13rem_minmax(0,1fr)]", override && markClass),
        name: "grid min-w-0 content-start gap-0.5",
        value: "grid min-w-0 max-w-3xl content-start gap-1.5",
      }
    : { row: cn("grid min-w-0 max-w-3xl gap-1.5", override && "border-l-2 border-primary pl-3"), name: "contents content-start gap-1.5", value: "contents content-start gap-1.5" };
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
  source,
  after,
  id: idProp,
  live,
  labelHidden,
  children,
  className,
}: {
  label: React.ReactNode;
  /** The section's title already names its one field: the label is for a screen reader alone, and the control takes the section's width. */
  labelHidden?: boolean;
  /** One or two sentences: what the setting does and where it applies. Not a tooltip. */
  help?: React.ReactNode;
  error?: string | null;
  required?: boolean;
  /** Where the value comes from, under the label (`patterns/setting-field.tsx`). */
  source?: React.ReactNode;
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
  const rows = React.useContext(FieldRows) && !labelHidden;
  const at = rowClasses(rows, live === "override");
  const helpText = help && (
    <p id={helpId} className="text-small text-muted-foreground">
      {help}
    </p>
  );
  return (
    <div data-slot="field" data-invalid={error ? "" : undefined} data-live={live} className={cn(at.row, className)}>
      <div className={at.name}>
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <span>
            <label id={`${id}-label`} htmlFor={id} className={labelHidden ? "sr-only" : "text-body font-medium"}>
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
          {!rows && source}
        </div>
        {rows ? source : helpText}
      </div>
      <div className={at.value}>
        {rows && helpText}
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
