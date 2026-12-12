import * as React from "react";
import { cn } from "@/lib/utils";

export interface ChoiceOption<T extends string> {
  value: T;
  label: string;
  /** What choosing it means, always visible. */
  help?: React.ReactNode;
}

/**
 * One of a few options whose meaning needs a sentence each (a protocol, a strategy): a group of
 * radio buttons with the group's question as its legend and each option's sentence read with it.
 * `field` is the form's id and error for the group (`form.field(name)`): the error summary's link
 * lands on the group.
 */
export function Choice<T extends string>({
  legend,
  help,
  options,
  value,
  onChange,
  field,
  disabled,
  className,
  aside,
  live,
}: {
  legend: string;
  help?: React.ReactNode;
  options: ChoiceOption<T>[];
  value: T;
  onChange: (v: T) => void;
  field: { id: string; error: string | null };
  disabled?: boolean;
  className?: string;
  /** Beside the legend: where the value comes from, and Reset (#12). */
  aside?: React.ReactNode;
  /** A choice with live defaults (#12): whether its value is inherited or set here (`data-live`). */
  live?: "inherited" | "override";
}) {
  const helpId = help ? `${field.id}-help` : undefined;
  const errId = field.error ? `${field.id}-error` : undefined;
  return (
    <fieldset id={field.id} tabIndex={-1} aria-describedby={[helpId, errId].filter(Boolean).join(" ") || undefined} aria-invalid={field.error ? true : undefined} disabled={disabled} className={cn("grid min-w-0 max-w-3xl gap-1.5 outline-none", className)} data-slot="choice" data-live={live}>
      <legend className="mb-1.5 text-body font-medium">{legend}</legend>
      {/* Out of the legend, so the group's name stays its question. */}
      {aside && <div className="-mt-1.5">{aside}</div>}
      {help && (
        <p id={helpId} className="text-small text-muted-foreground">
          {help}
        </p>
      )}
      <div className="grid gap-1.5">
        {options.map((o) => {
          const id = `${field.id}-${o.value}`;
          return (
            // The whole row takes the click or the touch, not the 16 px circle alone (DESIGN §8.8).
            <div
              key={o.value}
              onClick={(e) => {
                if (!disabled && o.value !== value && !(e.target as HTMLElement).closest("input, label, a, button")) onChange(o.value);
              }}
              className={cn("flex items-start gap-2.5 rounded-md border px-3 py-2", !disabled && "cursor-pointer", o.value === value ? "border-primary bg-accent/40" : "border-border")}
            >
              <input type="radio" id={id} name={field.id} value={o.value} checked={o.value === value} onChange={() => onChange(o.value)} aria-describedby={o.help ? `${id}-help` : undefined} className="mt-1 size-4 shrink-0 accent-primary" />
              <div className="min-w-0">
                <label htmlFor={id} className={cn("text-body font-medium", !disabled && "cursor-pointer")}>
                  {o.label}
                </label>
                {o.help && (
                  <p id={`${id}-help`} className="text-small text-muted-foreground">
                    {o.help}
                  </p>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {field.error && (
        <p id={errId} role="alert" className="text-small text-critical-foreground">
          {field.error}
        </p>
      )}
    </fieldset>
  );
}
