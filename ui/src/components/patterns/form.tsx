import * as React from "react";
import { ChevronDownIcon, TriangleAlertIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { FieldRows } from "./field";
import { Step, useInStep } from "./steps";

/**
 * Whether a control applies to the object in front of the user (DESIGN §6.8; #123). A control
 * that does not apply is not rendered: no disabled field with "block bundles only" beside it.
 */
export type Applies = { applies: true } | { applies: false; reason: string };

export const APPLIES: Applies = { applies: true };
export const notApplicable = (reason: string): Applies => ({ applies: false, reason });

/** Renders its children only when they apply. */
export function When({ applies, children }: { applies: Applies | boolean; children: React.ReactNode }) {
  const yes = typeof applies === "boolean" ? applies : applies.applies;
  return yes ? <>{children}</> : null;
}

/** What a collapsed section says about itself: its settings that are not at their default. */
export interface SectionNote {
  label: string;
  value: string;
}

interface SectionProps {
  title: string;
  description?: React.ReactNode;
  advanced?: boolean;
  notes?: SectionNote[];
  /**
   * The object inherits its values (#12, lookup providers): `notes` are the settings set on the
   * object, and the summary says "Overridden" and "inherited" rather than "default".
   */
  inherits?: boolean;
  /**
   * Where the section's values come from, said in its head whether it is open or not (#12): "2
   * overridden · 4 from preset", so a reviewer sees what is custom at a glance.
   */
  tally?: React.ReactNode;
  /** Validation errors inside the section. */
  errors?: number;
  /** A warning about a setting inside, shown while collapsed too. */
  warning?: string | null;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: React.ReactNode;
  className?: string;
}

/**
 * A section of a form (DESIGN §6.3, §6.8). "Basics" sections are always open. An advanced
 * section is collapsed until opened, and while collapsed it lists the settings inside it that
 * differ from the default and flags errors and warnings inside it, so it explains behaviour
 * without being opened. A section with an error opens by itself. Open state is the caller's
 * when given (`open`/`onOpenChange`), so it survives a data refresh.
 */
export function FormSection({ step, ...section }: SectionProps & { /** The part of the page the section is (`patterns/steps.tsx`): out of sight while another is open. */ step?: string }) {
  return step === undefined ? (
    <Section {...section} />
  ) : (
    <Step id={step}>
      <Section {...section} />
    </Step>
  );
}

function Section({
  title,
  description,
  advanced: collapses,
  notes = [],
  inherits,
  tally,
  errors = 0,
  warning,
  open: openProp,
  onOpenChange,
  children,
  className,
}: SectionProps) {
  const [own, setOwn] = React.useState(false);
  // The part a reader chose is shown whole: nothing in it waits to be opened.
  const inStep = useInStep();
  const advanced = collapses && !inStep;
  const open = !advanced || errors > 0 || (openProp ?? own);
  const setOpen = onOpenChange ?? setOwn;
  const id = React.useId();
  const head = (
    <div className="min-w-0 flex-1">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <h3 className="text-section font-semibold">{title}</h3>
        {tally && (
          <span className="text-small text-muted-foreground" data-slot="section-tally">
            {tally}
          </span>
        )}
        {errors > 0 && (
          <span className="text-small font-medium text-critical-foreground">
            {errors} {errors === 1 ? "problem" : "problems"}
          </span>
        )}
      </div>
      {description && <p className="mt-0.5 max-w-3xl text-small text-muted-foreground">{description}</p>}
      {advanced && !open && (
        <p className="mt-1 text-small" data-slot="section-summary">
          {notes.length === 0 ? (
            <span className="text-muted-foreground">{inherits ? "Everything here is inherited." : "Everything here is at its default."}</span>
          ) : (
            <>
              <span className="text-muted-foreground">{inherits ? "Overridden: " : "Changed from default: "}</span>
              {notes.map((n, i) => (
                <span key={n.label}>
                  {i > 0 && <span className="text-muted-foreground"> · </span>}
                  {n.label} <span className="font-medium">{n.value}</span>
                </span>
              ))}
            </>
          )}
        </p>
      )}
      {warning && (
        <p className="mt-1 flex items-start gap-1.5 text-small text-attention-foreground">
          <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden />
          {warning}
        </p>
      )}
    </div>
  );
  return (
    <section data-slot="form-section" className={cn("rounded-lg border bg-card", className)}>
      {advanced ? (
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen(!open)}
          className="flex w-full items-start gap-3 rounded-lg px-4 py-3 text-left hover:bg-accent/50"
        >
          {head}
          <ChevronDownIcon className={cn("mt-1 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-180")} aria-hidden />
        </button>
      ) : (
        <div className="px-4 pt-3.5">{head}</div>
      )}
      {open && (
        <div id={id} className={cn("@container space-y-4 px-4 pb-4", advanced ? "pt-1" : "pt-3")}>
          <FieldRows value>{children}</FieldRows>
        </div>
      )}
    </section>
  );
}
