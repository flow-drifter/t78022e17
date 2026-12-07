import * as React from "react";
import { Link, type LinkProps } from "@tanstack/react-router";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { cn } from "@/lib/utils";
import { SafeText } from "./text";

/**
 * What a change does, said before it is saved (DESIGN §6.9): who it reaches and what changes for
 * them, in sentences. `lines` are complete statements; a falsy one is left out. While what the
 * change reaches cannot be worked out, `unknown` says why instead of guessing.
 */
export function ImpactNote({
  title = "What this changes",
  lines,
  unknown,
  action,
  className,
}: {
  title?: string;
  lines: (React.ReactNode | false | null | undefined)[];
  /** Why the impact is not known (a list still loading, a read that failed). */
  unknown?: string | null;
  /** A diagnostic action available before saving the change. */
  action?: React.ReactNode;
  className?: string;
}) {
  const shown = lines.filter((l) => l !== false && l !== null && l !== undefined && l !== "");
  return (
    <div role="status" data-slot="impact" className={cn("space-y-1 rounded-md border bg-muted/40 p-3 text-body", className)}>
      <p className="font-medium">{title}</p>
      {unknown ? (
        <p className="text-small text-muted-foreground">{unknown}</p>
      ) : (
        <ul className="list-disc space-y-0.5 pl-5">
          {shown.map((l, i) => (
            <li key={i}>{l}</li>
          ))}
        </ul>
      )}
      {action && <div className="pt-1.5">{action}</div>}
    </div>
  );
}

/** Something that uses the object about to change: a profile that lists a bundle, a device an entry names. */
export interface Consumer {
  /** What it is, as a noun: "Profile", "Device", "Client entry". */
  kind: string;
  label: string;
  /** Where it can be looked at. */
  to?: LinkProps["to"];
  params?: Record<string, string>;
  /** The page's search, where it opens on a part of the page (a Settings tab). */
  search?: Record<string, string>;
  /** What happens to it: "follows the default profile instead". */
  effect?: string;
}

export type Consumers =
  | {
      state: "known";
      items: Consumer[];
      /** Objects whose effect could not be confirmed (e.g. unread admission data), shown separately from confirmed changes. */
      possible?: Consumer[];
      /** Set when the source list was truncated/incomplete (e.g. core's 5,000-device cap). */
      incomplete?: string;
    }
  /** Still being read. The action waits. */
  | { state: "loading" }
  /** Could not be read: the dialog says so, and the action is still possible, knowingly. */
  | { state: "unknown"; why: string };

const SHOWN = 8;

function ConsumerList({ items, label }: { items: readonly Consumer[]; label: string }) {
  return (
    <ul className="mt-1 max-h-56 space-y-1 overflow-y-auto" aria-label={label}>
      {items.slice(0, SHOWN).map((c) => (
        <li key={`${c.kind}:${c.label}`} className="flex flex-wrap items-baseline gap-x-1.5">
          <span className="text-small text-muted-foreground">{c.kind}</span>
          {c.to ? (
            <Link to={c.to} params={c.params as never} search={c.search as never} className="font-medium underline underline-offset-2">
              <SafeText>{c.label}</SafeText>
            </Link>
          ) : (
            <span className="font-medium">
              <SafeText>{c.label}</SafeText>
            </span>
          )}
          {c.effect && <span className="text-small">{c.effect}</span>}
        </li>
      ))}
      {items.length > SHOWN && <li className="text-small text-muted-foreground">and {items.length - SHOWN} more</li>}
    </ul>
  );
}

function KnownConsumersBody({
  items,
  possible,
  incomplete,
  none,
}: {
  items: readonly Consumer[];
  possible: readonly Consumer[];
  incomplete: string | undefined;
  none: string;
}) {
  const atLeastConfirmed = Boolean(incomplete) || possible.length > 0;
  const confirmedNoun = items.length === 1 ? "other object:" : "other objects:";
  const possibleNoun = possible.length === 1 ? "other object" : "other objects";
  const possiblePrefix = items.length > 0 ? "May also affect" : "May affect";
  const possibleAtLeast = incomplete ? " at least" : "";
  return (
    <>
      {items.length === 0 && possible.length === 0 && <p className="text-muted-foreground">{none}</p>}
      {items.length > 0 && (
        <div>
          <p className="font-medium">
            {`${atLeastConfirmed ? "This affects at least" : "This affects"} ${items.length} ${confirmedNoun}`}
          </p>
          <ConsumerList items={items} label="Affected objects" />
        </div>
      )}
      {possible.length > 0 && (
        <div>
          <p className="font-medium text-muted-foreground">
            {`${possiblePrefix}${possibleAtLeast} ${possible.length} ${possibleNoun} (admission is not fully known yet):`}
          </p>
          <ConsumerList items={possible} label="Possibly affected objects" />
        </div>
      )}
      {incomplete && (
        <p className="rounded-md border border-attention/50 bg-attention-surface p-2 text-small text-attention-foreground">{incomplete}</p>
      )}
    </>
  );
}

/**
 * Confirms a delete, a rename or another change to something other objects use, listing what
 * uses it first (DESIGN §6.9): never "Are you sure?" alone. With no consumers it says that; with
 * consumers it lists them with what happens to each; when they could not be read it says that
 * the effect is not known rather than implying there is none.
 */
export function ConfirmImpact({
  open,
  onOpenChange,
  title,
  effect,
  consumers,
  none,
  confirmLabel,
  destructive,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  /** What the action does in general, in a sentence or two. */
  effect: React.ReactNode;
  consumers: Consumers;
  /** What to say when nothing uses it: "No seen device is named by this entry." */
  none: string;
  confirmLabel: string;
  destructive?: boolean;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent data-slot="confirm-impact">
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-body text-foreground">
              <p>{effect}</p>
              {consumers.state === "loading" && <p className="text-muted-foreground">Checking what uses it…</p>}
              {consumers.state === "unknown" && (
                <p className="rounded-md border border-attention/50 bg-attention-surface p-2 text-attention-foreground">
                  What uses it could not be read ({consumers.why}), so the effect on other objects is not known. You can still go on.
                </p>
              )}
              {consumers.state === "known" && (
                <KnownConsumersBody
                  items={consumers.items}
                  possible={consumers.possible ?? []}
                  incomplete={consumers.incomplete}
                  none={none}
                />
              )}
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction destructive={destructive} disabled={consumers.state === "loading"} onClick={onConfirm}>
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
