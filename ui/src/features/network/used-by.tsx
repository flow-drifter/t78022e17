import * as React from "react";
import { Link } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import { ConfirmImpact, type Consumer, type Consumers } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { SafeText } from "@/components/patterns/text";
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";

const consumerKey = (c: Consumer) => `${c.kind}:${c.to ?? ""}:${c.params ? Object.values(c.params).join("/") : ""}:${c.label}`;

function ConsumerLine({ c }: { c: Consumer }) {
  return (
    <li className="flex flex-wrap items-baseline gap-x-1.5">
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
  );
}

/**
 * What uses an object, on the object's own page (DESIGN "show relationships where they are").
 * While that cannot be worked out it says so, never "nothing uses it".
 */
export function UsedBy({ consumers, none, label }: { consumers: Consumers; /** What it means that nothing uses it. */ none: React.ReactNode; label: string }) {
  if (consumers.state === "loading") return <p className="text-small text-muted-foreground">Checking what uses it…</p>;
  if (consumers.state === "unknown") return <p className="text-small text-attention-foreground">What uses it is not known: {consumers.why}.</p>;
  if (consumers.items.length === 0) return <p className="text-body text-muted-foreground">{none}</p>;
  return (
    <ul className="space-y-1 text-body" aria-label={label}>
      {consumers.items.map((c) => (
        <ConsumerLine key={consumerKey(c)} c={c} />
      ))}
    </ul>
  );
}

/**
 * Deleting an object other objects may point at. Core refuses a delete that would leave a
 * reference pointing at nothing, so while something uses the object the button explains that and
 * lists what to change first, with links; it asks to confirm only when the delete can go through
 * (nothing uses it, or what uses it could not be read and core decides).
 */
export function useDelete({
  what,
  name,
  consumers,
  effect,
  none,
  fixed,
  run,
  onDeleted,
}: {
  /** The kind as a noun: "upstream", "forward zone". */
  what: string;
  name: string;
  consumers: Consumers;
  /** What deleting does, when it can go through. */
  effect: React.ReactNode;
  /** What to say when nothing uses it. */
  none: string;
  /** Why this object can never be deleted (a system object), if so: no button is offered. */
  fixed?: string;
  run: () => Promise<unknown>;
  onDeleted: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const outcome = useOutcome();
  const used = consumers.state === "known" && consumers.items.length > 0;
  const button = fixed ? null : (
    <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setOpen(true)} disabled={outcome.busy}>
      <Trash2Icon /> Delete {what}
    </Button>
  );
  const dialogs = (
    <>
      <OutcomeNote outcome={outcome.outcome} onDismiss={outcome.clear} />
      {used ? (
        <AlertDialog open={open} onOpenChange={setOpen}>
          <AlertDialogContent data-slot="in-use">
            <AlertDialogHeader>
              <AlertDialogTitle>
                The {what} {name} is in use and cannot be deleted yet
              </AlertDialogTitle>
              <AlertDialogDescription asChild>
                <div className="space-y-2 text-body text-foreground">
                  <p>Core refuses to delete something other objects still point at. Change these first, then delete it:</p>
                  <ul className="max-h-56 space-y-1 overflow-y-auto" aria-label="What uses it">
                    {consumers.items.slice(0, 12).map((c) => (
                      <ConsumerLine key={consumerKey(c)} c={c} />
                    ))}
                    {consumers.items.length > 12 && <li className="text-small text-muted-foreground">and {consumers.items.length - 12} more</li>}
                  </ul>
                </div>
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Close</AlertDialogCancel>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        <ConfirmImpact
          open={open}
          onOpenChange={setOpen}
          title={`Delete the ${what} ${name}?`}
          effect={effect}
          consumers={consumers}
          none={none}
          confirmLabel={`Delete ${what}`}
          destructive
          onConfirm={() => {
            void outcome.run({ doing: `Deleting the ${what}…`, done: `The ${what} was deleted`, failed: `The ${what} was not deleted` }, run).then((ok) => ok !== undefined && onDeleted());
          }}
        />
      )}
    </>
  );
  return { button, dialogs, busy: outcome.busy };
}
