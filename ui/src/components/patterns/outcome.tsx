import * as React from "react";
import { CircleCheckIcon, LoaderIcon, TriangleAlertIcon, XIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/api/errors";
import { formatTime } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * How an action went, kept on the page (DESIGN §6.13; #123: an error that flashes for under a
 * second in a toast cannot be read). A failure stays where the action was started, with core's
 * message and every problem it named, until it is dismissed or the action is tried again.
 */
export type Outcome =
  | { state: "running"; text: string }
  | { state: "done"; text: string; at: number }
  | { state: "failed"; text: string; error: unknown; at: number };

export interface OutcomeLabels<T> {
  /** While it runs: "Saving the default profile…". */
  doing: string;
  /** When it worked: "Default profile saved". */
  done: string | ((result: T) => string);
  /** When it did not, before core's reason: "The default profile was not saved". */
  failed: string;
}

/**
 * Runs actions and keeps the last one's outcome. `run` resolves to the result, or to undefined
 * when the action failed (the failure is in `outcome`, not thrown).
 */
export function useOutcome() {
  const [outcome, setOutcome] = React.useState<Outcome | null>(null);
  const run = React.useCallback(async <T,>(labels: OutcomeLabels<T>, fn: () => Promise<T>): Promise<T | undefined> => {
    setOutcome({ state: "running", text: labels.doing });
    try {
      const result = await fn();
      setOutcome({ state: "done", text: typeof labels.done === "function" ? labels.done(result) : labels.done, at: Date.now() });
      return result;
    } catch (error) {
      setOutcome({ state: "failed", text: labels.failed, error, at: Date.now() });
      return undefined;
    }
  }, []);
  const clear = React.useCallback(() => setOutcome(null), []);
  return { outcome, run, clear, busy: outcome?.state === "running" };
}

/** The outcome in place: what ran, when, and for a failure why, with the problems core listed. */
export function OutcomeNote({ outcome, onDismiss, className }: { outcome: Outcome | null; onDismiss?: () => void; className?: string }) {
  if (!outcome) return null;
  if (outcome.state === "running") {
    return (
      <p role="status" data-slot="outcome" data-state="running" className={cn("flex items-center gap-2 text-small text-muted-foreground", className)}>
        <LoaderIcon className="size-4 animate-spin motion-reduce:animate-none" aria-hidden />
        {outcome.text}
      </p>
    );
  }
  const failed = outcome.state === "failed";
  const issues = failed && outcome.error instanceof ApiError ? outcome.error.issues.filter((i) => i.severity === "error") : [];
  return (
    <div
      role={failed ? "alert" : "status"}
      data-slot="outcome"
      data-state={outcome.state}
      className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-body", failed ? "border-critical/40 bg-critical-surface" : "border-ok/40 bg-ok-surface", className)}
    >
      {failed ? <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-critical-foreground" aria-hidden /> : <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-ok-foreground" aria-hidden />}
      <div className="min-w-0 flex-1">
        <p className={cn("font-medium", failed ? "text-critical-foreground" : "text-ok-foreground")}>
          {outcome.text}
          <span className="font-normal text-muted-foreground"> · {formatTime(outcome.at)}</span>
        </p>
        {failed &&
          (issues.length > 1 ? (
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-small">
              {issues.map((i, n) => (
                <li key={n}>
                  {i.field ? <span className="font-mono">{i.field}: </span> : null}
                  {i.message}
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-0.5 text-small break-words">{errorMessage(outcome.error)}</p>
          ))}
      </div>
      {onDismiss && (
        <Button type="button" variant="ghost" size="icon-sm" aria-label="Dismiss" onClick={onDismiss} className="-my-1 -mr-1 shrink-0">
          <XIcon />
        </Button>
      )}
    </div>
  );
}
