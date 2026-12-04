import { Link, useRouter, type ErrorComponentProps } from "@tanstack/react-router";
import { RefreshCwIcon, TriangleAlertIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/api/errors";
import { page } from "@/lib/page";

/** A page's code that the server no longer has: the UI was replaced by a core update after this tab loaded. */
export function isStaleChunk(error: unknown): boolean {
  const m = error instanceof Error ? error.message : String(error);
  return /dynamically imported module|Importing a module script failed|Loading chunk|Unable to preload CSS/i.test(m);
}

/**
 * Shown inside the shell when a page fails to load or to render (DESIGN §3). The navigation
 * stays usable. A page whose code is gone after an update says so and offers a reload, never a
 * raw error; a reload is offered, not done, because another tab or sheet may hold a draft.
 */
export function PageError({ error, reset }: ErrorComponentProps) {
  const router = useRouter();
  const stale = isStaleChunk(error);
  return (
    <div role="alert" data-slot="page-error" className="mx-auto mt-8 max-w-xl rounded-lg border border-critical/40 bg-critical-surface p-5">
      <div className="flex items-start gap-3">
        <TriangleAlertIcon className="mt-0.5 size-5 shrink-0 text-critical-foreground" aria-hidden />
        <div className="min-w-0 space-y-2">
          <h1 className="text-section font-semibold">{stale ? "This page needs a reload" : "This page could not be shown"}</h1>
          <p className="text-body">
            {stale
              ? "Picket was updated since this tab was opened, and the page's code from before the update is gone. Reload to get the current version. Unsaved changes in this tab are lost by a reload."
              : "Something failed while showing this page. The rest of Picket is not affected; filtering does not depend on this page."}
          </p>
          {!stale && <p className="font-mono text-small break-words text-muted-foreground">{errorMessage(error)}</p>}
          <div className="flex flex-wrap gap-2 pt-1">
            {stale ? (
              <Button onClick={() => page.reload()}>
                <RefreshCwIcon /> Reload
              </Button>
            ) : (
              <Button
                onClick={() => {
                  reset();
                  void router.invalidate();
                }}
              >
                <RefreshCwIcon /> Try again
              </Button>
            )}
            <Button asChild variant="outline">
              <Link to="/">Go to Overview</Link>
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

/** Shown while a page's code loads, once that takes long enough to notice. */
export function PagePending() {
  return (
    <div role="status" aria-label="Loading the page" className="space-y-3">
      <Skeleton className="h-7 w-56" />
      <Skeleton className="h-4 w-96 max-w-full" />
      <Skeleton className="h-40 w-full" />
      <span className="sr-only">Loading the page…</span>
    </div>
  );
}
