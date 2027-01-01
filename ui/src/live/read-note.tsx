import { useContext, useEffect, useState, type ReactNode } from "react";
import { notifyManager, useQueryClient, type QueryCacheNotifyEvent, type QueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage, isUnreachable } from "@/api/errors";
import { escapeControl } from "@/lib/text";
import { UnreachableShown } from "../../console/overlay-context";
import { Note } from "../../console/primitives";
import type { TimeSpan } from "../../console/time-span";

const failedReads = { type: "active", predicate: (q: { state: { error: unknown } }) => isUnreachable(q.state.error) } as const;

/** Reads again what is on screen and could not reach Core. */
function retryUnreachable(qc: QueryClient) {
  void qc.refetchQueries(failedReads, { cancelRefetch: false });
}

/** Whether this event is an answer from Core, be it an error, rather than a value the page wrote itself. */
function isAnswer(event: QueryCacheNotifyEvent): boolean {
  if (event.type !== "updated") return false;
  if (event.action.type === "success") return !event.action.manual;
  if (event.action.type !== "error") return false;
  const error: unknown = event.action.error;
  return error instanceof ApiError && error.status > 0;
}

/**
 * Whether Core can't be reached: true from the first read on screen that failed without an
 * answer until Core answers again and none is left. Sending a read again doesn't end it, so the
 * notice isn't announced again each time. Once Core answers one read, the other failed ones are
 * read again.
 */
export function useCoreUnreachable(): boolean {
  const qc = useQueryClient();
  const cache = qc.getQueryCache();
  const [unreachable, setUnreachable] = useState(() => cache.findAll(failedReads).length > 0);
  useEffect(
    () =>
      cache.subscribe(
        notifyManager.batchCalls((event: QueryCacheNotifyEvent) => {
          const failed = cache.findAll(failedReads).length > 0;
          const answered = isAnswer(event);
          if (failed !== unreachable && (failed || answered)) setUnreachable(failed);
          if (failed && answered) retryUnreachable(qc);
        }),
      ),
    [cache, qc, unreachable],
  );
  return unreachable;
}

/** Whether a notice above already says what this error would, so nothing is shown for it here. */
export function useAlreadyShown(error: unknown): boolean {
  return useContext(UnreachableShown) && isUnreachable(error);
}

/**
 * What is shown of a read: while a notice above says that Core can't be reached, the last data stays
 * without an error of its own, also when the preset window (`range`) has since moved to one that
 * could not be read. Data of another `filter` never stays.
 */
export function useLastRead<T>(
  query: Readonly<{ data: T | undefined; error: unknown; isPlaceholderData: boolean }>,
  range?: TimeSpan,
  filter?: unknown,
): { data: T | undefined; error: unknown } {
  const scope = JSON.stringify([range?.hours ?? range, filter]);
  const [last, setLast] = useState<{ scope: string; data: T } | null>(null);
  const { data, error, isPlaceholderData } = query;
  if (data !== undefined && !isPlaceholderData && (last?.data !== data || last.scope !== scope)) {
    setLast({ scope, data });
  }
  const alreadyShown = useAlreadyShown(error);
  if (!alreadyShown) return { data, error };
  const kept = data ?? (last?.scope === scope ? last.data : undefined);
  return { data: kept, error: kept === undefined ? error : null };
}

/** A notice's Retry, for its heading row: it takes the notice's colour. */
export function NoteRetry({
  retrying,
  label = "Retry",
  name,
  onRetry,
}: Readonly<{ retrying?: boolean; label?: string; name?: string; onRetry: () => void }>) {
  return (
    <button type="button" className="text-link" aria-label={name} disabled={retrying} onClick={onRetry}>
      {retrying ? "Retrying…" : label}
    </button>
  );
}

/** The one notice of an outage in its column: the page's, and the inspector's beside or over it. */
export function UnreachableNote({ children }: Readonly<{ children: ReactNode }>) {
  const qc = useQueryClient();
  return (
    <Note
      severity="critical"
      title="Picket Core can't be reached"
      action={<NoteRetry onRetry={() => retryUnreachable(qc)} />}
    >
      <p>{children}</p>
    </Note>
  );
}

/** A failed read's notice. `inCard`: it is all its card holds, so an outage leaves a quiet line there. */
export function ReadErrorNote({
  title,
  error,
  prefix = "",
  detail,
  severity = "warning",
  retrying,
  retryLabel,
  inCard,
  onRetry,
}: Readonly<{
  title: string;
  error: unknown;
  prefix?: string;
  detail?: string;
  severity?: "warning" | "critical";
  retrying?: boolean;
  retryLabel?: string;
  inCard?: boolean;
  onRetry?: () => void;
}>) {
  if (useAlreadyShown(error)) return inCard ? <p className="muted">Not available</p> : null;
  const message = escapeControl(errorMessage(error));
  const stop = /[.!?]$/.test(message) ? "" : ".";
  return (
    <Note
      severity={severity}
      title={title}
      action={onRetry && <NoteRetry name={retryLabel} retrying={retrying} onRetry={onRetry} />}
    >
      <p>
        {prefix}
        {message}
        {detail ? `${stop} ${detail}` : ""}
      </p>
    </Note>
  );
}

/** The place in a list page for a failed read's notice; without one it leaves no gap. */
export function PageReadGap({ error, children }: Readonly<{ error: unknown; children: ReactNode }>) {
  const alreadyShown = useAlreadyShown(error);
  if (!error || alreadyShown) return null;
  return (
    <div className="log-gap" role="alert">
      {children}
    </div>
  );
}

/** Says why a list shows IDs: the records whose names stand in its rows can't be read. */
export function NamesReadNote({
  query,
  noun,
}: Readonly<{ query: Parameters<typeof PageReadNote>[0]["query"] & { data: unknown }; noun: string }>) {
  if (query.data !== undefined) return null;
  return <PageReadNote query={query} title={`Could not load ${noun} names`} prefix="The IDs are shown instead: " />;
}

/** A list page's notice while one of its reads fails. */
export function PageReadNote({
  query,
  ...note
}: Readonly<{
  query: Readonly<{ error: unknown; isFetching: boolean; refetch: () => Promise<unknown> }>;
  title: string;
  prefix?: string;
  detail?: string;
  severity?: "warning" | "critical";
}>) {
  return (
    <PageReadGap error={query.error}>
      <ReadErrorNote {...note} error={query.error} retrying={query.isFetching} onRetry={() => void query.refetch()} />
    </PageReadGap>
  );
}
