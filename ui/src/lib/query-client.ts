import { QueryClient } from "@tanstack/react-query";
import { qk } from "@/api/queries/keys";
import { ApiError, isNotAvailable } from "@/api/errors";

export function makeQueryClient(opts: { retry?: boolean } = {}) {
  const qc = new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        refetchOnWindowFocus: true,
        retry:
          opts.retry === false
            ? false
            : (count, e) => {
                // A 501 and 4xx client errors won't change on retry; network blips and 5xx get two more tries.
                if (isNotAvailable(e)) return false;
                // A read that was given up (live/follow-read.ts): the next one comes by itself.
                if (e instanceof ApiError && e.code === "stalled") return false;
                if (e instanceof ApiError && e.status >= 400 && e.status < 500) return false;
                return count < 2;
              },
      },
      mutations: { retry: false },
    },
  });
  followSettingsVersion(qc);
  return qc;
}

/**
 * The alert kinds' catalogue holds the delays in effect, which are settings: a read of the
 * settings that brings another version (a change saved in another tab or by another admin) marks
 * the catalogue stale, as a save from this tab does (`useSaveSettings`).
 */
function followSettingsVersion(qc: QueryClient) {
  let seen: string | undefined;
  qc.getQueryCache().subscribe((e) => {
    if (e.type !== "updated" || e.action.type !== "success") return;
    const key: readonly unknown[] = Array.isArray(e.query.queryKey) ? (e.query.queryKey as unknown[]) : [];
    if (key[0] !== qk.settings[0] || key.length !== qk.settings.length) return;
    const version = (e.query.state.data as { version?: string } | undefined)?.version;
    if (seen !== undefined && version !== undefined && version !== seen) void qc.invalidateQueries({ queryKey: qk.alertKinds });
    if (version !== undefined) seen = version;
  });
}
