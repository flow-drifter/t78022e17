// Core itself: identity, settings, the LAN CA rotation, config issues, secrets, jobs. (System area.)
import * as React from "react";
import { CancelledError, useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { client, request, unwrap } from "../http";
import { notePageDataset } from "../dataset";
import { ApiError } from "../errors";
import { noteSessionView, session } from "../session";
import { DEFAULT_DOWNLOAD_MIB, type DownloadCap } from "@/lib/import-file";
import { fetchAllPages } from "../entities";
import type {
  AccountPreferences,
  AccountView,
  Issue,
  Page,
  QueueStatus,
  RecoveryView,
  RefEntityKind,
  References,
  SecretMeta,
  SecretValue,
  SecretView,
  SettingsView,
} from "../types";
import { qk, READ_ON_OPEN } from "./keys";
import { invalidateAlerts } from "./alerts";
import { serialised } from "./entities";
import {
  acceptJobsHttpRead,
  beginJobsHttpRead,
  endJobsHttpRead,
  isJobsConfirmationPending,
  subscribeJobsConfirmation,
} from "../jobs-order";

/** Core's identity; read again whenever the event socket opens, for its version (READ_ON_OPEN). */
export function useIdentity(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.identity,
    queryFn: async ({ signal }) => {
      const info = await unwrap(client.GET("/api/ui/v1/identity", { signal }));
      notePageDataset(info.dataset);
      return info;
    },
    staleTime: 5 * 60_000,
    meta: READ_ON_OPEN,
    enabled: opts.enabled ?? true,
  });
}

/** The signed-in account's details and saved UI preferences (`GET account`). */
export function useAccount(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.account,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/account", { signal })),
    staleTime: 5 * 60_000,
    enabled: opts.enabled ?? true,
  });
}

/** Saves the signed-in account's UI preferences (`PUT account/preferences`), serialised in order. */
export function useSaveAccountPreferences() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AccountPreferences) => {
      // A save still queued behind another when the page signs out or another account signs in
      // is dropped: sent now, it would carry the next session's cookie to the next account.
      const mark = session.mark();
      return serialised("account-preferences", () =>
        session.isCurrent(mark)
          ? unwrap(client.PUT("/api/ui/v1/account/preferences", { body }))
          : Promise.reject(new ApiError(0, "session_changed", "The session changed before this preference was saved.")),
      );
    },
    onSuccess: (view: AccountView) => {
      // A save that ends after an account switch must not stand in for the account signed in now.
      const held = qc.getQueryData<AccountView>(qk.account);
      if (held?.user === view.user && held.provider === view.provider) {
        // A refetch started before the save committed can still return the old preferences.
        void qc.cancelQueries({ queryKey: qk.account, exact: true });
        qc.setQueryData(qk.account, view);
      } else void qc.invalidateQueries({ queryKey: qk.account, exact: true });
    },
  });
}

/**
 * This browser's session (`GET session`): who, since when, and when it ends at the latest. The
 * shell reads it once at startup, so a browser without a session is asked for the password at
 * once (the 401 opens the sign-in: api/session.ts), and again after a sign-in or a password
 * change.
 */
export function useSession(opts: { enabled?: boolean } = {}) {
  const enabled = opts.enabled ?? true;
  return useQuery({
    queryKey: qk.session,
    queryFn: async ({ signal }) => {
      const mark = session.mark();
      const view = await unwrap(client.GET("/api/ui/v1/session", { signal }));
      // Another session than before: another tab replaced the cookie (api/session.ts). A read sent
      // with a cookie replaced since answers for that one: the view of the cookie held now stands,
      // and with none known yet, the read is no answer (its Retry reads for the cookie held now).
      if (noteSessionView(view, mark)) return view;
      const now = session.view();
      if (now) return now;
      throw new ApiError(0, "stale_session_read", "This browser's session changed while it was read. Read it again.");
    },
    staleTime: Infinity,
    retry: false,
    enabled: () => enabled && session.get() === "ok",
  });
}

/** Session dates belong to the current cookie. A confirmed rotation retires the previous
 * view even when the next GET fails and the query still holds its last successful response. */
export function useSessionDetails(opts: { enabled?: boolean } = {}) {
  const query = useSession(opts);
  React.useSyncExternalStore((listener) => session.subscribe(listener), session.generation);
  const view = query.data && session.view();
  return { query, view };
}

/**
 * The settings view. `refetchInterval` polls it while this view's observer is mounted, from the
 * view read last (e.g. the LAN CA tab while core's clock isn't synchronised: no event says when
 * it is).
 */
export function useSettings(opts: { enabled?: boolean; refetchInterval?: (view: SettingsView | undefined) => number | false } = {}) {
  const poll = opts.refetchInterval;
  return useQuery({
    queryKey: qk.settings,
    queryFn: ({ signal }) => fetchSettings(signal),
    enabled: opts.enabled ?? true,
    refetchInterval: poll ? (q) => poll(q.state.data) : undefined,
  });
}


export function fetchSettings(signal?: AbortSignal) {
  return unwrap(client.GET("/api/ui/v1/settings", { signal }));
}

/**
 * The download size cap an import is bounded by (api.md §7), read from the settings
 * (`feeds.max_download_mib`) as an import starts; core's default (core.md §5) when they can't be
 * read, which the refusal then says.
 */
export async function downloadCap(qc: QueryClient): Promise<DownloadCap> {
  // A recovery or reconnect cancels reads in flight (api/events.ts invalidateAll): asked again.
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const s = await qc.query({ queryKey: qk.settings, queryFn: ({ signal }) => fetchSettings(signal), staleTime: 0, retry: false });
      // Left out, core's default applies (settings.rs serde defaults).
      return { bytes: (s.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB) * MIB, fromSettings: true };
    } catch (e) {
      // Unreadable settings: core's default below.
      if (!(e instanceof CancelledError)) break;
    }
  }
  return { bytes: DEFAULT_DOWNLOAD_MIB * MIB, fromSettings: false };
}

const MIB = 1024 * 1024;

/** Core's `409` code for a settings write whose `base_version` is no longer the settings' version (settings.rs, A-50). */
export const SETTINGS_CHANGED = "settings_changed";

/**
 * A settings save core refused because the settings are no longer the ones the form was edited
 * from (`409 settings_changed`: another tab, another admin). Nothing was changed.
 * `current` is the settings view read right after, null when it couldn't be read.
 */
export class StaleSettings extends Error {
  constructor(
    readonly refusal: ApiError,
    readonly current: SettingsView | null,
    readonly refreshError?: unknown,
  ) {
    super("These settings changed since you started editing: reload them or keep your changes, then save again.");
  }
}

type SettingsVersionListener = (prevVersion: string, nextVersion: string) => void;
const settingsVersionListeners = new WeakMap<QueryClient, Set<SettingsVersionListener>>();

function notifySettingsVersionAdvance(qc: QueryClient, prevVersion: string, nextVersion: string) {
  if (prevVersion === nextVersion) return;
  const set = settingsVersionListeners.get(qc);
  if (!set) return;
  for (const listener of set) listener(prevVersion, nextVersion);
}

/**
 * Subscribe to conditional settings saves (`PUT /settings?base_version=...`) on the same
 * QueryClient so sibling editors on the page can advance their pinned `editBaseVersion` without
 * self-conflicting, while real external writes and unconditional overwrites still trigger `409`.
 */
export function useOnSettingsVersionAdvance(onAdvance: SettingsVersionListener) {
  const qc = useQueryClient();
  const latestRef = React.useRef(onAdvance);
  React.useLayoutEffect(() => {
    latestRef.current = onAdvance;
  }, [onAdvance]);
  React.useEffect(() => {
    let set = settingsVersionListeners.get(qc);
    if (!set) {
      set = new Set();
      settingsVersionListeners.set(qc, set);
    }
    const listener: SettingsVersionListener = (prev, next) => latestRef.current(prev, next);
    set.add(listener);
    return () => {
      set.delete(listener);
    };
  }, [qc]);
}

/**
 * Tracks a draft's pinned `base_version` and advances it whenever a sibling conditional save on
 * the same QueryClient moves settings forward, avoiding self-conflicts while keeping external
 * edits detectable.
 */
export function usePinnedSettingsVersion(): [
  string | null,
  React.Dispatch<React.SetStateAction<string | null>>,
] {
  const [pinnedVersion, setPinnedVersion] = React.useState<string | null>(null);
  useOnSettingsVersionAdvance((prev, next) => {
    setPinnedVersion((cur) => (cur === prev ? next : cur));
  });
  return [pinnedVersion, setPinnedVersion];
}

/**
 * Refetches fresh data for a conflict Reload action and only succeeds when fresh data actually
 * arrived, so callers keep the draft and conflict visible when Reload itself fails.
 */
export async function reloadAfterConflict<T>(
  refetch: () => Promise<{ isError: boolean; status: string; data: T | undefined; error: unknown }>,
): Promise<{ ok: true; data: T } | { ok: false; error: unknown }> {
  const res = await refetch();
  if (!res.isError && res.status === "success" && res.data !== undefined) {
    return { ok: true, data: res.data };
  }
  return { ok: false, error: res.error ?? new Error("Could not reload current data.") };
}

async function fetchSettingsAfterConflict(): Promise<{ current: SettingsView | null; refreshError?: unknown }> {
  try {
    return { current: await fetchSettings() };
  } catch (refreshError) {
    return { current: null, refreshError };
  }
}

/**
 * Saves a partial nested settings object, in one write queue for the settings. Core stores one
 * value per key (settings.rs `KEYS`; `crosscheck`, `resolver` and `alerts.delays` are one key
 * each), replaces every key a patch names, and removes the stored value of a key sent as `null`.
 *
 * `baseVersion` is the `version` of the settings the change was decided on: core refuses the
 * write when the settings moved since, whichever key moved (`PUT /settings?base_version=`, `409
 * settings_changed`, checked in the write's own transaction). That refusal is `StaleSettings`
 * with the settings read again. Without `baseVersion` the write is unconditional: for a save that
 * names one key and means it whatever the others hold, and for "Save mine over it".
 * Resolves to core's answer, the settings view after the write.
 */
export function useSaveSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ patch, baseVersion }: { patch: Record<string, unknown>; baseVersion?: string }) =>
      serialised("settings", async () => {
        try {
          return await request<SettingsView | undefined>("PUT", "/settings", { body: patch, query: baseVersion === undefined ? undefined : { base_version: baseVersion } });
        } catch (e) {
          if (e instanceof ApiError && e.status === 409 && e.code === SETTINGS_CHANGED) {
            const { current, refreshError } = await fetchSettingsAfterConflict();
            throw new StaleSettings(e, current, refreshError);
          }
          throw e;
        }
      }),
    // Core answers with the settings as they are now: shown at once, and the next save is based
    // on their version without waiting for a read.
    onSuccess: (view, variables) => {
      if (isSettingsView(view)) {
        qc.setQueryData(qk.settings, view);
        if (variables.baseVersion !== undefined) {
          notifySettingsVersionAdvance(qc, variables.baseVersion, view.version);
        }
      }
    },
    onError: (e) => {
      // What the settings are now, at once: the form says what changed under its draft.
      if (e instanceof StaleSettings && e.current) qc.setQueryData(qk.settings, e.current);
    },
    onSettled: (_data, error) => {
      // On a 409 settings_changed conflict we already attempted an immediate refresh (putting fresh
      // data into the cache on success, or preserving the failed refresh state for explicit Reload).
      if (!(error instanceof StaleSettings)) {
        void qc.invalidateQueries({ queryKey: qk.settings });
      }
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: ["devices"] });
      // The sign-in limits are settings (`web.session_idle`, `web.session_lifetime`), and they
      // apply to open sign-ins at once: what this browser's session says about itself is read again.
      void qc.invalidateQueries({ queryKey: qk.session });
      void qc.invalidateQueries({ queryKey: qk.identity });
      // The delays in effect are part of the alert kinds' catalogue (`alerts.delays`), and
      // enabling/disabling cross-checks reconciles the `crosscheck_paused` alert and queue state.
      void qc.invalidateQueries({ queryKey: qk.alertKinds });
      invalidateAlerts(qc);
      void qc.invalidateQueries({ queryKey: qk.dnssecQueue });
      // Global safety_checks settings change reference bundle findings and bundle safety checks.
      void qc.invalidateQueries({ queryKey: qk.safety_findings_by_reference });
      void qc.invalidateQueries({ queryKey: ["bundles"] });
    },
  });
}

const isSettingsView = (v: unknown): v is SettingsView => v !== null && typeof v === "object" && typeof (v as SettingsView).version === "string" && typeof (v as SettingsView).settings === "object";

/**
 * Core's `409` code for a rotation whose `lanca.rotate_from` is no longer the current root
 * (lanca::rotation `ROOT_CHANGED`, core 07acc1c): another change replaced it.
 */
export const LANCA_ROOT_CHANGED = "lanca_root_changed";

/**
 * A LAN CA rotation refused because the root it named in `lanca.rotate_from` is no longer the
 * current one (core's `409 lanca_root_changed`: another change replaced it). `current` is the
 * settings view read right after (null when it couldn't be read).
 */
export class StaleRoot extends Error {
  constructor(
    readonly refusal: ApiError,
    readonly current: SettingsView | null,
    readonly refreshError?: unknown,
  ) {
    super(refusal.message);
  }
}

/** Core's own `503 unavailable` (web/error.rs `CoreError::Unavailable`; on PUT settings, its clock isn't synchronised). */
export function isCoreUnavailable(e: unknown): boolean {
  return e instanceof ApiError && e.status === 503 && e.code === "unavailable";
}

/**
 * Whether a write's answer was lost, so it may have taken effect: no answer at all (status 0: the
 * connection dropped) or a 5xx other than core's own `503 unavailable` (a proxy's 502, 503 or
 * timeout, or core failing after its commit). Core's refusals (4xx, its 503) change nothing.
 */
export function answerLost(e: unknown): boolean {
  return e instanceof ApiError && (e.status === 0 || (e.status >= 500 && !isCoreUnavailable(e)));
}

/**
 * A LAN CA rotation whose answer was lost (`answerLost`, or a 2xx without the settings view):
 * core may have rotated. `now` is the settings view read right after (null when it couldn't be
 * read either), to judge by the root core has.
 */
export class RotationAnswerLost extends Error {
  constructor(
    readonly lost: ApiError,
    readonly now: SettingsView | null,
  ) {
    super(lost.message);
  }
}

/**
 * Rotates the LAN CA (`POST /lanca/rotate`): replaces the root with optional new `zones` (omit
 * `zones` to keep the current zones while issuing a new root), `from` naming the root the admin
 * decided on, in the settings' write queue. Core's `409` says by its code why:
 * `lanca_root_changed` when that root is no longer the current one (`StaleRoot`), or
 * `settings_changed` when `baseVersion` is stale (`StaleSettings`). An answer lost after core
 * may have committed is `RotationAnswerLost` with the settings read again.
 */
export function useRotateLanca() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ zones, from, baseVersion }: { zones?: string[]; from: string; baseVersion?: string }) =>
      serialised("settings", async () => {
        let lost: ApiError;
        try {
          const body = zones === undefined ? { rotate_from: from } : { rotate_from: from, zones };
          const view = await request<Partial<SettingsView> | undefined>("POST", "/lanca/rotate", {
            body,
            query: baseVersion === undefined ? undefined : { base_version: baseVersion },
          });
          if (typeof view?.lanca?.fingerprint === "string") return view as SettingsView;
          lost = new ApiError(200, "no_view", "Core's answer didn't carry the settings.");
        } catch (e) {
          if (e instanceof ApiError && e.status === 409 && e.code === LANCA_ROOT_CHANGED) {
            const { current, refreshError } = await fetchSettingsAfterConflict();
            throw new StaleRoot(e, current, refreshError);
          }
          if (e instanceof ApiError && e.status === 409 && e.code === SETTINGS_CHANGED) {
            const { current, refreshError } = await fetchSettingsAfterConflict();
            throw new StaleSettings(e, current, refreshError);
          }
          if (!answerLost(e)) throw e;
          lost = e as ApiError;
        }
        throw new RotationAnswerLost(lost, await fetchSettings().catch(() => null));
      }),
    // Core answers with the settings view on the new root: the page has it at once.
    onSuccess: (view) => qc.setQueryData(qk.settings, view),
    onError: (e) => {
      if (e instanceof RotationAnswerLost && e.now) qc.setQueryData(qk.settings, e.now);
      if (e instanceof StaleRoot && e.current) qc.setQueryData(qk.settings, e.current);
      if (e instanceof StaleSettings && e.current) qc.setQueryData(qk.settings, e.current);
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.settings });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.identity });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

/** Instance recovery state and recent recovery operations (`GET instance/recovery`). */
export function useInstanceRecovery(
  opts: {
    enabled?: boolean;
    refetchInterval?: number | false | ((data: RecoveryView | undefined) => number | false);
  } = {},
) {
  const interval = opts.refetchInterval;
  return useQuery({
    queryKey: qk.recovery,
    queryFn: ({ signal }) => request<RecoveryView>("GET", "/instance/recovery", { signal }),
    enabled: opts.enabled ?? true,
    refetchInterval: typeof interval === "function" ? (q) => interval(q.state.data) : interval,
  });
}

/** What uses a configuration object and what it uses (`GET references?kind&id`). */
export function useReferences(kind: RefEntityKind, id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.references(kind, id ?? ""),
    queryFn: ({ signal }) =>
      request<References>("GET", "/references", { query: { kind, id: id ?? "" }, signal }),
    enabled: enabled && Boolean(id),
  });
}

/** Core's `409` code for `PUT secrets/{name}?revision=...` when the secret rotated or was deleted. */
export const SECRET_CHANGED = "secret_changed";

/** A secret write refused because the secret changed or was deleted since it was read. */
export class StaleSecret extends Error {
  constructor(readonly refusal: ApiError) {
    super(refusal.message);
  }
}

/** Creates, rotates, or renames a local secret (`PUT secrets/{name}`). */
export function useSaveSecret() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      name,
      createOnly,
      revision,
      ...body
    }: { name: string; createOnly?: boolean; revision?: string } & SecretValue) =>
      serialised(`secret/${name}`, async () => {
        const query: Record<string, string | boolean> = {};
        if (createOnly) query.create_only = true;
        if (revision !== undefined) query.revision = revision;
        try {
          return await request<SecretMeta>("PUT", `/secrets/${encodeURIComponent(name)}`, {
            body,
            query: Object.keys(query).length > 0 ? query : undefined,
          });
        } catch (e) {
          if (e instanceof ApiError && e.status === 409 && e.code === SECRET_CHANGED) {
            throw new StaleSecret(e);
          }
          throw e;
        }
      }),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["references"] });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
      void qc.invalidateQueries({ queryKey: qk.config("proxies") });
      void qc.invalidateQueries({ queryKey: qk.config("sqs-queues") });
      return qc.invalidateQueries({ queryKey: qk.secrets });
    },
  });
}

/** Deletes a local secret (`DELETE secrets/{name}`). */
export function useDeleteSecret() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) =>
      serialised(`secret/${name}`, () =>
        request<undefined>("DELETE", `/secrets/${encodeURIComponent(name)}`),
      ),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.secrets });
      void qc.invalidateQueries({ queryKey: ["references"] });
      void qc.invalidateQueries({ queryKey: ["unifi"] });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.attention });
    },
  });
}

/** Live poll status for every configured SQS queue (`GET sqs-queue-status`). */
export function useSqsQueueStatuses(enabled = true) {
  return useQuery({
    queryKey: qk.sqsQueueStatuses,
    queryFn: ({ signal }) =>
      fetchAllPages<QueueStatus>((cursor) =>
        request<Page<QueueStatus>>("GET", "/sqs-queue-status", { query: { cursor }, signal }),
      ),
    enabled,
    refetchInterval: 30_000,
  });
}

/** Live poll status for one SQS queue (`GET sqs-queues/{id}/status`). */
export function useSqsQueueStatus(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: qk.sqsQueueStatus(id ?? ""),
    queryFn: ({ signal }) =>
      request<QueueStatus>("GET", `/sqs-queues/${encodeURIComponent(id ?? "")}/status`, { signal }),
    enabled: enabled && Boolean(id),
    refetchInterval: 30_000,
  });
}

/** The configuration's problems. No event announces a change to them: `refetchInterval` reads them again while a view shows them on every page (the top bar). */
export function useConfigIssues(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
    queryKey: qk.issues,
    queryFn: ({ signal }) =>
      // Core answers every issue in one page (no `limit`; next_cursor stays null).
      fetchAllPages<Issue>((cursor) => request<Page<Issue>>("GET", "/config/issues", { query: { cursor }, signal })),
  });
}

export function useSecrets() {
  return useQuery({
    queryKey: qk.secrets,
    queryFn: ({ signal }) =>
      fetchAllPages<SecretView>((cursor) =>
        unwrap(client.GET("/api/ui/v1/secrets", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

/** Maximum time a `GET /jobs` read that gates buffered epoch confirmation may hang before aborting for retry. */
export const JOBS_CONFIRM_TIMEOUT_MS = 15_000;

function createConfirmationDeadline(qc: QueryClient, outerSignal: AbortSignal, controller: AbortController) {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let rejectTimeout: ((err: ApiError) => void) | null = null;
  const timedOut = new Promise<never>((_, reject) => {
    rejectTimeout = reject;
  });
  const clear = () => {
    if (timer === null) return;
    clearTimeout(timer);
    timer = null;
  };
  const fire = () => {
    timer = null;
    if (outerSignal.aborted) return;
    rejectTimeout?.(new ApiError(408, "timeout", "Timed out confirming job queues with core; try again."));
    controller.abort();
  };
  const arm = () => {
    if (outerSignal.aborted || timer !== null || !isJobsConfirmationPending(qc)) return;
    timer = setTimeout(fire, JOBS_CONFIRM_TIMEOUT_MS);
  };
  return { timedOut, arm, clear };
}

async function fetchJobsWithDeadline(qc: QueryClient, signal: AbortSignal) {
  const controller = new AbortController();
  const deadline = createConfirmationDeadline(qc, signal, controller);
  const onAbort = () => {
    deadline.clear();
    controller.abort();
  };
  if (signal.aborted) onAbort();
  else signal.addEventListener("abort", onAbort, { once: true });
  const unsubscribe = subscribeJobsConfirmation(qc, deadline.arm);
  deadline.arm();
  const req = unwrap(client.GET("/api/ui/v1/jobs", { signal: controller.signal }));
  // Prevent unhandled rejections if the confirmation deadline rejects before the aborted transport settles.
  void req.catch(() => undefined);
  try {
    return await Promise.race([req, deadline.timedOut]);
  } finally {
    unsubscribe();
    deadline.clear();
    signal.removeEventListener("abort", onAbort);
  }
}

export function useJobsConfirmationPending(): boolean {
  const qc = useQueryClient();
  return React.useSyncExternalStore(
    (cb) => subscribeJobsConfirmation(qc, cb),
    () => isJobsConfirmationPending(qc),
    () => false,
  );
}

export function useJobs(refetchInterval?: number) {
  return useQuery({
    queryKey: qk.jobs,
    queryFn: async ({ client: qc, signal }) => {
      const readAt = beginJobsHttpRead(qc);
      try {
        const data = await fetchJobsWithDeadline(qc, signal);
        if (signal.aborted) return data;
        return acceptJobsHttpRead(qc, readAt, data);
      } finally {
        endJobsHttpRead(qc, readAt);
      }
    },
    refetchInterval,
    structuralSharing: false,
  });
}
