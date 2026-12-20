import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { QueryClientProvider, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { isDatasetReplaced, notePageDataset, subscribeDatasetReplaced } from "@/api/dataset";
import { ApiError, errorMessage } from "@/api/errors";
import { resync, useEventStream, type ConnectionState } from "@/api/events";
import { request } from "@/api/http";
import { qk } from "@/api/queries/keys";
import {
  useAccount,
  useIdentity,
  useSaveAccountPreferences,
  useSession,
  useSessionDetails,
} from "@/api/queries/core";
import {
  SKIPPED,
  session,
  signOutWarning,
  withDeadline,
  type SessionMark,
  type SessionState,
  type SessionView,
} from "@/api/session";
import type { AccountView, IdentityInfo } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { useApplyTheme, useBrowserDark, type Theme } from "../../console/shell";
import { formatRetryAfter } from "./write-feedback";

/** Deadline for DELETE /session before treating logout outcome as unconfirmed. */
const SIGN_OUT_TIMEOUT_MS = 10_000;

const COOKIE_OVERFLOW_RECOVERY =
  "Clear this site's cookies in your browser before signing in again. Clearing cookies alone does not end sessions on Core: to end any that remain, sign in and change the admin password, or restart Core.";

class SignOutUnconfirmedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignOutUnconfirmedError";
  }
}

export interface SignOutFailure {
  message: string;
  retryAfter: number | null;
  sessionId: string | null;
  mark: SessionMark;
}

export interface LiveSessionContextValue {
  sessionState: SessionState;
  signedIn: boolean;
  sessionView: SessionView | null;
  sessionQuery: ReturnType<typeof useSession>;
  account: AccountView | undefined;
  accountQuery: ReturnType<typeof useAccount>;
  identity: IdentityInfo | undefined;
  identityQuery: ReturnType<typeof useIdentity>;
  connection: ConnectionState;
  theme: Theme;
  themeChoice: Theme | null;
  setTheme: (next: Theme | null) => Promise<void>;
  themeSaving: boolean;
  themeError: string | null;
  clearThemeError: () => void;
  coreUpdated: string | null;
  datasetReplaced: boolean;
  incompleteSignOut: string | null;
  dismissIncompleteSignOut: () => void;
  signOutPending: boolean;
  signOutFailure: SignOutFailure | null;
  signOut: () => Promise<void>;
  retrySignOut: () => Promise<void>;
  dismissSignOutFailure: () => void;
  toast: string;
  notify: (message: string) => void;
  clearToast: () => void;
}

const LiveSessionContext = createContext<LiveSessionContextValue | null>(null);

export function useLiveSession(): LiveSessionContextValue {
  const ctx = useContext(LiveSessionContext);
  if (!ctx) throw new Error("useLiveSession must be used within LiveProvider");
  return ctx;
}

function resetRootLocation() {
  if (
    typeof window !== "undefined" &&
    (window.location.pathname !== "/" || window.location.search !== "" || window.location.hash !== "")
  ) {
    window.history.replaceState(window.history.state, "", "/");
  }
}

export function clearProtectedCache(qc: QueryClient) {
  void qc.cancelQueries();
  qc.clear();
}

function resolveThemeChoice(
  signedIn: boolean,
  optimisticTheme: Theme | null | undefined,
  serverTheme: Theme | null,
): Theme | null {
  if (!signedIn) return null;
  return optimisticTheme !== undefined ? optimisticTheme : serverTheme;
}

function resolveEffectiveTheme(signedIn: boolean, themeChoice: Theme | null, browserDark: boolean): Theme {
  if (signedIn && themeChoice) return themeChoice;
  return browserDark ? "dark" : "light";
}

function syncAccountQueryOnSwitch(qc: QueryClient, prev: string | null, next: string | null) {
  if (next === null) {
    qc.removeQueries({ queryKey: qk.account, exact: true });
    return;
  }
  if (prev !== null) {
    qc.removeQueries({ queryKey: qk.account, exact: true });
    void qc.invalidateQueries({ queryKey: qk.account, exact: true });
  }
}

function accountMatchesIdentity(
  signedIn: boolean,
  activeIdentity: Pick<SessionView, "provider" | "user"> | null,
  data: AccountView | undefined,
): AccountView | undefined {
  if (!signedIn || !activeIdentity || !data) return undefined;
  return data.user === activeIdentity.user && data.provider === activeIdentity.provider ? data : undefined;
}

function useAccountTheme(
  signedIn: boolean,
  activeIdentity: Pick<SessionView, "provider" | "user"> | null,
  accountQuery: ReturnType<typeof useAccount>,
) {
  const qc = useQueryClient();
  const savePreferences = useSaveAccountPreferences();
  const accountKey = signedIn && activeIdentity ? `${activeIdentity.provider}:${activeIdentity.user}` : null;
  const previousAccountKey = useRef<string | null>(accountKey);
  const [optimisticEntry, setOptimisticEntry] = useState<{ key: string; theme: Theme | null } | null>(null);
  const [themeErrorEntry, setThemeErrorEntry] = useState<{ key: string; message: string } | null>(null);

  useEffect(() => {
    const prev = previousAccountKey.current;
    if (prev === accountKey) return;
    previousAccountKey.current = accountKey;
    syncAccountQueryOnSwitch(qc, prev, accountKey);
  }, [accountKey, qc]);

  const optimisticTheme =
    accountKey !== null && optimisticEntry?.key === accountKey ? optimisticEntry.theme : undefined;
  const themeError =
    accountKey !== null && themeErrorEntry?.key === accountKey ? themeErrorEntry.message : null;

  const account = accountMatchesIdentity(signedIn, activeIdentity, accountQuery.data);
  const serverTheme: Theme | null = account?.theme ?? null;
  const themeChoice = resolveThemeChoice(signedIn, optimisticTheme, serverTheme);
  const browserDark = useBrowserDark();
  const theme = resolveEffectiveTheme(signedIn, themeChoice, browserDark);
  useApplyTheme(theme);

  const themeReq = useRef(0);
  const setTheme = useCallback(
    async (next: Theme | null) => {
      if (!signedIn || accountKey === null) return;
      const reqId = ++themeReq.current;
      setThemeErrorEntry(null);
      setOptimisticEntry({ key: accountKey, theme: next });
      try {
        await savePreferences.mutateAsync({ theme: next });
        if (themeReq.current === reqId) {
          setOptimisticEntry(null);
          setThemeErrorEntry(null);
        }
      } catch (e) {
        if (themeReq.current !== reqId) return;
        setOptimisticEntry(null);
        setThemeErrorEntry({
          key: accountKey,
          message: `Could not save theme preference: ${errorMessage(e)}`,
        });
      }
    },
    [signedIn, accountKey, savePreferences],
  );

  const clearThemeError = useCallback(() => setThemeErrorEntry(null), []);
  const themeSaving = savePreferences.isPending;
  return useMemo(
    () => ({
      account,
      theme,
      themeChoice,
      setTheme,
      themeSaving,
      themeError,
      clearThemeError,
    }),
    [account, theme, themeChoice, setTheme, themeSaving, themeError, clearThemeError],
  );
}

function useIdentityTracking(signedIn: boolean, identity: IdentityInfo | undefined) {
  const qc = useQueryClient();
  const [baseline, setBaseline] = useState<{ version: string; dataset: string | null } | null>(null);
  if (identity && baseline === null) {
    setBaseline({ version: identity.version, dataset: identity.dataset || null });
  }
  const reportedDatasetReplaced = useSyncExternalStore(
    subscribeDatasetReplaced,
    isDatasetReplaced,
    () => false,
  );
  const coreUpdated =
    signedIn && identity && baseline && identity.version !== baseline.version ? identity.version : null;
  const datasetReplaced = Boolean(
    signedIn &&
      (reportedDatasetReplaced ||
        (identity && baseline?.dataset && identity.dataset && identity.dataset !== baseline.dataset)),
  );
  const resyncedDataset = useRef<string | null>(null);
  useEffect(() => {
    if (!identity) return;
    const recorded = notePageDataset(identity.dataset);
    if (
      recorded !== null &&
      identity.dataset &&
      identity.dataset !== recorded &&
      resyncedDataset.current !== identity.dataset
    ) {
      resyncedDataset.current = identity.dataset;
      resync(qc, true);
    }
  }, [identity, qc]);

  return { coreUpdated, datasetReplaced };
}

interface SignOutHandlers {
  qc: QueryClient;
  notify: (message: string) => void;
  setFailure: (failure: SignOutFailure | null) => void;
}

function finishLocalSignOut(qc: QueryClient, setFailure: (failure: SignOutFailure | null) => void) {
  setFailure(null);
  session.set("signed_out");
  clearProtectedCache(qc);
  resetRootLocation();
}

function refreshSwitchedSession(qc: QueryClient, notify: (message: string) => void) {
  notify("Another tab already signed in to a different session.");
  void session.confirm();
  void qc.invalidateQueries({ queryKey: qk.session });
  void qc.invalidateQueries({ queryKey: qk.account });
}

async function handleUnconfirmedSignOut(
  targetId: string | null,
  mark: SessionMark,
  fromNamedRetry: boolean,
  { qc, notify, setFailure }: SignOutHandlers,
) {
  setFailure(null);
  const confirmed = await session.confirm();
  if (confirmed === "ended") {
    finishLocalSignOut(qc, setFailure);
    return;
  }
  if (confirmed === "ok") {
    if (fromNamedRetry) {
      refreshSwitchedSession(qc, notify);
    } else {
      notify("This browser is still signed in. Try logging out again.");
      void qc.invalidateQueries({ queryKey: qk.session });
      void qc.invalidateQueries({ queryKey: qk.account });
    }
    return;
  }
  setFailure({
    message: "Core could not confirm whether this session ended. Try again.",
    retryAfter: null,
    sessionId: targetId,
    mark,
  });
}

// Matches Core's MAX_PRESENTED cookie-overflow 400 messages in apps/picket-core/src/web/session.rs.
function isCookieOverflowError(err: ApiError): boolean {
  return err.status === 400 && err.code === "bad_request" && /too many session cookies/i.test(err.message);
}

async function handleSignOutApiError(
  err: ApiError,
  targetId: string | null,
  mark: SessionMark,
  named: boolean,
  handlers: SignOutHandlers,
) {
  const { qc, notify, setFailure } = handlers;
  if (isCookieOverflowError(err)) {
    const base = err.message.replace(/\.$/, "");
    if (named) {
      const noEnded = /nothing was signed out/i.test(base) ? "" : " No sessions were ended.";
      setFailure({
        message: `${base}.${noEnded} ${COOKIE_OVERFLOW_RECOVERY}`,
        retryAfter: null,
        sessionId: targetId,
        mark,
      });
      return;
    }
    signOutWarning.set(`${base}. ${COOKIE_OVERFLOW_RECOVERY}`);
    finishLocalSignOut(qc, setFailure);
    return;
  }
  if (err.status === 409 && err.code === "session_mismatch") {
    setFailure(null);
    refreshSwitchedSession(qc, notify);
    return;
  }
  if (err.status === 409 && err.code === "session_unconfirmed") {
    await handleUnconfirmedSignOut(targetId, mark, true, handlers);
    return;
  }
  const wait = formatRetryAfter(err.retryAfter);
  const message = wait ? `${err.message.replace(/\.$/, "")}. Try again in ${wait}.` : err.message;
  setFailure({ message, retryAfter: err.retryAfter, sessionId: targetId, mark });
}

function isSignOutFailureCurrent(failure: SignOutFailure | null, sessionState: SessionState): boolean {
  if (!failure || sessionState !== "ok" || !session.isCurrent(failure.mark)) return false;
  const currentView = session.view();
  return !(failure.sessionId !== null && currentView !== null && currentView.id !== failure.sessionId);
}

async function sendSignOutRequest(namedSessionId?: string): Promise<void> {
  const abort = new AbortController();
  const req = (async () => {
    const res = await request<Response>("DELETE", "/session", {
      query: namedSessionId ? { session: namedSessionId } : undefined,
      notesSession: false,
      raw: true,
      signal: abort.signal,
    });
    if (res.status !== 204) {
      await res.text().catch(() => undefined);
      throw new SignOutUnconfirmedError(
        "Sign-out returned an unexpected response. Core may still consider this browser signed in.",
      );
    }
  })();
  await withDeadline(
    req,
    SIGN_OUT_TIMEOUT_MS,
    () =>
      new SignOutUnconfirmedError(
        "Sign-out did not get an answer in time. Core may still consider this browser signed in.",
      ),
    () => abort.abort(),
  );
}

interface SignOutRetryTarget {
  sessionId: string;
  mark: SessionMark;
}

function isRetryTargetStillCurrent(retry: SignOutRetryTarget): boolean {
  if (!session.isCurrent(retry.mark)) return false;
  const currentView = session.view();
  return currentView === null || currentView.id === retry.sessionId;
}

async function handleSignOutError(
  error: unknown,
  targetId: string | null,
  mark: SessionMark,
  named: boolean,
  handlers: SignOutHandlers,
) {
  if (error instanceof ApiError) {
    await handleSignOutApiError(error, targetId, mark, named, handlers);
    return;
  }
  handlers.setFailure({
    message: errorMessage(error),
    retryAfter: null,
    sessionId: targetId,
    mark,
  });
}

function useSignOut(sessionState: SessionState, notify: (message: string) => void) {
  const qc = useQueryClient();
  const [signOutPending, setSignOutPending] = useState(false);
  const [rawSignOutFailure, setRawSignOutFailure] = useState<SignOutFailure | null>(null);

  useSyncExternalStore(
    (cb) => session.subscribe(cb),
    () => session.generation(),
    () => 0,
  );
  const signOutFailure = isSignOutFailureCurrent(rawSignOutFailure, sessionState) ? rawSignOutFailure : null;
  if (
    rawSignOutFailure &&
    ((sessionState === "ok" && !signOutFailure) ||
      (sessionState === "signed_out" && rawSignOutFailure.sessionId === null))
  ) {
    setRawSignOutFailure(null);
  }

  // If the operator requested explicit logout, got an unconfirmed error, and a subsequent 401
  // confirms the session ended, finish explicit sign-out so drafts and protected cache are cleared.
  useEffect(() => {
    if (!rawSignOutFailure) return;
    if (sessionState === "expired" || (sessionState === "signed_out" && rawSignOutFailure.sessionId !== null)) {
      finishLocalSignOut(qc, setRawSignOutFailure);
    }
  }, [rawSignOutFailure, sessionState, qc]);

  const runSignOut = useCallback(
    async (retry?: SignOutRetryTarget) => {
      if (signOutPending) return;
      const named = retry !== undefined;
      let dispatchMark = retry?.mark ?? session.mark();
      let dispatchSessionId: string | null = retry?.sessionId ?? null;
      setSignOutPending(true);
      try {
        const result = await session.changeCookie(
          async () => {
            if (!retry) {
              dispatchMark = session.mark();
              dispatchSessionId = session.view()?.id ?? null;
            }
            await sendSignOutRequest(retry?.sessionId);
          },
          () => finishLocalSignOut(qc, setRawSignOutFailure),
          retry ? () => isRetryTargetStillCurrent(retry) : undefined,
        );
        if (result === SKIPPED) return;
      } catch (e) {
        await handleSignOutError(e, dispatchSessionId, dispatchMark, named, {
          qc,
          notify,
          setFailure: setRawSignOutFailure,
        });
      } finally {
        setSignOutPending(false);
      }
    },
    [qc, signOutPending, notify],
  );

  const signOut = useCallback(() => runSignOut(), [runSignOut]);
  const retrySignOut = useCallback(async () => {
    if (!signOutFailure || signOutPending) return;
    if (!signOutFailure.sessionId) {
      setSignOutPending(true);
      try {
        await handleUnconfirmedSignOut(null, signOutFailure.mark, false, {
          qc,
          notify,
          setFailure: setRawSignOutFailure,
        });
      } finally {
        setSignOutPending(false);
      }
      return;
    }
    await runSignOut({ sessionId: signOutFailure.sessionId, mark: signOutFailure.mark });
  }, [qc, notify, runSignOut, signOutFailure, signOutPending]);
  const dismissSignOutFailure = useCallback(() => setRawSignOutFailure(null), []);

  return useMemo(
    () => ({ signOutPending, signOutFailure, signOut, retrySignOut, dismissSignOutFailure }),
    [signOutPending, signOutFailure, signOut, retrySignOut, dismissSignOutFailure],
  );
}

function LiveSessionInner({ children }: Readonly<{ children: ReactNode }>) {
  const qc = useQueryClient();
  const sessionState = useSyncExternalStore(
    (cb) => session.subscribe(cb),
    () => session.get(),
    () => "ok" as const,
  );
  const incompleteSignOut = useSyncExternalStore(
    (cb) => signOutWarning.subscribe(cb),
    () => signOutWarning.get(),
    () => null,
  );
  const { query: sessionQuery, view: rawSessionView } = useSessionDetails({
    enabled: sessionState === "ok",
  });
  const sessionView = rawSessionView ?? null;
  const signedIn = sessionState === "ok" && sessionQuery.data !== undefined;
  const activeIdentity = sessionView ?? sessionQuery.data ?? null;
  const currentSessionId = activeIdentity?.id ?? null;

  const prevSessionIdRef = useRef<string | null>(null);
  const hadAuthenticatedSessionRef = useRef(false);
  const needsProtectedRefreshRef = useRef(false);

  useLayoutEffect(() => {
    if (sessionState === "ok" && currentSessionId !== null) {
      hadAuthenticatedSessionRef.current = true;
    }
  }, [sessionState, currentSessionId]);

  useLayoutEffect(() => {
    if (sessionState === "signed_out") {
      const hadSession = hadAuthenticatedSessionRef.current;
      hadAuthenticatedSessionRef.current = false;
      prevSessionIdRef.current = null;
      needsProtectedRefreshRef.current = true;
      clearProtectedCache(qc);
      if (hadSession) resetRootLocation();
    }
  }, [sessionState, qc]);

  useEffect(() => {
    if (sessionState !== "ok") {
      needsProtectedRefreshRef.current = true;
      return;
    }
    if (currentSessionId === null) return;
    const prevId = prevSessionIdRef.current;
    prevSessionIdRef.current = currentSessionId;
    const replacedSession = prevId !== null && prevId !== currentSessionId;
    if (needsProtectedRefreshRef.current || replacedSession) {
      const recoveringFromOut = needsProtectedRefreshRef.current && prevId !== null;
      needsProtectedRefreshRef.current = false;
      const nonSession = { predicate: (q: { queryKey: readonly unknown[] }) => q.queryKey[0] !== qk.session[0] };
      if (recoveringFromOut) {
        void qc.cancelQueries(nonSession, { silent: true }).then(() => qc.invalidateQueries(nonSession));
      } else {
        void qc.invalidateQueries(nonSession);
      }
    }
  }, [sessionState, currentSessionId, qc]);

  const connection = useEventStream(signedIn);
  const accountQuery = useAccount({ enabled: signedIn });
  const identityQuery = useIdentity({ enabled: signedIn });

  const [toast, setToast] = useState("");
  const notify = useCallback((message: string) => setToast(message), []);
  const clearToast = useCallback(() => setToast(""), []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(""), 3500);
    return () => clearTimeout(timer);
  }, [toast]);

  const themeState = useAccountTheme(signedIn, activeIdentity, accountQuery);
  const identity = signedIn ? identityQuery.data : undefined;
  const { coreUpdated, datasetReplaced } = useIdentityTracking(signedIn, identity);
  const signOutState = useSignOut(sessionState, notify);
  const dismissIncompleteSignOut = useCallback(() => signOutWarning.set(null), []);

  const value = useMemo<LiveSessionContextValue>(
    () => ({
      sessionState,
      signedIn,
      sessionView,
      sessionQuery,
      account: themeState.account,
      accountQuery,
      identity,
      identityQuery,
      connection,
      theme: themeState.theme,
      themeChoice: themeState.themeChoice,
      setTheme: themeState.setTheme,
      themeSaving: themeState.themeSaving,
      themeError: themeState.themeError,
      clearThemeError: themeState.clearThemeError,
      coreUpdated,
      datasetReplaced,
      incompleteSignOut,
      dismissIncompleteSignOut,
      ...signOutState,
      toast,
      notify,
      clearToast,
    }),
    [
      sessionState,
      signedIn,
      sessionView,
      sessionQuery,
      themeState,
      accountQuery,
      identity,
      identityQuery,
      connection,
      coreUpdated,
      datasetReplaced,
      incompleteSignOut,
      dismissIncompleteSignOut,
      signOutState,
      toast,
      notify,
      clearToast,
    ],
  );

  return <LiveSessionContext.Provider value={value}>{children}</LiveSessionContext.Provider>;
}

export function LiveProvider({ queryClient, children }: Readonly<{ queryClient?: QueryClient; children: ReactNode }>) {
  const [defaultClient] = useState(() => queryClient ?? makeQueryClient());
  const qc = queryClient ?? defaultClient;
  return (
    <QueryClientProvider client={qc}>
      <LiveSessionInner>{children}</LiveSessionInner>
    </QueryClientProvider>
  );
}
