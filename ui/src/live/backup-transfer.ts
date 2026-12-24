import { useEffect, useSyncExternalStore } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { download } from "@/api/http";
import { qk } from "@/api/queries/keys";
import { session } from "@/api/session";
import type { Page } from "../../console/routes";

export type BackupTransferPhase = "idle" | "downloading" | "completed" | "cancelled" | "error";

export interface BackupTransferSnapshot {
  readonly phase: BackupTransferPhase;
  readonly received: number;
  readonly total: number | null;
  readonly statusMessage: string;
  readonly errorMessage: string;
  /** True when a failure occurred while the operator was away from /backup and hasn't been seen or dismissed yet. */
  readonly unseenError: boolean;
}

type AbortReason = "user" | "signed_out" | "expired" | "dataset_replaced" | "unmounted";

interface ActiveTransfer {
  readonly id: number;
  readonly controller: AbortController;
  abortReason: AbortReason | null;
}

interface ShellHooks {
  notify: (message: string) => void;
  invalidateRecovery: () => void;
  isOnBackupPage: () => boolean;
}

const INITIAL_SNAPSHOT: BackupTransferSnapshot = {
  phase: "idle",
  received: 0,
  total: null,
  statusMessage: "",
  errorMessage: "",
  unseenError: false,
};

let snapshot: BackupTransferSnapshot = INITIAL_SNAPSHOT;
let active: ActiveTransfer | null = null;
let nextTransferId = 0;
let datasetReplaced = false;
let shellHooks: ShellHooks | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

function setSnapshot(next: BackupTransferSnapshot) {
  snapshot = next;
  emit();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getBackupTransferSnapshot(): BackupTransferSnapshot {
  return snapshot;
}

const INTERRUPTED_BACKUP_MESSAGE =
  "The backup transfer was interrupted before it finished. No file was saved; try again.";

function formatNoSpaceMessage(rawMessage: string): string {
  const detail = rawMessage.trim();
  if (!detail || detail === "HTTP 507") {
    return "Core does not have enough free disk space on the data volume to snapshot the database.";
  }
  const sentence = detail.charAt(0).toUpperCase() + detail.slice(1);
  return sentence.endsWith(".") ? sentence : `${sentence}.`;
}

function describeApiBackupError(error: ApiError): string {
  if (error.status === 409) {
    return "Another instance backup is already in progress. Wait for it to finish and try again.";
  }
  if (error.status === 507) return formatNoSpaceMessage(error.message);
  if (error.code === "aborted") return INTERRUPTED_BACKUP_MESSAGE;
  // The response had started, so it couldn't say why Core ended it (a damaged file, for one).
  if (error.code === "interrupted") return `${error.message} If it fails again, Core's log says why.`;
  return error.message;
}

export function describeBackupError(error: unknown): string {
  if (error instanceof ApiError) return describeApiBackupError(error);
  if (error instanceof DOMException && error.name === "AbortError") return INTERRUPTED_BACKUP_MESSAGE;
  return errorMessage(error);
}

function abortActive(reason: AbortReason, nextSnapshot: BackupTransferSnapshot | null) {
  if (active) {
    const current = active;
    active = null;
    current.abortReason = reason;
    current.controller.abort();
  }
  if (nextSnapshot !== null) {
    setSnapshot(nextSnapshot);
  }
}

/** Aborts any active transfer and clears state (explicit sign-out or shell unmount). */
export function resetBackupTransfer(reason: AbortReason = "unmounted") {
  datasetReplaced = false;
  abortActive(reason, INITIAL_SNAPSHOT);
}

/** Syncs the active transfer with session transitions immediately, before any trailing chunk can save a file. */
session.subscribe(() => {
  const state = session.get();
  if (state === "signed_out") {
    resetBackupTransfer("signed_out");
  } else if (state === "expired" && active) {
    abortActive("expired", {
      phase: "error",
      received: 0,
      total: null,
      statusMessage: "",
      errorMessage: "Backup download stopped because the session expired. Sign in again to retry.",
      unseenError: false,
    });
  }
});

export function startBackupTransfer(opts?: { notify?: (message: string) => void; onSettled?: () => void }) {
  if (active !== null) return;
  if (session.get() !== "ok") return;
  if (datasetReplaced) {
    setSnapshot({
      phase: "error",
      received: 0,
      total: null,
      statusMessage: "",
      errorMessage: "Core's data was replaced. Reload the page before starting a new backup.",
      unseenError: false,
    });
    return;
  }

  const controller = new AbortController();
  const run: ActiveTransfer = { id: ++nextTransferId, controller, abortReason: null };
  active = run;

  setSnapshot({
    phase: "downloading",
    received: 0,
    total: null,
    statusMessage: "",
    errorMessage: "",
    unseenError: false,
  });

  const settleRecovery = () => {
    if (shellHooks) shellHooks.invalidateRecovery();
    else opts?.onSettled?.();
  };
  const sendToast = (message: string) => {
    if (shellHooks) shellHooks.notify(message);
    else opts?.notify?.(message);
  };

  void download("/instance/backup", undefined, "picket-backup.tar.zst", {
    signal: controller.signal,
    onProgress: (received, total) => {
      if (active?.id !== run.id || run.abortReason !== null) return;
      setSnapshot({
        phase: "downloading",
        received,
        total,
        statusMessage: "",
        errorMessage: "",
        unseenError: false,
      });
    },
  }).then(
    () => {
      if (active?.id !== run.id || run.abortReason !== null) return;
      active = null;
      setSnapshot({
        phase: "completed",
        received: snapshot.received,
        total: snapshot.total,
        statusMessage: "Backup archive received; check your browser downloads to confirm it saved.",
        errorMessage: "",
        unseenError: false,
      });
      sendToast("Backup download requested");
      settleRecovery();
    },
    (error: unknown) => {
      if (active?.id === run.id) active = null;
      const reason = run.abortReason;
      if (reason === "signed_out" || reason === "unmounted" || reason === "expired" || reason === "dataset_replaced") {
        return;
      }
      if (reason === "user") {
        setSnapshot({
          phase: "cancelled",
          received: 0,
          total: null,
          statusMessage: "Backup download cancelled.",
          errorMessage: "",
          unseenError: false,
        });
        if (shellHooks && !shellHooks.isOnBackupPage()) {
          sendToast("Backup download cancelled");
        }
        settleRecovery();
        return;
      }
      const away = shellHooks ? !shellHooks.isOnBackupPage() : false;
      setSnapshot({
        phase: "error",
        received: 0,
        total: null,
        statusMessage: "",
        errorMessage: describeBackupError(error),
        unseenError: away,
      });
      settleRecovery();
    },
  );
}

export function cancelBackupTransfer() {
  if (!active) return;
  active.abortReason = "user";
  active.controller.abort();
}

export function dismissBackupBannerError() {
  if (!snapshot.unseenError) return;
  setSnapshot({ ...snapshot, unseenError: false });
}

export function useBackupTransfer(): BackupTransferSnapshot {
  return useSyncExternalStore(subscribe, getBackupTransferSnapshot, () => INITIAL_SNAPSHOT);
}

/**
 * Shell-level backup transfer lifecycle:
 * - Preserves active transfers across normal in-app navigation.
 * - Warns via `beforeunload` while a backup archive is transferring.
 * - Aborts safely without saving on sign-out, session expiry, dataset replacement, or shell unmount.
 */
export function useBackupTransferShellLifecycle(opts: {
  page: Page;
  datasetReplaced: boolean;
  notify: (message: string) => void;
}) {
  const { page, datasetReplaced: replaced, notify } = opts;
  const qc = useQueryClient();
  const transfer = useBackupTransfer();

  useEffect(() => {
    const hooks: ShellHooks = {
      notify,
      invalidateRecovery: () => {
        void qc.invalidateQueries({ queryKey: qk.recovery });
      },
      isOnBackupPage: () => page === "backup",
    };
    shellHooks = hooks;
    return () => {
      if (shellHooks === hooks) shellHooks = null;
    };
  }, [notify, qc, page]);

  useEffect(() => {
    if (page === "backup" && snapshot.unseenError) {
      dismissBackupBannerError();
    }
  }, [page]);

  useEffect(() => {
    datasetReplaced = replaced;
    if (replaced && active) {
      abortActive("dataset_replaced", {
        phase: "error",
        received: 0,
        total: null,
        statusMessage: "",
        errorMessage: "Backup download stopped because Core's data was replaced. Reload the page before starting a new backup.",
        unseenError: false,
      });
    }
  }, [replaced]);

  useEffect(() => {
    if (transfer.phase !== "downloading") return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [transfer.phase]);

  useEffect(() => () => resetBackupTransfer("unmounted"), []);
}
