// Settings → Backup and recovery (decision record 0240): "Back up this instance" downloads a
// backup of the whole instance; "Recover from a backup" explains how to restore offline with
// `picket-core recover` and shows recent recovery and upgrade outcomes from `GET instance/recovery`.
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { download, request } from "@/api/http";
import { qk } from "@/api/queries";
import type { RecoveryOperation, RecoveryView } from "@/api/types";
import { Panel } from "@/components/patterns/page";
import { ErrorState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { formatBytes, formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";

/** The backup download of this page (one at a time): kept while the page moves between tabs, so its progress and Cancel stay reachable. */
interface BackupJob {
  downloading: boolean;
  received: number;
  error: unknown;
  cancelled: boolean;
  doneAt: number | null;
  cancel: (() => void) | null;
}

const IDLE: BackupJob = { downloading: false, received: 0, error: null, cancelled: false, doneAt: null, cancel: null };
let backupJob: BackupJob = IDLE;
const backupListeners = new Set<() => void>();

function setBackupJob(patch: Partial<BackupJob>) {
  backupJob = { ...backupJob, ...patch };
  for (const l of backupListeners) l();
}

function useBackupJob(): BackupJob {
  return React.useSyncExternalStore(
    (cb) => {
      backupListeners.add(cb);
      return () => {
        backupListeners.delete(cb);
      };
    },
    () => backupJob,
  );
}

/** For tests: a page that never downloaded a backup. */
export function resetBackupJob() {
  backupJob = IDLE;
}

/**
 * Downloads a backup. Core writes it as it sends it (its size isn't known ahead), from a
 * snapshot it takes first. Cancel stops the body, which closes the connection: core frees its one
 * backup slot and the snapshot then.
 */
async function startBackup() {
  if (backupJob.downloading) return;
  const ctrl = new AbortController();
  setBackupJob({ downloading: true, received: 0, error: null, cancelled: false, cancel: () => ctrl.abort() });
  try {
    await download("/instance/backup", undefined, `picket-backup-${new Date().toISOString().slice(0, 10)}.tar.zst`, {
      signal: ctrl.signal,
      onProgress: (received) => setBackupJob({ received }),
    });
    setBackupJob({ doneAt: Date.now() });
  } catch (e) {
    if (ctrl.signal.aborted) setBackupJob({ cancelled: true });
    else setBackupJob({ error: e });
  } finally {
    setBackupJob({ downloading: false, cancel: null });
  }
}

/** What a refused request says, in words. */
function refusal(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  return e instanceof Error ? e.message : String(e);
}

function BackupPanel() {
  const job = useBackupJob();
  return (
    <Panel
      title="Back up this instance"
      description="One file with everything needed to recover this instance, as it is now: the configuration with its secrets, the feeds with their stored entries, the bundles and their versions, lookups and verdicts, alerts with their evidence, the change history, this server's identity and the LAN CA."
    >
      <div className="space-y-3">
        <div className="rounded-md border bg-muted/40 p-3 text-body">
          <p className="font-medium">A backup doesn't contain:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            <li>the query log and the charts (a recovered instance starts them anew)</li>
            <li>the browser lists (rebuilt when core starts)</li>
          </ul>
          <p className="mt-2 font-medium text-attention-foreground">
            The file holds this server's private keys, the LAN CA's key and the key that opens the stored secrets. Keep it as private as the server itself, and
            encrypt it where you store it.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" disabled={job.downloading} onClick={() => void startBackup()}>
            {job.downloading ? "Downloading the backup…" : "Download a backup"}
          </Button>
          {job.downloading && (
            <Button type="button" variant="ghost" onClick={() => job.cancel?.()}>
              Cancel the backup
            </Button>
          )}
          {job.downloading && (
            <span className="text-small tabular-nums text-muted-foreground" aria-hidden data-slot="backup-progress">
              {formatBytes(job.received)} so far
            </span>
          )}
          <output className="sr-only">{job.downloading ? "The backup is downloading." : ""}</output>
        </div>
        <p className="text-small text-muted-foreground">
          Core keeps serving while it writes the backup. The page holds the file until the browser saves it; for a very large instance, use{" "}
          <code>picket-core backup</code> on the server instead.
        </p>
        {!job.downloading && job.doneAt !== null && job.error === null && !job.cancelled && (
          <output className="block text-body text-ok-foreground" data-slot="backup-done">
            Backed up at {formatTime(job.doneAt)}. The file is in this browser's downloads.
          </output>
        )}
        {!job.downloading && job.cancelled && (
          <output className="block text-body text-muted-foreground">The backup was cancelled. No file was saved.</output>
        )}
        {job.error !== null && (
          <p role="alert" className="text-body text-attention-foreground" data-slot="backup-error">
            <SafeText>{`The backup failed: ${refusal(job.error)}`}</SafeText>
          </p>
        )}
      </div>
    </Panel>
  );
}

/** What an operation's phase means, in words. */
export function phaseText(op: RecoveryOperation): string {
  if (op.upgrade_to) {
    const version = escapeControl(op.upgrade_to);
    if (op.phase === "completed") return `Core ${version} started successfully.`;
    if (op.phase === "failed") return `Core ${version} failed to start. The previous instance data was restored.`;
    return `Core is starting release ${version}.`;
  }
  switch (op.phase) {
    case "accepted":
      return "The backup was accepted. The next start of core installs it.";
    case "rejected":
      return "The backup was refused. Nothing changed.";
    case "completed":
      return "This instance was recovered from the backup.";
    case "failed":
      // Installed, then rolled back: what it installed went to recovery/failed/. Not installed:
      // the instance stays (or went back to) what it was.
      return op.installed_at
        ? "The recovered instance didn't start, so core went back to the state it had before. What it installed stays on the server (recovery/failed/) for at least 7 days; a start after that tries to remove it."
        : "Core couldn't install the backup, so this instance is as it was.";
    default:
      return "Core is installing the backup.";
  }
}

/** Recent CLI recoveries and core upgrades (`GET instance/recovery`). */
function useRecovery() {
  return useQuery({
    queryKey: qk.recovery,
    queryFn: ({ signal }) => request<RecoveryView>("GET", "/instance/recovery", { signal }),
    refetchInterval: (q) => (q.state.data?.current ? 1000 : false),
  });
}

/** The colour of an operation's phase: done, refused or failed, or under way. */
function phaseTone(phase: RecoveryOperation["phase"]): string {
  if (phase === "completed") return "text-ok-foreground";
  if (phase === "rejected" || phase === "failed") return "text-attention-foreground";
  return "text-foreground";
}

function OperationLine({ op }: Readonly<{ op: RecoveryOperation }>) {
  const tone = phaseTone(op.phase);
  return (
    <li className="space-y-0.5" data-slot="recovery-operation" data-phase={op.phase}>
      <p className={tone}>{phaseText(op)}</p>
      <p className="text-small text-muted-foreground">
        {op.upgrade_to ? "Started" : "Received"} {formatTime(op.received_at)}
        {!op.upgrade_to && ` (${formatBytes(op.archive_bytes)}${op.source === "cli" ? ", from picket-core recover" : ""})`}
        {op.backup ? ` · a backup of ${escapeControl(op.backup.instance_id)} taken ${formatTime(op.backup.created_at)} by core ${escapeControl(op.backup.core_version)}` : ""}
        {op.finished_at ? ` · ended ${formatTime(op.finished_at)}` : ""}
      </p>
      {op.error && (
        <p className="break-words text-small">
          <SafeText>{op.error}</SafeText>
        </p>
      )}
      {op.phase === "completed" && op.previous_kept_until && (
        <p className="text-small text-muted-foreground">
          The state it replaced is kept on the server until at least {formatTime(op.previous_kept_until)} (a start after that tries to remove it), unless
          another recovery replaces it first.
        </p>
      )}
    </li>
  );
}

function RecoverPanel() {
  const status = useRecovery();
  const data = status.data;
  const current = data?.current ?? null;
  return (
    <Panel
      title="Recover from a backup"
      description="Restores run on core's machine or container while core is stopped, using picket-core recover."
    >
      <div className="space-y-3">
        <div className="rounded-md border bg-muted/40 p-3 text-body">
          <p className="font-medium">What a recovery does:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            <li>Core checks the whole file first; a file it refuses changes nothing.</li>
            <li>
              Everything the backup holds replaces what this instance has now, including this server's identity and the LAN CA. The query log and the charts
              start empty.
            </li>
            <li>
              The administrator password stays the one you use now. For each edge the backup knows with the same key, what it reported and the requests and
              temporary allows waiting for it stay too: the edges don't go back in time with core. An edge added or paired again since the backup keeps none
              of that.
            </li>
            <li>
              The state it replaces is kept on the server for 7 days, or until another recovery replaces it. If the restored instance fails to start, core exits
              1 and rolls back to the previous state on the next start.
            </li>
          </ul>
          <p className="mt-2 text-small text-muted-foreground">
            Core recovers only backups made by a release with the same database version. On a fresh host or empty data directory, run{" "}
            <code>picket-core init</code> first (the new instance's admin password is kept).
          </p>
        </div>
        <div className="space-y-2 rounded-md border p-3 text-body">
          <p className="font-medium">How to restore on the server (systemd):</p>
          <pre className="overflow-x-auto rounded bg-muted p-2 font-mono text-small">
            {`sudo systemctl stop picket-core
sudo -u picket-core picket-core recover --data-dir /var/lib/picket-core --archive /path/to/backup.tar.zst
sudo systemctl start picket-core`}
          </pre>
          <p className="text-small text-muted-foreground">
            Use the <code>--data-dir</code> from the unit's <code>ExecStart</code> (default <code>/var/lib/picket-core</code>), and run{" "}
            <code>picket-core recover</code> as the service user (<code>picket-core</code>) with a backup file that user can read; running as <code>root</code>{" "}
            can leave <code>recovery/</code> files inaccessible to the service.
          </p>
          <p className="pt-1 font-medium">How to restore in a container (Docker):</p>
          <pre className="overflow-x-auto rounded bg-muted p-2 font-mono text-small">
            {`docker stop picket-core
docker run --rm -v <data-dir>:/var/lib/picket-core -v /path/to/backup.tar.zst:/backup.tar.zst:ro \\
  picket-core:<version> recover --data-dir /var/lib/picket-core --archive /backup.tar.zst
docker start picket-core`}
          </pre>
          <p className="text-small text-muted-foreground">
            Use a compatible image, the same data volume, and a backup readable by the container user (default UID/GID 7443). The command exits <code>75</code>{" "}
            if core is still running, <code>78</code> if the release is unsupported or blocked or an install was interrupted, and <code>1</code> if the backup
            is refused or an accepted recovery is already pending. Once core starts, check below (or the service logs) to confirm whether the restore succeeded
            or rolled back.
          </p>
        </div>
        {status.isError && <ErrorState error={status.error} onRetry={() => void status.refetch()} />}
        {data && (current || data.recent.length > 0) && (
          <ol className="space-y-3 border-t pt-3 text-body" aria-live="polite">
            {current && <OperationLine op={current} />}
            {data.recent.map((op) => (
              <OperationLine key={op.id} op={op} />
            ))}
          </ol>
        )}
      </div>
    </Panel>
  );
}

export function BackupTab() {
  return (
    <div className="space-y-4">
      <BackupPanel />
      <RecoverPanel />
    </div>
  );
}
