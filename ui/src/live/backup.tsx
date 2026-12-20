import { useState, type ReactNode } from "react";
import { ArchiveArrowUp, Download, History, Terminal } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useInstanceRecovery } from "@/api/queries/core";
import type { RecoveryOperation } from "@/api/types";
import { formatBytes, formatNumber } from "@/lib/format";
import { OFFLINE_BACKUP_COMMAND, offlineRecoveryCommand } from "@/lib/recovery";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { FactList, Note, State, type FactRow } from "../../console/primitives";
import type { Go, Page } from "../../console/routes";
import { timestamp } from "../../console/time";
import {
  cancelBackupTransfer,
  dismissBackupBannerError,
  startBackupTransfer,
  useBackupTransfer,
  useBackupTransferShellLifecycle,
  type BackupTransferSnapshot,
} from "./backup-transfer";
import { useLiveSession } from "./provider";

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

function isUpgradeOperation(op: RecoveryOperation): boolean {
  return op.source === "upgrade" || Boolean(op.upgrade_to);
}

function formatRelease(version: string): string {
  const clean = escapeControl(version);
  return clean.startsWith("v") ? clean : `v${clean}`;
}

function operationTitle(op: RecoveryOperation): string {
  if (isUpgradeOperation(op)) {
    return op.upgrade_to ? `Release upgrade to ${formatRelease(op.upgrade_to)}` : "Release upgrade";
  }
  if (op.source === "cli") return "Offline archive recovery";
  return `Recovery (${escapeControl(op.source)})`;
}

function outcomeBadge(op: RecoveryOperation): { label: string; tone: string } {
  switch (op.phase) {
    case "completed":
      return { label: "Completed", tone: "green" };
    case "rejected":
      return { label: "Rejected", tone: "red" };
    case "failed":
      return op.installed_at
        ? { label: "Rolled back", tone: "red" }
        : { label: "Failed before install", tone: "red" };
    case "accepted":
      return { label: "Accepted", tone: "amber" };
    case "installing":
      return { label: "Installing", tone: "amber" };
    case "starting":
      return { label: "Starting", tone: "amber" };
    case "rolling_back":
      return { label: "Rolling back", tone: "amber" };
  }
}

function outcomeSummary(op: RecoveryOperation): string {
  const upgrade = isUpgradeOperation(op);
  switch (op.phase) {
    case "completed":
      return upgrade
        ? "Automatic release upgrade confirmed at startup."
        : "Restored instance confirmed at startup.";
    case "rejected":
      return "Archive was rejected during offline validation; nothing changed.";
    case "failed":
      if (!op.installed_at) {
        return upgrade
          ? "Upgrade failed before installation completed; Core stayed on the previous instance."
          : "Recovery failed before installation completed; Core stayed on the previous instance.";
      }
      return upgrade
        ? "First start failed after upgrading; Core rolled back to the previous instance and blocked automatic retries of this release."
        : "First start failed after installation; Core automatically rolled back to the previous instance.";
    case "accepted":
      return "Validated archive staged; the next start of Core installs it. Offline edits such as reset-listeners and edges add are refused until then.";
    case "installing":
      return "Installation is in progress or was interrupted; start a compatible Core to finish recovery.";
    case "starting":
      return "Installed and awaiting startup confirmation; changes are paused until listeners and the database writer are ready.";
    case "rolling_back":
      return "Rolling back to the previous instance after an unconfirmed start.";
  }
}

function addDaysIso(iso: string | null | undefined, days: number): string | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms + days * (SEVEN_DAYS_MS / 7)).toISOString();
}

function retentionNote(op: RecoveryOperation): ReactNode {
  const upgrade = isUpgradeOperation(op);
  if (op.previous_kept_until) {
    return (
      <>
        Previous state (<code>recovery/previous/{escapeControl(op.id)}</code>) kept until{" "}
        {timestamp(op.previous_kept_until, undefined, { inline: true })} (
        {upgrade ? "72 h upgrade retention" : "7-day restore retention"}).
      </>
    );
  }
  if (op.phase === "failed" && op.installed_at) {
    if (upgrade) {
      return (
        <>
          No failed copy is kept on disk. Fix the startup cause and run <code>picket-core retry-upgrade</code> to
          allow this release to retry.
        </>
      );
    }
    const keptUntil = addDaysIso(op.finished_at, 7);
    return (
      <>
        Failed copy (<code>recovery/failed/{escapeControl(op.id)}</code>) kept for 7 days
        {keptUntil ? (
          <>
            {" "}
            (until {timestamp(keptUntil, undefined, { inline: true })})
          </>
        ) : null}
        .
      </>
    );
  }
  if (op.phase === "completed") {
    return "Previous state copy has already been retired.";
  }
  return null;
}

function backupProvenanceSummary(op: RecoveryOperation): ReactNode {
  if (op.backup) {
    const b = op.backup;
    return (
      <>
        Backup from instance <code>{escapeControl(b.instance_id)}</code> (Core{" "}
        {escapeControl(b.core_version)}, taken {timestamp(b.created_at, undefined, { inline: true })}) ·{" "}
        {formatNumber(b.files)} files ({formatBytes(b.bytes)})
        {op.archive_bytes > 0 ? ` · ${formatBytes(op.archive_bytes)} archive` : ""}
      </>
    );
  }
  if (op.archive_bytes > 0) {
    return `Archive size: ${formatBytes(op.archive_bytes)}`;
  }
  return null;
}

function buildCurrentOperationRows(op: RecoveryOperation): FactRow[] {
  const upgrade = isUpgradeOperation(op);
  const rows: FactRow[] = [
    { key: "id", label: "Operation ID", value: <code>{escapeControl(op.id)}</code> },
    {
      key: "source",
      label: "Type",
      value: upgrade
        ? op.upgrade_to
          ? `Automatic release upgrade (${formatRelease(op.upgrade_to)})`
          : "Automatic release upgrade"
        : op.source === "cli"
          ? "Offline CLI archive recovery"
          : escapeControl(op.source),
    },
  ];
  if (op.backup) {
    rows.push({
      key: "backup",
      label: "Backup source",
      value: (
        <>
          <code>{escapeControl(op.backup.instance_id)}</code> · Core {escapeControl(op.backup.core_version)} · taken{" "}
          {timestamp(op.backup.created_at, undefined, { inline: true })}
        </>
      ),
    });
    rows.push({
      key: "contents",
      label: "Backup contents",
      value: `${formatNumber(op.backup.files)} files (${formatBytes(op.backup.bytes)})${
        op.archive_bytes > 0 ? ` · ${formatBytes(op.archive_bytes)} archive` : ""
      }`,
    });
    if (op.backup.fingerprint) {
      rows.push({
        key: "fingerprint",
        label: "Backup identity",
        value: <code>{escapeControl(op.backup.fingerprint)}</code>,
      });
    }
  } else if (op.archive_bytes > 0) {
    rows.push({ key: "archive_bytes", label: "Archive size", value: formatBytes(op.archive_bytes) });
  }
  rows.push({
    key: "received_at",
    label: upgrade ? "Started" : "Received",
    value: timestamp(op.received_at, undefined, { inline: true }),
  });
  if (op.accepted_at) {
    rows.push({
      key: "accepted_at",
      label: "Accepted",
      value: timestamp(op.accepted_at, undefined, { inline: true }),
    });
  }
  if (op.installed_at) {
    rows.push({
      key: "installed_at",
      label: "Installed",
      value: timestamp(op.installed_at, undefined, { inline: true }),
    });
  }
  rows.push({
    key: "updated_at",
    label: "Last updated",
    value: timestamp(op.updated_at, undefined, { inline: true }),
  });
  if (op.dataset) {
    rows.push({ key: "dataset", label: "Target dataset", value: <code>{escapeControl(op.dataset)}</code> });
  }
  return rows;
}

function OperationHistoryRow({ op }: Readonly<{ op: RecoveryOperation }>) {
  const badge = outcomeBadge(op);
  const provenance = backupProvenanceSummary(op);
  const retention = retentionNote(op);
  const upgrade = isUpgradeOperation(op);

  return (
    <div className="admin-line">
      <div>
        <div>
          <strong>{operationTitle(op)}</strong> · <code>{escapeControl(op.id)}</code> ·{" "}
          {timestamp(op.finished_at ?? op.updated_at, undefined, { inline: true })}
        </div>
        <p>{outcomeSummary(op)}</p>
        {op.error && <p>{escapeControl(op.error)}</p>}
        {provenance && <small>{provenance}</small>}
        <div>
          <small>
            {upgrade ? "Started " : "Received "}
            {timestamp(op.received_at, undefined, { inline: true })}
            {op.accepted_at ? (
              <>
                {" "}
                · Accepted {timestamp(op.accepted_at, undefined, { inline: true })}
              </>
            ) : null}
            {op.installed_at ? (
              <>
                {" "}
                · Installed {timestamp(op.installed_at, undefined, { inline: true })}
              </>
            ) : null}
            {op.dataset ? (
              <>
                {" "}
                · Dataset <code>{escapeControl(op.dataset)}</code>
              </>
            ) : null}
          </small>
        </div>
        {retention && (
          <div>
            <small>{retention}</small>
          </div>
        )}
      </div>
      <State tone={badge.tone}>{badge.label}</State>
    </div>
  );
}

export function hasVisibleBackupBanner(page: Page, transfer: BackupTransferSnapshot): boolean {
  return (
    page !== "backup" &&
    (transfer.phase === "downloading" || (transfer.phase === "error" && transfer.unseenError))
  );
}

/** Connects the shell's session, dataset, and toast hooks to the persistent backup transfer controller. */
export function useLiveBackupTransferLifecycle(page: Page) {
  const { sessionState, datasetReplaced, notify } = useLiveSession();
  useBackupTransferShellLifecycle({ page, sessionState, datasetReplaced, notify });
}

/** Compact shell-level banner shown when a backup transfer is running (or failed unseen) while away from /backup. */
export function BackupTransferBanner({ page, go }: Readonly<{ page: Page; go: Go }>) {
  const transfer = useBackupTransfer();
  if (page === "backup") return null;

  if (transfer.phase === "downloading") {
    return (
      <div aria-live="polite">
        <Note
          title="Instance backup downloading"
          action={
            <a className="text-link" {...go.link("backup")}>
              Open Backup
            </a>
          }
        >
          <p>
            Received {formatBytes(transfer.received)}
            {transfer.total != null ? ` of ${formatBytes(transfer.total)}` : ""}… Keep this tab open until the
            transfer finishes.
          </p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={cancelBackupTransfer}>
              Cancel
            </button>
          </div>
        </Note>
      </div>
    );
  }

  if (transfer.phase === "error" && transfer.unseenError) {
    return (
      <div role="alert">
        <Note
          severity="critical"
          title="Backup download failed"
          action={
            <button type="button" className="text-link" onClick={dismissBackupBannerError}>
              Dismiss
            </button>
          }
        >
          <p>{transfer.errorMessage}</p>
          <div className="live-banner-actions">
            <a className="action secondary" {...go.link("backup")}>
              Open Backup
            </a>
          </div>
        </Note>
      </div>
    );
  }

  return null;
}

export function LiveBackupPage() {
  const { notify, datasetReplaced } = useLiveSession();
  const transfer = useBackupTransfer();
  const recoveryQuery = useInstanceRecovery({
    refetchInterval: (data) => (data?.current ? 5_000 : false),
  });
  const [container, setContainer] = useState(false);

  const downloading = transfer.phase === "downloading";
  const command = offlineRecoveryCommand(container);
  const recovery = recoveryQuery.data;
  const recent = recovery?.recent ?? [];

  function handleStartBackup() {
    startBackupTransfer({
      notify,
      onSettled: () => {
        void recoveryQuery.refetch();
      },
    });
  }

  return (
    <div className="live-scroll admin-scroll">
      <div className="browser-integration admin-page">
        <section>
          <h2>
            <ArchiveArrowUp size={16} />
            Instance backup
          </h2>
          <p>
            Downloads a compressed <code>.tar.zst</code> snapshot of Core's database, instance identity, LAN CA,
            configuration, encrypted secrets, feeds, bundles, alerts, and evidence without stopping Core.
          </p>
          <Note severity="warning" title="Archive is unencrypted">
            <p>
              The <code>.tar.zst</code> file itself is unencrypted and carries <code>secrets.key</code> alongside the
              encrypted secrets it decrypts, plus Core's identity private key and the LAN CA private key. Keep it as
              private as Core's data directory and encrypt it at rest (for example with <code>age</code>) before
              storing or copying it off-host.
            </p>
          </Note>
          <FactList
            rows={[
              {
                label: "Excluded from backups",
                value: (
                  <>
                    Query logs (<code>logs/</code>) and log-progress tables, metrics (<code>metrics.db</code>),
                    generated browser lists (<code>lists/</code>) and Suricata lists (rebuilt automatically at start),
                    temporary/staged/recovery files (<code>tmp/</code>, <code>staging/</code>,{" "}
                    <code>recovery/</code>), <code>initial-password</code>, and the separate local UniFi icon
                    catalogue (<code>unifi-icons/</code>; repopulate on a fresh host with{" "}
                    <code>scripts/unifi-icons.py</code> per <code>docs/unifi-controller.md</code>).
                  </>
                ),
              },
              {
                label: "Large instances",
                value: (
                  <>
                    Browser downloads buffer the archive in memory/storage before handing it to your browser's
                    downloads manager. For large instances, stop Core and write the archive directly to disk with{" "}
                    <code>{OFFLINE_BACKUP_COMMAND}</code>.
                  </>
                ),
              },
            ]}
          />
          <div className="row">
            <button
              type="button"
              className="action primary"
              disabled={downloading || datasetReplaced}
              onClick={handleStartBackup}
            >
              <Download size={15} />
              {downloading ? "Downloading backup…" : "Download backup"}
            </button>
            {downloading && (
              <button type="button" className="action secondary" onClick={cancelBackupTransfer}>
                Cancel
              </button>
            )}
          </div>
          {downloading && (
            <output>
              Received {formatBytes(transfer.received)}
              {transfer.total != null ? ` of ${formatBytes(transfer.total)}` : ""}… You can navigate within Picket
              while this download runs; keep this tab open until it finishes.
            </output>
          )}
          {transfer.statusMessage && !downloading && <output>{transfer.statusMessage}</output>}
          {transfer.errorMessage && !downloading && (
            <div role="alert">
              <Note
                severity="critical"
                title="Backup download failed"
                action={
                  !datasetReplaced ? (
                    <button type="button" className="text-link" onClick={handleStartBackup}>
                      Retry
                    </button>
                  ) : undefined
                }
              >
                <p>{transfer.errorMessage}</p>
              </Note>
            </div>
          )}
        </section>

        <section>
          <h2>
            <History size={16} />
            Recovery history
          </h2>
          {recoveryQuery.isPending && !recovery && <p>Loading recovery history…</p>}
          {recoveryQuery.isError && !recovery && (
            <div role="alert">
              <Note
                severity="warning"
                title="Could not load recovery history"
                action={
                  <button type="button" className="text-link" onClick={() => void recoveryQuery.refetch()}>
                    Retry
                  </button>
                }
              >
                <p>{errorMessage(recoveryQuery.error)}</p>
              </Note>
            </div>
          )}
          {recoveryQuery.isError && recovery && (
            <div role="alert">
              <Note
                severity="warning"
                title="Recovery history may be out of date"
                action={
                  <button
                    type="button"
                    className="text-link"
                    disabled={recoveryQuery.isFetching}
                    onClick={() => void recoveryQuery.refetch()}
                  >
                    Retry
                  </button>
                }
              >
                <p>
                  Could not refresh recovery history: {errorMessage(recoveryQuery.error)}. Showing the last cached
                  state.
                </p>
              </Note>
            </div>
          )}
          {recovery && (
            <>
              <FactList
                rows={[
                  { label: "Active dataset", value: recovery.dataset ? escapeControl(recovery.dataset) : "—" },
                  {
                    label: "Active operation",
                    value: recovery.current
                      ? `${operationTitle(recovery.current)} · ${outcomeBadge(recovery.current).label}`
                      : "None",
                  },
                ]}
              />
              {recovery.current && (
                <div className="run-detail">
                  <div className="note-heading">
                    <strong>{operationTitle(recovery.current)}</strong>
                    <State tone={outcomeBadge(recovery.current).tone}>{outcomeBadge(recovery.current).label}</State>
                  </div>
                  <p>{outcomeSummary(recovery.current)}</p>
                  {recovery.current.error && <p>{escapeControl(recovery.current.error)}</p>}
                  <FactList rows={buildCurrentOperationRows(recovery.current)} />
                </div>
              )}
              {recent.length === 0 ? (
                <p>
                  {recovery.current
                    ? "No finished recoveries or automatic upgrades yet. The active operation above will move to history once it finishes."
                    : "No recoveries or automatic upgrades have run on this data directory yet."}
                </p>
              ) : (
                <div className="recovery-history-list">
                  {recent.map((op) => (
                    <OperationHistoryRow key={op.id} op={op} />
                  ))}
                </div>
              )}
            </>
          )}
        </section>

        <section>
          <h2>
            <Terminal size={16} />
            Offline recovery
          </h2>
          <p>
            Restores run offline with Core stopped (there is no browser upload restore). Use a Core release with the
            same database schema version. On a fresh host, initialize the data directory first with{" "}
            <code>picket-core init</code>
            {container ? " (owned by container UID/GID 7443:7443 by default)" : ""}.
          </p>
          <fieldset className="segments" aria-label="Installation">
            {(["Systemd", "Docker"] as const).map((name, i) => (
              <button
                key={name}
                type="button"
                aria-pressed={container === (i === 1)}
                onClick={() => setContainer(i === 1)}
              >
                {name}
              </button>
            ))}
          </fieldset>
          <p>
            {container ? (
              <>
                Replace <code>&lt;data-dir&gt;</code>, the archive path, and <code>&lt;version&gt;</code> with your
                host paths and matching image tag. Ensure the mounted data directory and archive are readable by the
                container user (UID/GID <code>7443:7443</code> by default).
              </>
            ) : (
              <>
                Replace the example paths if needed. Run <code>recover</code> as the <code>picket-core</code> service
                user, and ensure that account can read the archive.
              </>
            )}
          </p>
          <CopyValue key={container ? "docker" : "systemd"} label="Copy recovery commands" value={command} />
          <FactList
            rows={[
              {
                label: "Archive refused",
                value: (
                  <>
                    Core starts only if <code>recover</code> accepts the archive (exit <code>0</code>).{" "}
                    <code>recover</code> exits <code>1</code> when the archive is refused or another recovery is
                    pending, <code>75</code> while Core is running, and <code>78</code> if the release is unsupported,
                    blocked after a rolled-back upgrade, or a previous install was interrupted. If the archive is
                    refused, leave Core stopped, check the error output, and fix the archive or release mismatch
                    before retrying — or start the existing instance explicitly if you decide not to restore.
                  </>
                ),
              },
              {
                label: "Accepted, awaiting startup",
                value: (
                  <>
                    An accepted archive is staged as a candidate for the next start to install. Offline edits that
                    change <code>core.db</code> — including <code>picket-core reset-listeners</code> and{" "}
                    <code>picket-core edges add</code> — are refused (exit <code>78</code>) until Core starts and
                    installs it.
                  </>
                ),
              },
              {
                label: "Failed first start",
                value: (
                  <>
                    After installing the candidate, Core confirms startup only once its listeners bind and the
                    database writer answers. If the first start fails before confirming, Core exits <code>1</code>{" "}
                    (never <code>78</code>). Inspect the service logs (
                    <code>{container ? "docker logs picket-core" : "journalctl -u picket-core"}</code>). The next
                    compatible start automatically rolls back to the previous instance and keeps the failed copy under{" "}
                    <code>recovery/failed/&lt;op&gt;</code> for 7 days. Completed restores keep{" "}
                    <code>recovery/previous/&lt;op&gt;</code> for 7 days (72 hours for automatic release upgrades).
                  </>
                ),
              },
              {
                label: "Listener lockouts",
                value: (
                  <>
                    Do not run <code>picket-core reset-listeners</code> when restored settings prevent startup: it is
                    refused during pending or interrupted recovery, and after rollback it would modify the previous
                    instance instead. Reserve <code>picket-core reset-listeners --data-dir &lt;data-dir&gt;</code>{" "}
                    strictly for ordinary listener or TLS lockouts outside recovery.
                  </>
                ),
              },
              {
                label: "What changes and survives",
                value: (
                  <>
                    Recovery replaces Core's database, instance identity, LAN CA, configuration, secrets, feeds,
                    bundles, alerts, and evidence, and starts with empty query logs, charts, and rebuilt browser and
                    Suricata lists. It preserves the current admin password (sign in again after restart) and, for
                    matching gateways with the same ID and key, their reported status, external guard health, keys and
                    boot records, pending requests, temporary allows, and allow grants.
                  </>
                ),
              },
            ]}
          />
        </section>
      </div>
    </div>
  );
}
