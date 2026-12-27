import { useState, type ReactNode } from "react";
import { ArchiveArrowUp, Download, History, Terminal } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useInstanceRecovery } from "@/api/queries/core";
import type { RecoveryOperation } from "@/api/types";
import { formatBytes, formatNumber } from "@/lib/format";
import {
  CREATE_CONTAINER,
  CREATE_DATA_DIR,
  offlineBackupCommand,
  offlineCommand,
  offlineRecoveryCommand,
  resetListenersCommand,
  startCoreCommand,
} from "@/lib/recovery";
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
import { OfflineCommand } from "./offline-command";
import { useLiveSession } from "./provider";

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
      return "Validated archive staged; the next start of Core installs it. Until then, reset-listeners changes the archive's listeners, and edges add is refused.";
    case "installing":
      return "Installation is in progress or was interrupted; start a compatible Core to finish recovery.";
    case "starting":
      return "Installed and awaiting startup confirmation; changes are paused until listeners and the database writer are ready.";
    case "rolling_back":
      return "Rolling back to the previous instance after an unconfirmed start.";
  }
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
          No failed copy is kept on disk. Fix the startup cause, install that release again and stop Core. Then
          run <OfflineCommand command={(container) => offlineCommand(container, "retry-upgrade")} /> with that release&apos;s
          version, and start Core.
        </>
      );
    }
    return (
      <>
        Failed copy (<code>recovery/failed/{escapeControl(op.id)}</code>) kept for 7 days after rollback.
      </>
    );
  }
  if (op.phase === "completed" && op.awaiting_clock) {
    return (
      <>
        Previous state (<code>recovery/previous/{escapeControl(op.id)}</code>) is kept. The{" "}
        {upgrade ? "72 hours" : "7 days"} it is kept for start once Core's clock is synchronised.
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

function operationTypeLabel(op: RecoveryOperation): string {
  if (isUpgradeOperation(op)) {
    return op.upgrade_to ? `Automatic release upgrade (${formatRelease(op.upgrade_to)})` : "Automatic release upgrade";
  }
  if (op.source === "cli") return "Offline CLI archive recovery";
  return escapeControl(op.source);
}

function buildCurrentOperationRows(op: RecoveryOperation): FactRow[] {
  const upgrade = isUpgradeOperation(op);
  const rows: FactRow[] = [
    { key: "id", label: "Operation ID", value: <code>{escapeControl(op.id)}</code> },
    { key: "source", label: "Type", value: operationTypeLabel(op) },
  ];
  if (op.backup) {
    rows.push(
      {
        key: "backup",
        label: "Backup source",
        value: (
          <>
            <code>{escapeControl(op.backup.instance_id)}</code> · Core {escapeControl(op.backup.core_version)} · taken{" "}
            {timestamp(op.backup.created_at, undefined, { inline: true })}
          </>
        ),
      },
      {
        key: "contents",
        label: "Backup contents",
        value: `${formatNumber(op.backup.files)} files (${formatBytes(op.backup.bytes)})${
          op.archive_bytes > 0 ? ` · ${formatBytes(op.archive_bytes)} archive` : ""
        }`,
      },
    );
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
          {timestamp(op.updated_at, undefined, { inline: true })}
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
  const { datasetReplaced, notify } = useLiveSession();
  useBackupTransferShellLifecycle({ page, datasetReplaced, notify });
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

function BackupDownloadSection({
  transfer,
  datasetReplaced,
  onStartBackup,
}: Readonly<{
  transfer: BackupTransferSnapshot;
  datasetReplaced: boolean;
  onStartBackup: () => void;
}>) {
  const downloading = transfer.phase === "downloading";
  const retryAction = datasetReplaced ? undefined : (
    <button type="button" className="text-link" onClick={onStartBackup}>
      Retry
    </button>
  );
  return (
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
          private as Core's data directory and encrypt it at rest (for example with <code>age</code>) before storing or
          copying it off-host.
        </p>
      </Note>
      <FactList
        rows={[
          {
            label: "Excluded from backups",
            value: (
              <>
                Query logs (<code>logs/</code>) and log-progress tables, metrics (<code>metrics.db</code>), generated
                browser lists (<code>lists/</code>, rebuilt automatically at start),
                temporary/staged/recovery files (<code>tmp/</code>, <code>staging/</code>, <code>recovery/</code>),{" "}
                <code>initial-password</code>, and the separate local UniFi icon catalogue (<code>unifi-icons/</code>;
                repopulate on a fresh host with <code>scripts/unifi-icons.py</code> per{" "}
                <code>docs/unifi-controller.md</code>).
              </>
            ),
          },
          {
            label: "Large instances",
            value: (
              <>
                Browser downloads buffer the archive in memory/storage before handing it to your browser's downloads
                manager. For large instances, stop Core and write the archive directly to its data directory with{" "}
                <OfflineCommand command={offlineBackupCommand} />. Then start Core again, and move the
                file out of that directory (this needs <code>sudo</code>): the next backup fails while it is there.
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
          onClick={onStartBackup}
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
          {transfer.total != null ? ` of ${formatBytes(transfer.total)}` : ""}… You can navigate within Picket while
          this download runs; keep this tab open until it finishes.
        </output>
      )}
      {transfer.statusMessage && !downloading && <output>{transfer.statusMessage}</output>}
      {transfer.errorMessage && !downloading && (
        <div role="alert">
          <Note severity="critical" title="Backup download failed" action={retryAction}>
            <p>{transfer.errorMessage}</p>
          </Note>
        </div>
      )}
    </section>
  );
}

function RecoveryHistorySection({
  recoveryQuery,
}: Readonly<{
  recoveryQuery: ReturnType<typeof useInstanceRecovery>;
}>) {
  const recovery = recoveryQuery.data;
  const recent = recovery?.recent ?? [];
  const emptyHistoryMessage = recovery?.current
    ? "No finished recoveries or automatic upgrades yet. The active operation above will move to history once it finishes."
    : "No recoveries or automatic upgrades have run on this data directory yet.";

  return (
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
              Could not refresh recovery history: {errorMessage(recoveryQuery.error)}. Showing the last cached state.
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
            <p>{emptyHistoryMessage}</p>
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
  );
}

function OfflineRecoverySection({
  container,
  onSelectContainer,
}: Readonly<{
  container: boolean;
  onSelectContainer: (next: boolean) => void;
}>) {
  const command = offlineRecoveryCommand(container);
  return (
    <section>
      <h2>
        <Terminal size={16} />
        Offline recovery
      </h2>
      <p>
        Restores run offline with Core stopped (there is no browser upload restore). Use a Core release with the same
        database schema version. On a fresh host,{" "}
        {container ? (
          <>
            build the image first, as <code>packaging/docker/Dockerfile</code> in Picket's source code describes. Then
            create the data directory with <code>{CREATE_DATA_DIR}</code> and initialize it with{" "}
            <code>{offlineCommand(true, "init")}</code>, with your own values as described below. In the commands below,{" "}
            <code>docker stop</code> then says that there is no such container; that is fine.
          </>
        ) : (
          "install the Debian package first: it initializes the data directory."
        )}
      </p>
      <fieldset className="segments" aria-label="Installation">
        {(["Systemd", "Docker"] as const).map((name, i) => (
          <button
            key={name}
            type="button"
            aria-pressed={container === (i === 1)}
            onClick={() => onSelectContainer(i === 1)}
          >
            {name}
          </button>
        ))}
      </fieldset>
      <p>
        {container ? (
          <>
            In all commands, replace <code>&lt;data-dir&gt;</code> and the archive path with full paths on your host
            (starting with <code>/</code>), and <code>&lt;version&gt;</code> with the matching image tag. Ensure the
            mounted data directory and archive are readable by the container
            user (UID/GID <code>7443:7443</code> by default). Use the same <code>--network</code> and <code>-v</code>{" "}
            options as your Core container: <code>recover</code> checks listener addresses and TLS files as it sees them.
          </>
        ) : (
          <>
            Replace the example paths if needed. Run <code>recover</code> as the <code>picket-core</code> service user,
            and ensure that account can read the archive.
          </>
        )}
      </p>
      <CopyValue key={container ? "docker" : "systemd"} label="Copy recovery commands" value={command} />
      <p>
        <code>recover</code> warns if this host doesn't have a listener address or TLS file that the backup names. Core
        can't start with the backup then: first reset its listeners. They listen on every address afterwards, so check
        the host firewall.
      </p>
      <CopyValue
        key={container ? "docker-reset" : "systemd-reset"}
        label="Copy listener reset command"
        value={resetListenersCommand(container)}
      />
      <p>Start Core to install the backup:</p>
      <CopyValue
        key={container ? "docker-start" : "systemd-start"}
        label="Copy start command"
        value={startCoreCommand(container)}
      />
      {container && (
        <>
          <p>
            On a fresh host there is no container to start yet. Create it instead. If Core needs more folders, such as one
            with TLS files, add their <code>-v</code> options here too:
          </p>
          <CopyValue label="Copy create command" value={CREATE_CONTAINER} />
        </>
      )}
      <FactList
        rows={[
          {
            label: "Archive refused",
            value: (
              <>
                <code>recover</code> exits <code>0</code> when it accepts the archive. It exits <code>1</code> when the archive is refused or another recovery is pending,{" "}
                <code>75</code> while Core is running, and <code>78</code> if the release is unsupported, blocked after
                a rolled-back upgrade, or a previous install was interrupted. If the archive is refused, leave Core
                stopped, check the error output, and fix the archive or release mismatch before retrying — or start the
                existing instance explicitly if you decide not to restore.
              </>
            ),
          },
          {
            label: "Accepted, awaiting startup",
            value: (
              <>
                An accepted archive is staged as a candidate for the next start to install. Until then,{" "}
                <code>picket-core reset-listeners</code> changes the listeners of the archive, not of the current
                instance, and <code>picket-core edges add</code> is refused (exit <code>78</code>).
              </>
            ),
          },
          {
            label: "Failed first start",
            value: (
              <>
                After installing the candidate, Core confirms startup only once its listeners bind and the database
                writer answers. If the first start fails before confirming, Core exits <code>1</code> (never{" "}
                <code>78</code>). Inspect the service logs:{" "}
                <code>{container ? "docker logs picket-core" : "journalctl -u picket-core"}</code>. The next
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
                If restored listener or TLS settings prevented startup, start Core once more so that it rolls back. Then
                run the recovery commands above again, and the listener reset command before the next start. After a
                rollback without a new <code>recover</code>, it changes the previous instance. It also
                resets the names and addresses the console answers to. In a container, pass the host's address with{" "}
                <code>--web-addresses</code>.
              </>
            ),
          },
          {
            label: "What changes and survives",
            value: (
              <>
                Recovery replaces Core's database, instance identity, LAN CA, configuration, secrets, feeds, bundles,
                alerts, and evidence, and starts with empty query logs, charts, and rebuilt browser lists.
                It preserves the current admin password (sign in again after restart) and, for matching gateways with
                the same ID and key, their reported status, external guard health, keys and boot records, pending
                requests, temporary allows, and allow grants.
              </>
            ),
          },
        ]}
      />
    </section>
  );
}

export function LiveBackupPage() {
  const { notify, datasetReplaced } = useLiveSession();
  const transfer = useBackupTransfer();
  const recoveryQuery = useInstanceRecovery({
    refetchInterval: (data) => (data?.current ? 5_000 : false),
  });
  const [container, setContainer] = useState(false);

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
        <BackupDownloadSection
          transfer={transfer}
          datasetReplaced={datasetReplaced}
          onStartBackup={handleStartBackup}
        />
        <RecoveryHistorySection recoveryQuery={recoveryQuery} />
        <OfflineRecoverySection container={container} onSelectContainer={setContainer} />
      </div>
    </div>
  );
}
