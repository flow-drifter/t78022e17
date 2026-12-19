import { useMemo, useState } from "react";
import { Inbox, Plus, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets, useSqsQueueStatus } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import type { Alert, QueueStatus, SqsQueueDef } from "@/api/types";
import { isSlug, slugFromName } from "@/lib/ids";
import { secretNameOf, secretReference } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import {
  Choice,
  FactList,
  Identity,
  InlineEdit,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingLabel,
  State,
  editMark,
  type Dependency,
  type FactRow,
} from "../../console/primitives";
import { CREATE_ID, fmt, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  LiveDeleteSection,
  LiveReferences,
  ResourceAlertsSection,
  alertDetailString,
  buildSecretOptions,
  liveCountText,
  shouldSelectLiveRow,
} from "./references";
import { mapWriteError } from "./write-feedback";

const SQS_URL_RE = /^https:\/\/sqs\.[a-z0-9-]{1,32}\.amazonaws\.com\/\d{12}\/([A-Za-z0-9_-]+(?:\.fifo)?)$/;
const ACCESS_KEY_RE = /^[A-Za-z0-9]{16,128}$/;

function alertsForQueue(alerts: readonly Alert[], queueId: string): Alert[] {
  return alerts.filter((a) => {
    if (a.kind !== "sqs_queue_down") return false;
    const detailQueue = alertDetailString(a, "queue");
    return detailQueue !== undefined ? detailQueue === queueId : a.dedupe_key === `sqs_queue_down:${queueId}`;
  });
}

export function LiveQueuesPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const queuesQuery = useEntities("sqs-queues");
  const proxiesQuery = useEntities("proxies");
  const openAlertsQuery = useOpenAlerts();
  const total = queuesQuery.data?.length ?? 0;
  const needle = search.trim().toLowerCase();

  const proxyNames = new Map((proxiesQuery.data ?? []).map((p) => [p.id, p.name || p.id]));
  const queues = useMemo(() => {
    const items = queuesQuery.data ?? [];
    if (!needle) return items;
    return items.filter(
      (q) =>
        q.name.toLowerCase().includes(needle) ||
        q.id.toLowerCase().includes(needle) ||
        q.queue_url.toLowerCase().includes(needle),
    );
  }, [queuesQuery.data, needle]);
  const openAlerts = openAlertsQuery.data ?? [];

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label="Filter SQS queues"
          placeholder="Filter queues by name, ID, or URL"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("queues", CREATE_ID)}>
          <Plus size={15} />
          New SQS queue
        </button>
      </div>
      {queuesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load SQS queues">
            <p>{errorMessage(queuesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void queuesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="SQS queues" className="grid">
          <thead>
            <tr>
              <th>Queue</th>
              <th>Route</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {queues.map((q) => {
              const alerts = alertsForQueue(openAlerts, q.id);
              const route = q.proxy ? escapeControl(proxyNames.get(q.proxy) ?? q.proxy) : "Direct";
              return (
                <tr
                  key={q.id}
                  aria-selected={selectedId === q.id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(q.id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(q.id)}>
                      <Inbox size={16} />
                      <span>{escapeControl(q.name || q.id)}</span>
                    </a>
                  </td>
                  <td>{route}</td>
                  <td>
                    <State tone={alerts.length > 0 ? "amber" : "green"}>
                      {alerts.length > 0 ? "Alert open" : "Configured"}
                    </State>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {queuesQuery.isPending && <p className="log-empty">Loading SQS queues…</p>}
        {!queuesQuery.isPending && !queuesQuery.error && queues.length === 0 && (
          <p className="log-empty">
            {needle ? "No SQS queues match this filter." : "No SQS queues configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveCountText(queues.length, total, "SQS queue", "SQS queues")}</output>
      </footer>
    </>
  );
}

interface QueueDraft {
  name: string;
  id: string;
  queueUrl: string;
  accessMode: "plain" | "secret";
  accessKeyPlain: string;
  accessKeySecret: string;
  secretKeySecret: string;
  proxy: string;
}

function draftFromQueue(q?: SqsQueueDef): QueueDraft {
  const accessRef = secretNameOf(q?.access_key_id);
  return {
    name: q?.name ?? "",
    id: q?.id ?? "",
    queueUrl: q?.queue_url ?? "",
    accessMode: accessRef ? "secret" : "plain",
    accessKeyPlain: accessRef ? "" : (q?.access_key_id ?? ""),
    accessKeySecret: accessRef ?? "",
    secretKeySecret: secretNameOf(q?.secret_access_key) ?? "",
    proxy: q?.proxy ?? "",
  };
}

function resolveAccessKeyId(draft: QueueDraft): { value?: string; fieldError?: Record<string, string>; error?: string } {
  if (draft.accessMode === "secret") {
    if (!draft.accessKeySecret) return { error: "Select a secret for the AWS access key ID." };
    return { value: secretReference(draft.accessKeySecret) };
  }
  const plain = draft.accessKeyPlain.trim();
  if (!ACCESS_KEY_RE.test(plain)) {
    const msg = "Enter 16–128 letters or digits for the access key ID, or select a secret.";
    return { fieldError: { access_key_id: msg }, error: msg };
  }
  return { value: plain };
}

function buildQueueDef(
  draft: QueueDraft,
  existing: SqsQueueDef | undefined,
  coreProxyIds: ReadonlySet<string>,
): { body?: SqsQueueDef; fieldErrors?: Record<string, string>; error?: string } {
  const id = (existing?.id ?? draft.id).trim();
  const name = draft.name.trim();
  const queueUrl = draft.queueUrl.trim();
  if (!name) return { error: "Enter a queue name." };
  if (!existing && !isSlug(id)) {
    return { error: "Queue ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _." };
  }
  const urlMatch = SQS_URL_RE.exec(queueUrl);
  if (!urlMatch?.[1] || urlMatch[1].length > 80) {
    const msg = "Use a queue URL like https://sqs.eu-west-1.amazonaws.com/123456789012/lists.";
    return { fieldErrors: { queue_url: msg }, error: msg };
  }
  const access = resolveAccessKeyId(draft);
  if (!access.value) return { fieldErrors: access.fieldError, error: access.error };
  if (!draft.secretKeySecret) return { error: "Select a secret for the AWS secret access key." };
  if (draft.proxy && !coreProxyIds.has(draft.proxy)) {
    const msg = "Select a proxy reachable from Core.";
    return { fieldErrors: { proxy: msg }, error: msg };
  }
  return {
    body: {
      id,
      name,
      queue_url: queueUrl,
      access_key_id: access.value,
      secret_access_key: secretReference(draft.secretKeySecret),
      ...(draft.proxy ? { proxy: draft.proxy } : {}),
    },
  };
}

function QueueForm({
  existing,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: SqsQueueDef;
  onSaved: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveQueue = useSaveEntity("sqs-queues");
  const secretsQuery = useSecrets();
  const proxiesQuery = useEntities("proxies");

  const isNew = !existing;
  const savedDraft = useMemo(() => draftFromQueue(existing), [existing]);
  const [edits, setEdits] = useState<QueueDraft | null>(null);
  const [editBase, setEditBase] = useState<SqsQueueDef | undefined>(undefined);
  const [idEdited, setIdEdited] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleEntity, setStaleEntity] = useState<StaleEntity<SqsQueueDef> | null>(null);

  const draft = edits ?? savedDraft;
  const baseQueue = editBase ?? existing;
  const initial = useMemo(() => draftFromQueue(baseQueue), [baseQueue]);

  const dirty = isNew
    ? JSON.stringify(draft) !== JSON.stringify(savedDraft)
    : edits !== null && JSON.stringify(draft) !== JSON.stringify(initial);

  const secretOptions = buildSecretOptions(
    secretsQuery.data,
    [draft.accessKeySecret, draft.secretKeySecret],
    "Select secret",
  );
  const coreProxies = (proxiesQuery.data ?? []).filter((p) => p.reachable_from?.core !== false);
  const proxyOptions = [
    { value: "", label: "Direct HTTPS" },
    ...coreProxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
    ...(draft.proxy && !coreProxies.some((p) => p.id === draft.proxy)
      ? [{ value: draft.proxy, label: `${escapeControl(draft.proxy)} (not reachable from Core)` }]
      : []),
  ];

  function patchDraft(nextPatch: Partial<QueueDraft>) {
    setSaveError("");
    setStaleEntity(null);
    const next = { ...draft, ...nextPatch };
    const nextJson = JSON.stringify(next);
    if (!isNew && (nextJson === JSON.stringify(savedDraft) || (edits !== null && nextJson === JSON.stringify(initial)))) {
      setEdits(null);
      setEditBase(undefined);
    } else {
      if (edits === null && existing) setEditBase(existing);
      setEdits(next);
    }
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);

    const built = buildQueueDef(draft, existing, new Set(coreProxies.map((p) => p.id)));
    if (!built.body) {
      if (built.fieldErrors) setFieldErrors(built.fieldErrors);
      throw new Error(built.error ?? "Check the highlighted fields.");
    }
    try {
      await saveQueue.mutateAsync({
        id: existing?.id,
        body: built.body,
        base: overwrite ? undefined : baseQueue,
      });
      setEdits(null);
      setEditBase(undefined);
      notify(isNew ? "SQS queue created" : "SQS queue saved");
      onSaved(built.body.id);
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<SqsQueueDef>);
        return;
      }
      throw new Error(mapped.message, { cause: e });
    }
  }

  const resetForm = () => {
    setEdits(null);
    setEditBase(undefined);
    setFieldErrors({});
    setSaveError("");
    setStaleEntity(null);
  };

  return (
    <>
      <InlineEdit
        dirty={dirty}
        error={saveError}
        submit={isNew ? "Create SQS queue" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="SQS queue changed elsewhere"
              message={staleEntity.message}
              busy={saveQueue.isPending}
              onReload={resetForm}
              onOverwrite={() => void applySave(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
            />
          )
        }
      >
        <label className="field">
          <span>Name</span>
          <input
            aria-label="Name"
            required
            value={draft.name}
            {...editMark(!isNew && draft.name !== initial.name)}
            onChange={(e) => {
              const nextName = e.target.value;
              patchDraft({
                name: nextName,
                ...(isNew && !idEdited ? { id: slugFromName(nextName) } : {}),
              });
            }}
          />
        </label>
        {isNew && (
          <label className="field">
            <span>ID</span>
            <input
              aria-label="ID"
              required
              spellCheck={false}
              value={draft.id}
              placeholder="partner-events"
              onChange={(e) => {
                setIdEdited(true);
                patchDraft({ id: e.target.value });
              }}
            />
          </label>
        )}
        <div className="field">
          <SettingLabel
            label="Queue URL"
            help="Amazon SQS queue URL (https://sqs.<region>.amazonaws.com/<12-digit-account>/<queue>)."
          />
          <input
            aria-label="Queue URL"
            type="url"
            required
            spellCheck={false}
            placeholder="https://sqs.eu-west-1.amazonaws.com/123456789012/lists"
            value={draft.queueUrl}
            {...editMark(!isNew && draft.queueUrl !== initial.queueUrl)}
            onChange={(e) => patchDraft({ queueUrl: e.target.value })}
          />
          {fieldErrors.queue_url && (
            <span className="field-error" role="alert">
              {fieldErrors.queue_url}
            </span>
          )}
        </div>
        <div className="field">
          <SettingLabel label="Access key ID source" />
          <Choice
            label="Access key ID source"
            value={draft.accessMode}
            options={[
              { value: "plain", label: "Plain access key ID" },
              { value: "secret", label: "Stored secret" },
            ]}
            onChange={(v) => {
              if (v === "plain" || v === "secret") patchDraft({ accessMode: v });
            }}
          />
        </div>
        {draft.accessMode === "plain" ? (
          <label className="field">
            <span>Access key ID</span>
            <input
              aria-label="Access key ID"
              required
              spellCheck={false}
              value={draft.accessKeyPlain}
              onChange={(e) => patchDraft({ accessKeyPlain: e.target.value })}
            />
            {fieldErrors.access_key_id && (
              <span className="field-error" role="alert">
                {fieldErrors.access_key_id}
              </span>
            )}
          </label>
        ) : (
          <div className="field">
            <SettingLabel label="Access key ID secret" />
            <Choice
              label="Access key ID secret"
              value={draft.accessKeySecret}
              options={secretOptions}
              create={{ page: "secrets", open: setNestedReq }}
              onChange={(accessKeySecret) => patchDraft({ accessKeySecret })}
            />
          </div>
        )}
        <div className="field">
          <SettingLabel label="Secret access key" help="Stored secret holding the AWS secret access key." />
          <Choice
            label="Secret access key"
            value={draft.secretKeySecret}
            options={secretOptions}
            create={{ page: "secrets", open: setNestedReq }}
            onChange={(secretKeySecret) => patchDraft({ secretKeySecret })}
          />
        </div>
        <div className="field">
          <SettingLabel
            label="Proxy"
            help="Optional Core-reachable proxy for SQS API traffic (no direct fallback)."
          />
          <Choice
            label="Proxy"
            value={draft.proxy}
            options={proxyOptions}
            create={{ page: "proxies", coreRequired: true, open: setNestedReq }}
            onChange={(proxy) => patchDraft({ proxy })}
          />
          {fieldErrors.proxy && (
            <span className="field-error" role="alert">
              {fieldErrors.proxy}
            </span>
          )}
        </div>
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

interface ActiveFailureSummary {
  kind: "both" | "receive" | "delete" | "alert";
  label: string;
  description: string;
}

interface QueueActivitySummary {
  badgeLabel: string;
  badgeTone: "green" | "amber" | "red" | "gray";
  badgeAttention?: boolean;
  activityLabel: string;
  skippedReason?: string;
  receiveFailingSince?: string;
  deleteFailingSince?: string;
  activeFailure?: ActiveFailureSummary;
  lastError?: string;
  lastErrorAt?: string;
}

function activeFailureSummary(
  receiveFailingSince: string | undefined,
  deleteFailingSince: string | undefined,
  alert: boolean,
): ActiveFailureSummary | undefined {
  if (receiveFailingSince && deleteFailingSince) {
    return {
      kind: "both",
      label: "Receive and delete failing",
      description: "SQS receive and delete requests are currently failing.",
    };
  }
  if (receiveFailingSince) {
    return {
      kind: "receive",
      label: "Receive failing",
      description: "SQS receive requests are currently failing.",
    };
  }
  if (deleteFailingSince) {
    return {
      kind: "delete",
      label: "Delete failing",
      description: "SQS message deletes are currently failing.",
    };
  }
  if (alert) {
    return {
      kind: "alert",
      label: "Polling failing",
      description: "An active SQS queue failure alert is open.",
    };
  }
  return undefined;
}

function trimmedText(value: string | null | undefined): string | undefined {
  return value?.trim() || undefined;
}

function describePolledQueueActivity(
  status: QueueStatus,
  lastError: string | undefined,
  lastErrorAt: string | undefined,
): QueueActivitySummary {
  const skippedReason = trimmedText(status.skipped_reason);
  const receiveFailingSince = trimmedText(status.receive_failing_since);
  const deleteFailingSince = trimmedText(status.delete_failing_since);
  const activeFailure = activeFailureSummary(receiveFailingSince, deleteFailingSince, status.alert);
  const problemTone = status.alert ? "red" : "amber";
  const badgeAttention = status.alert || undefined;

  if (skippedReason) {
    const detail = activeFailure ? `; ${activeFailure.label.toLowerCase()}` : "";
    return {
      badgeLabel: "Polling skipped",
      badgeTone: problemTone,
      badgeAttention,
      activityLabel: `Polling skipped (no usable route${detail})`,
      skippedReason,
      receiveFailingSince,
      deleteFailingSince,
      activeFailure,
      lastError,
      lastErrorAt,
    };
  }

  if (activeFailure) {
    return {
      badgeLabel: activeFailure.kind === "both" ? "Failing" : activeFailure.label,
      badgeTone: problemTone,
      badgeAttention,
      activityLabel: activeFailure.label,
      receiveFailingSince,
      deleteFailingSince,
      activeFailure,
      lastError,
      lastErrorAt,
    };
  }

  return {
    badgeLabel: "Polling",
    badgeTone: "green",
    activityLabel: "Polling",
    lastError,
    lastErrorAt,
  };
}

function describeQueueActivity(
  status: QueueStatus | undefined,
  isError: boolean,
): QueueActivitySummary {
  if (!status) {
    return isError
      ? { badgeLabel: "Status unavailable", badgeTone: "amber", activityLabel: "Status unavailable" }
      : { badgeLabel: "Loading status…", badgeTone: "gray", activityLabel: "Loading status…" };
  }

  const lastError = trimmedText(status.last_error);
  const lastErrorAt = trimmedText(status.last_error_at);

  if (!status.polled) {
    return {
      badgeLabel: "Idle",
      badgeTone: "gray",
      activityLabel:
        status.subscribers.length > 0 ? "Idle (no enabled subscribers)" : "Idle (no subscribers)",
      lastError,
      lastErrorAt,
    };
  }

  return describePolledQueueActivity(status, lastError, lastErrorAt);
}

function buildQueueActivityRows(status: QueueStatus, activity: QueueActivitySummary): FactRow[] {
  const waitingForPoll = status.polled && !activity.skippedReason && !activity.receiveFailingSince && !status.alert;
  const emptyPollLabel = waitingForPoll ? "Waiting" : "None";
  return [
    { label: "State", value: activity.activityLabel },
    ...(activity.receiveFailingSince
      ? [{ label: "Receive failing since", value: relativeTime(activity.receiveFailingSince) }]
      : []),
    ...(activity.deleteFailingSince
      ? [{ label: "Delete failing since", value: relativeTime(activity.deleteFailingSince) }]
      : []),
    {
      label: "Last poll",
      value: status.last_receive_at ? relativeTime(status.last_receive_at) : emptyPollLabel,
    },
    { label: "Last message", value: status.last_message_at ? relativeTime(status.last_message_at) : "None" },
    { label: "Received", value: fmt(status.received) },
    { label: "Matched", value: fmt(status.matched) },
    { label: "Unmatched", value: fmt(status.unmatched) },
    ...(status.unreadable > 0 ? [{ label: "Unreadable", value: fmt(status.unreadable) }] : []),
    ...(activity.lastError && !activity.activeFailure
      ? [
          {
            label: "Previous error",
            value: (
              <>
                {escapeControl(activity.lastError)}
                {activity.lastErrorAt && <> · {relativeTime(activity.lastErrorAt)}</>}
              </>
            ),
          },
        ]
      : []),
  ];
}

function QueueActivitySection({
  status,
  activity,
  isError,
  error,
  onRetry,
}: Readonly<{
  status: QueueStatus | undefined;
  activity: QueueActivitySummary;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
}>) {
  const retryButton = (
    <button type="button" className="text-link" onClick={onRetry}>
      Retry
    </button>
  );

  return (
    <Section title="Queue activity">
      {!status &&
        (isError ? (
          <Note severity="warning" title="Could not load queue activity" action={retryButton}>
            <p>{errorMessage(error)}</p>
          </Note>
        ) : (
          <p>Loading queue status…</p>
        ))}
      {status && (
        <>
          {isError && (
            <Note severity="warning" title="Could not refresh queue activity" action={retryButton}>
              <p>{errorMessage(error)}</p>
              <p>Showing the last read status.</p>
            </Note>
          )}
          {activity.skippedReason && (
            <Note severity="warning" title="Polling skipped">
              <p>Core is skipping receives because no usable route is available.</p>
              <p>{escapeControl(activity.skippedReason)}</p>
            </Note>
          )}
          {activity.activeFailure && (
            <Note severity={status.alert ? "critical" : "warning"} title={activity.activeFailure.label}>
              <p>{activity.activeFailure.description}</p>
              {activity.lastError && (
                <p>
                  Last error: {escapeControl(activity.lastError)}
                  {activity.lastErrorAt && <> · {relativeTime(activity.lastErrorAt)}</>}
                </p>
              )}
            </Note>
          )}
          <FactList rows={buildQueueActivityRows(status, activity)} />
          {status.last_unreadable && (
            <p>Last unreadable message · {escapeControl(status.last_unreadable)}</p>
          )}
        </>
      )}
    </Section>
  );
}

export function LiveQueueInspector({
  queueId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  queueId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const queuesQuery = useEntities("sqs-queues");
  const statusQuery = useSqsQueueStatus(queueId, queueId !== CREATE_ID);
  const openAlertsQuery = useOpenAlerts();
  const refsQuery = useReferences("sqs_queue", queueId, queueId !== CREATE_ID);
  const deleteQueue = useDeleteEntity("sqs-queues");

  if (queueId === CREATE_ID) {
    return (
      <>
        <div className="panel-head">
          <strong>New SQS queue</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <QueueForm onSaved={(id) => go("queues", id)} onCancel={dismiss} />
          </div>
        </div>
      </>
    );
  }

  const queue = queuesQuery.data?.find((q) => q.id === queueId);
  const status = statusQuery.data;
  const matchingAlerts = alertsForQueue(openAlertsQuery.data ?? [], queueId);

  async function handleDelete() {
    await deleteQueue.mutateAsync(queueId);
    notify("SQS queue deleted");
    go("queues");
  }

  function renderBody() {
    if (queuesQuery.isPending && !queue) return <p>Loading SQS queue…</p>;
    if (queuesQuery.isError && !queue) {
      return (
        <Note severity="critical" title="Could not load SQS queue">
          <p>{errorMessage(queuesQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void queuesQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (!queue) {
      return (
        <Note severity="warning" title="SQS queue not found">
          <p>Core has no SQS queue named {escapeControl(queueId)}.</p>
        </Note>
      );
    }

    const activity = describeQueueActivity(status, statusQuery.isError);

    const overview = (
      <>
        <Identity icon={<Inbox size={22} />} title={escapeControl(queue.name || queue.id)}>
          <State tone={activity.badgeTone} attention={activity.badgeAttention}>
            {activity.badgeLabel}
          </State>
          {statusQuery.isError && status && <State tone="amber">Refresh failed</State>}
        </Identity>

        <ResourceAlertsSection alerts={matchingAlerts} go={go} title="Queue alerts" />

        <QueueActivitySection
          status={status}
          activity={activity}
          isError={statusQuery.isError}
          error={statusQuery.error}
          onRetry={() => void statusQuery.refetch()}
        />

        <Section title="Queue details">
          <FactList
            rows={[
              { label: "ID", value: escapeControl(queue.id) },
              { label: "Queue URL", value: <code>{escapeControl(queue.queue_url)}</code> },
              { label: "Proxy", value: queue.proxy ? escapeControl(queue.proxy) : "Direct HTTPS" },
            ]}
          />
        </Section>

        <LiveReferences kind="sqs_queue" id={queue.id} go={go} />

        <LiveDeleteSection
          noun="SQS queue"
          name={queue.name || queue.id}
          references={refsQuery.data}
          referencesPending={refsQuery.isPending}
          referencesError={refsQuery.isError}
          onDelete={handleDelete}
        />
      </>
    );

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          {
            label: "Settings",
            content: (
              <QueueForm
                key={queue.id}
                existing={queue}
                onSaved={() => undefined}
                onCancel={dismiss}
              />
            ),
          },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(queue?.name || queueId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">{renderBody()}</div>
      </div>
    </>
  );
}
