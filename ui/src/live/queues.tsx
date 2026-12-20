import { type ReactNode, type SyntheticEvent, useMemo, useRef, useState } from "react";
import { Inbox, Plus, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets, useSqsQueueStatus, useSqsQueueStatuses } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { useProviderStatuses } from "@/api/queries/lists";
import type { Alert, FeedProviderDef, ProviderStatus, ProxyDef, QueueStatus, SqsQueueDef } from "@/api/types";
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
import { describeQueueActivity, type QueueActivitySummary } from "./queue-activity";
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
const CORE_PROXY_REQUIRED_MSG = "Core must be able to reach this proxy.";

type DependencyReadState = "loading" | "error" | "stale" | "ready";

function dependencyReadState(query: {
  isPending: boolean;
  isError: boolean;
  data: unknown;
}): DependencyReadState {
  if (query.isPending && query.data === undefined) return "loading";
  if (query.isError && query.data === undefined) return "error";
  if (query.isError) return "stale";
  return "ready";
}

function alertsForQueue(alerts: readonly Alert[], queueId: string): Alert[] {
  return alerts.filter((a) => {
    if (a.kind !== "sqs_queue_down") return false;
    const detailQueue = alertDetailString(a, "queue");
    return detailQueue !== undefined ? detailQueue === queueId : a.dedupe_key === `sqs_queue_down:${queueId}`;
  });
}

function listQueueBadge(
  status: QueueStatus | undefined,
  statusError: boolean,
  hasOpenAlert: boolean,
): { label: string; tone: QueueActivitySummary["badgeTone"]; attention?: boolean } {
  const activity = describeQueueActivity(status, statusError);
  if (status && !status.alert && hasOpenAlert && !activity.activeFailure && !activity.skippedReason) {
    return { label: "Polling failing", tone: "red", attention: true };
  }
  return {
    label: activity.badgeLabel,
    tone: activity.badgeTone,
    attention: activity.badgeAttention,
  };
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
  const statusesQuery = useSqsQueueStatuses();
  const proxiesQuery = useEntities("proxies");
  const openAlertsQuery = useOpenAlerts();
  const total = queuesQuery.data?.length ?? 0;
  const needle = search.trim().toLowerCase();

  const proxyNames = new Map((proxiesQuery.data ?? []).map((p) => [p.id, p.name || p.id]));
  const statusesById = useMemo(
    () => new Map((statusesQuery.data ?? []).map((s) => [s.queue, s])),
    [statusesQuery.data],
  );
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
      {statusesQuery.isError && !queuesQuery.error && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title={statusesQuery.data ? "Could not refresh SQS polling status" : "Could not load SQS polling status"}
            action={
              <button type="button" className="text-link" onClick={() => void statusesQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(statusesQuery.error)}</p>
          </Note>
        </div>
      )}
      {openAlertsQuery.isError && !queuesQuery.error && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title="Could not load SQS alerts"
            action={
              <button type="button" className="text-link" onClick={() => void openAlertsQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(openAlertsQuery.error)}</p>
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
              const st = statusesById.get(q.id);
              const hasOpenAlert = alertsForQueue(openAlerts, q.id).length > 0;
              const badge = listQueueBadge(st, statusesQuery.isError, hasOpenAlert);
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
                    <State tone={badge.tone} attention={badge.attention}>
                      {badge.label}
                    </State>
                    {statusesQuery.isError && st && (
                      <>
                        {" "}
                        <State tone="amber">Stale</State>
                      </>
                    )}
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

interface QueueDependencyContext {
  proxiesConfirmed: boolean;
  proxies: readonly ProxyDef[];
  secretsConfirmed: boolean;
  secretNames: ReadonlySet<string>;
}

function resolveAccessKeyId(
  draft: QueueDraft,
  deps: QueueDependencyContext,
): { value?: string; fieldError?: Record<string, string>; error?: string } {
  if (draft.accessMode === "secret") {
    if (!draft.accessKeySecret) return { error: "Select a secret for the AWS access key ID." };
    if (deps.secretsConfirmed && !deps.secretNames.has(draft.accessKeySecret)) {
      const msg = "Referenced access key ID secret was deleted. Select or create a secret.";
      return { fieldError: { access_key_id: msg }, error: msg };
    }
    return { value: secretReference(draft.accessKeySecret) };
  }
  const plain = draft.accessKeyPlain.trim();
  if (!ACCESS_KEY_RE.test(plain)) {
    const msg = "Enter 16–128 letters or digits for the access key ID, or select a secret.";
    return { fieldError: { access_key_id: msg }, error: msg };
  }
  return { value: plain };
}

function validateQueueProxy(
  proxyId: string,
  deps: QueueDependencyContext,
): { fieldErrors: Record<string, string>; error: string } | null {
  if (!proxyId) return null;
  const knownProxy = deps.proxies.find((p) => p.id === proxyId);
  if (knownProxy) {
    if (knownProxy.reachable_from?.core === false) {
      const msg = `${CORE_PROXY_REQUIRED_MSG} Choose a Core-reachable proxy or Direct HTTPS.`;
      return { fieldErrors: { proxy: msg }, error: msg };
    }
    return null;
  }
  if (deps.proxiesConfirmed) {
    const msg = "Saved proxy no longer exists. Choose a Core-reachable proxy or Direct HTTPS.";
    return { fieldErrors: { proxy: msg }, error: msg };
  }
  return null;
}

function buildQueueDef(
  draft: QueueDraft,
  existing: SqsQueueDef | undefined,
  deps: QueueDependencyContext,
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
  const access = resolveAccessKeyId(draft, deps);
  if (!access.value) return { fieldErrors: access.fieldError, error: access.error };
  if (!draft.secretKeySecret) return { error: "Select a secret for the AWS secret access key." };
  if (deps.secretsConfirmed && !deps.secretNames.has(draft.secretKeySecret)) {
    const msg = "Referenced secret access key was deleted. Select or create a secret.";
    return { fieldErrors: { secret_access_key: msg }, error: msg };
  }
  const proxyProblem = validateQueueProxy(draft.proxy, deps);
  if (proxyProblem) return proxyProblem;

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

function DependencyReadNotice({
  state,
  noun,
  error,
  onRetry,
}: Readonly<{
  state: DependencyReadState;
  noun: string;
  error: unknown;
  onRetry: () => void;
}>) {
  if (state === "ready") return null;
  if (state === "loading") {
    return <p className="muted">Loading {noun}…</p>;
  }
  const title = state === "error" ? `Could not load ${noun}` : `Could not refresh ${noun}`;
  const detail =
    state === "error"
      ? `Existing ${noun} references are preserved and unrelated edits can still be saved.`
      : `Showing previously loaded ${noun}.`;
  return (
    <Note
      severity="warning"
      title={title}
      action={
        <button type="button" className="text-link" onClick={onRetry}>
          Retry
        </button>
      }
    >
      <p>
        {errorMessage(error)} {detail}
      </p>
    </Note>
  );
}

function buildQueueProxyOptions(
  proxies: readonly ProxyDef[],
  selectedProxy: string,
  proxiesConfirmed: boolean,
): { value: string; label: string }[] {
  const options = [
    { value: "", label: "Direct HTTPS" },
    ...proxies.map((p) => ({ value: p.id, label: escapeControl(p.name || p.id) })),
  ];
  if (selectedProxy && !proxies.some((p) => p.id === selectedProxy)) {
    const suffix = proxiesConfirmed ? " (deleted proxy)" : " (saved proxy)";
    options.push({ value: selectedProxy, label: `${escapeControl(selectedProxy)}${suffix}` });
  }
  return options;
}

function queueProxyWarning(
  selectedProxy: string,
  proxies: readonly ProxyDef[],
  proxiesConfirmed: boolean,
): string | null {
  if (!selectedProxy) return null;
  const known = proxies.find((p) => p.id === selectedProxy);
  if (known?.reachable_from?.core === false) {
    return `${CORE_PROXY_REQUIRED_MSG} Choose a Core-reachable proxy or Direct HTTPS.`;
  }
  if (!known && proxiesConfirmed) {
    return "Saved proxy no longer exists. Choose a Core-reachable proxy or Direct HTTPS.";
  }
  return null;
}

export function QueueForm({
  existing,
  formClassName,
  isActive,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: SqsQueueDef;
  formClassName?: string;
  isActive?: () => boolean;
  onSaved: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveQueue = useSaveEntity("sqs-queues");
  const secretsQuery = useSecrets();
  const proxiesQuery = useEntities("proxies");
  const submittingRef = useRef(false);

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
    ? edits !== null && JSON.stringify(draft) !== JSON.stringify(savedDraft)
    : edits !== null && JSON.stringify(draft) !== JSON.stringify(initial);

  const stillActive = () => (isActive ? isActive() : true);

  const proxiesState = dependencyReadState(proxiesQuery);
  const secretsState = dependencyReadState(secretsQuery);
  const proxiesConfirmed = proxiesState === "ready" && !proxiesQuery.isFetching;
  const secretsConfirmed = secretsState === "ready" && !secretsQuery.isFetching;

  const proxies = useMemo(() => proxiesQuery.data ?? [], [proxiesQuery.data]);
  const secretNames = useMemo(
    () => new Set((secretsQuery.data ?? []).map((s) => s.name)),
    [secretsQuery.data],
  );
  const secretOptions = buildSecretOptions(
    secretsQuery.data,
    [draft.accessKeySecret, draft.secretKeySecret],
    "Select secret",
    secretsConfirmed,
  );
  const proxyOptions = buildQueueProxyOptions(proxies, draft.proxy, proxiesConfirmed);
  const proxyIssue = queueProxyWarning(draft.proxy, proxies, proxiesConfirmed);
  const accessSecretMissing =
    secretsConfirmed && draft.accessMode === "secret" && Boolean(draft.accessKeySecret) && !secretNames.has(draft.accessKeySecret);
  const secretKeyMissing =
    secretsConfirmed && Boolean(draft.secretKeySecret) && !secretNames.has(draft.secretKeySecret);

  function proxyUnavailableReason(id: string): string | undefined {
    if (!id) return undefined;
    const found = proxies.find((p) => p.id === id);
    if (found) {
      return found.reachable_from?.core === false
        ? `${CORE_PROXY_REQUIRED_MSG} Gateway-only proxy.`
        : undefined;
    }
    return proxiesConfirmed ? "Proxy no longer exists" : undefined;
  }

  function patchDraft(nextPatch: Partial<QueueDraft>) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
    setEdits((prev) => {
      const current = prev ?? savedDraft;
      const next = { ...current, ...nextPatch };
      const nextJson = JSON.stringify(next);
      if (!isNew && (nextJson === JSON.stringify(savedDraft) || (prev !== null && nextJson === JSON.stringify(initial)))) {
        setEditBase(undefined);
        return null;
      }
      if (prev === null && existing) setEditBase(existing);
      return next;
    });
  }

  async function applySave(overwrite: boolean) {
    if (submittingRef.current || saveQueue.isPending) return;
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);

    const built = buildQueueDef(draft, existing, {
      proxiesConfirmed,
      proxies,
      secretsConfirmed,
      secretNames,
    });
    if (!built.body) {
      if (built.fieldErrors) setFieldErrors(built.fieldErrors);
      setSaveError(built.error ?? "Check the highlighted fields.");
      return;
    }
    submittingRef.current = true;
    try {
      await saveQueue.mutateAsync({
        id: existing?.id,
        body: built.body,
        base: overwrite ? undefined : baseQueue,
      });
      if (!stillActive()) return;
      setEdits(null);
      setEditBase(undefined);
      notify(isNew ? "SQS queue created" : "SQS queue saved");
      onSaved(built.body.id);
    } catch (e) {
      if (!stillActive()) return;
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<SqsQueueDef>);
        return;
      }
      setSaveError(mapped.message);
    } finally {
      submittingRef.current = false;
    }
  }

  function handleNestedSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    void applySave(false);
  }

  const resetForm = () => {
    setEdits(null);
    setEditBase(undefined);
    setFieldErrors({});
    setSaveError("");
    setStaleEntity(null);
  };

  const fields = (
    <>
      <DependencyReadNotice
        state={secretsState}
        noun="secrets"
        error={secretsQuery.error}
        onRetry={() => void secretsQuery.refetch()}
      />
      <DependencyReadNotice
        state={proxiesState}
        noun="proxies"
        error={proxiesQuery.error}
        onRetry={() => void proxiesQuery.refetch()}
      />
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
          edited={!isNew && draft.accessMode !== initial.accessMode}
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
            {...editMark(
              !isNew && (draft.accessMode !== initial.accessMode || draft.accessKeyPlain !== initial.accessKeyPlain),
            )}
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
            edited={
              !isNew &&
              (draft.accessMode !== initial.accessMode || draft.accessKeySecret !== initial.accessKeySecret)
            }
            options={secretOptions}
            create={{ page: "secrets", open: setNestedReq }}
            onChange={(accessKeySecret) => patchDraft({ accessKeySecret })}
          />
          {(fieldErrors.access_key_id || accessSecretMissing) && (
            <span className="field-error" role="alert">
              {fieldErrors.access_key_id ?? "Referenced secret was deleted. Select or create a secret."}
            </span>
          )}
        </div>
      )}
      <div className="field">
        <SettingLabel label="Secret access key" help="Stored secret holding the AWS secret access key." />
        <Choice
          label="Secret access key"
          value={draft.secretKeySecret}
          edited={!isNew && draft.secretKeySecret !== initial.secretKeySecret}
          options={secretOptions}
          create={{ page: "secrets", open: setNestedReq }}
          onChange={(secretKeySecret) => patchDraft({ secretKeySecret })}
        />
        {(fieldErrors.secret_access_key || secretKeyMissing) && (
          <span className="field-error" role="alert">
            {fieldErrors.secret_access_key ?? "Referenced secret was deleted. Select or create a secret."}
          </span>
        )}
      </div>
      <div className="field">
        <SettingLabel
          label="Proxy"
          help="Optional Core-reachable proxy for SQS API traffic (no direct fallback). Gateway-only proxies cannot be used."
        />
        <Choice
          label="Proxy"
          value={draft.proxy}
          edited={!isNew && draft.proxy !== initial.proxy}
          options={proxyOptions}
          unavailable={proxyUnavailableReason}
          create={{ page: "proxies", coreRequired: true, open: setNestedReq }}
          onChange={(proxy) => patchDraft({ proxy })}
        />
        {(fieldErrors.proxy || proxyIssue) && (
          <span className="field-error" role="alert">
            {fieldErrors.proxy ?? proxyIssue}
          </span>
        )}
      </div>
    </>
  );

  if (formClassName) {
    return (
      <>
        <form className={formClassName} data-unsaved={dirty || undefined} noValidate onSubmit={handleNestedSubmit}>
          {saveError && (
            <div role="alert">
              <Note severity="critical" title="Could not create SQS queue">
                <p>{saveError}</p>
              </Note>
            </div>
          )}
          {fields}
          <div className="live-conflict-actions">
            <button type="button" className="action secondary" onClick={onCancel}>
              Cancel
            </button>
            <button type="submit" className="action primary" disabled={saveQueue.isPending}>
              {saveQueue.isPending ? "Creating…" : "Create SQS queue"}
            </button>
          </div>
        </form>
        <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
      </>
    );
  }

  return (
    <>
      <InlineEdit
        dirty={dirty}
        submitDisabled={saveQueue.isPending}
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
              onOverwrite={() => void applySave(true)}
            />
          )
        }
      >
        {fields}
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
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

function subscriberCheckBadge(
  pStatus: ProviderStatus | undefined,
  statusesPending: boolean,
  statusesError: boolean,
): { label: string; tone: "green" | "red" | "blue" | "amber" | "gray"; detail?: ReactNode } {
  if (pStatus?.checking) return { label: "Checking", tone: "blue" };
  if (pStatus?.failing_since) {
    return { label: "Last check failed", tone: "red", detail: relativeTime(pStatus.failing_since) };
  }
  if (pStatus?.last_ok) {
    return {
      label: "Last check succeeded",
      tone: "green",
      detail: relativeTime(pStatus.last_check ?? pStatus.last_ok),
    };
  }
  if (pStatus) return { label: "Not checked yet", tone: "gray" };
  if (statusesError) return { label: "Check status unavailable", tone: "amber" };
  if (statusesPending) return { label: "Loading check status…", tone: "gray" };
  return { label: "Check status unavailable", tone: "amber" };
}

function QueueSubscribersSection({
  queueId,
  status,
  providers,
  providersError,
  onRetryProviders,
  providerStatuses,
  providerStatusesPending,
  providerStatusesError,
  onRetryProviderStatuses,
  go,
}: Readonly<{
  queueId: string;
  status: QueueStatus | undefined;
  providers: readonly FeedProviderDef[];
  providersError: unknown;
  onRetryProviders: () => void;
  providerStatuses: readonly ProviderStatus[];
  providerStatusesPending: boolean;
  providerStatusesError: unknown;
  onRetryProviderStatuses: () => void;
  go: Go;
}>) {
  const providerById = new Map<string, FeedProviderDef>();
  const subscribedFromProviders: string[] = [];
  for (const p of providers) {
    if (!p.id) continue;
    providerById.set(p.id, p);
    if (p.trigger?.kind === "sqs" && p.trigger.queue === queueId) {
      subscribedFromProviders.push(p.id);
    }
  }
  const statusByProvider = new Map(providerStatuses.map((s) => [s.provider, s]));
  const subscriberIds = Array.from(
    new Set([...(status?.subscribers ?? []), ...subscribedFromProviders]),
  ).sort((a, b) => a.localeCompare(b));

  return (
    <Section title="Subscribed providers">
      <p className="under">Each subscriber’s provider check outcome is tracked separately from SQS polling.</p>
      {Boolean(providersError) && (
        <Note
          severity="warning"
          title="Could not load feed providers"
          action={
            <button type="button" className="text-link" onClick={onRetryProviders}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(providersError)}</p>
        </Note>
      )}
      {Boolean(providerStatusesError) && (
        <Note
          severity="warning"
          title="Could not load subscriber check status"
          action={
            <button type="button" className="text-link" onClick={onRetryProviderStatuses}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(providerStatusesError)}</p>
        </Note>
      )}
      {subscriberIds.length === 0 ? (
        <p className="muted">No feed providers subscribe to this queue.</p>
      ) : (
        <div className="check-history">
          <ol aria-label="Subscribed providers">
            {subscriberIds.map((subId) => {
              const provider = providerById.get(subId);
              const pStatus = statusByProvider.get(subId);
              const check = subscriberCheckBadge(pStatus, providerStatusesPending, Boolean(providerStatusesError));
              const disabled = provider?.enabled === false;
              return (
                <li key={subId}>
                  <div className="row">
                    <span>
                      <a className="text-link" {...go.link("providers", subId)}>
                        {escapeControl(provider?.name || subId)}
                      </a>
                      {provider && (
                        <>
                          {" "}
                          <State tone={disabled ? "gray" : "green"}>{disabled ? "Disabled" : "Enabled"}</State>
                        </>
                      )}
                    </span>
                    <State tone={check.tone}>{check.label}</State>
                  </div>
                  {check.detail && <div className="under">Checked {check.detail}</div>}
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </Section>
  );
}

function queueProxyDisplay(
  proxyId: string | null | undefined,
  proxies: readonly ProxyDef[] | undefined,
  proxiesConfirmed: boolean,
): string {
  if (!proxyId) return "Direct HTTPS";
  const found = proxies?.find((p) => p.id === proxyId);
  if (found) return escapeControl(found.name || found.id);
  return proxiesConfirmed ? `${escapeControl(proxyId)} (deleted)` : escapeControl(proxyId);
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
  const proxiesQuery = useEntities("proxies");
  const providersQuery = useEntities("feed-providers");
  const providerStatusesQuery = useProviderStatuses();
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
  const proxiesConfirmed = dependencyReadState(proxiesQuery) === "ready";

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

        {openAlertsQuery.isError && (
          <Note
            severity="warning"
            title="Could not load queue alerts"
            action={
              <button type="button" className="text-link" onClick={() => void openAlertsQuery.refetch()}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(openAlertsQuery.error)}</p>
          </Note>
        )}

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
              { label: "Proxy", value: queueProxyDisplay(queue.proxy, proxiesQuery.data, proxiesConfirmed) },
            ]}
          />
        </Section>

        <QueueSubscribersSection
          queueId={queue.id}
          status={status}
          providers={providersQuery.data ?? []}
          providersError={providersQuery.error}
          onRetryProviders={() => void providersQuery.refetch()}
          providerStatuses={providerStatusesQuery.data ?? []}
          providerStatusesPending={providerStatusesQuery.isPending}
          providerStatusesError={providerStatusesQuery.error}
          onRetryProviderStatuses={() => void providerStatusesQuery.refetch()}
          go={go}
        />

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
