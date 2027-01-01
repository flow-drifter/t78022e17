import { useState } from "react";
import { KeyRound, Lock, Plus, Router } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import {
  StaleSecret,
  useDeleteSecret,
  useReferences,
  useSaveSecret,
  useSecrets,
} from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useControllers } from "@/api/queries/unifi";
import type { SecretView } from "@/api/types";
import { idFromName } from "@/lib/ids";
import { SECRET_NAME } from "@/lib/secret-refs";
import { SECRET_DELIVERY } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import {
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  Note,
  Panels,
  Section,
  State,
  UnavailableAction,
  editMark,
} from "../../console/primitives";
import { CREATE_ID, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { InspectorShell } from "./inspector-shell";
import { Field } from "./field";
import { ListPage, ListRow } from "./list-page";
import { capitalise } from "../../console/table";
import { filteredRows } from "./row-filters";
import { sortedList, stateValue, timeValue, type ListRoute } from "./sorting";
import { loadingPanels } from "./loading";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  UniFiControllerImpactNote,
  secretDisplayName,
  useEntityConflictReload,
  type UniFiControllerImpact,
} from "./references";
import { mapWriteError } from "./write-feedback";

function edgeDeliveryBadge(state: SecretView["edges"][number]["state"]): { label: string; tone: string } {
  switch (state) {
    case "applied":
      return { label: "Applied", tone: "green" };
    case "pending":
      return { label: "Pending delivery", tone: "amber" };
    case "waiting_for_key":
      return { label: "Waiting for key", tone: "amber" };
    case "source_unavailable":
      return { label: "Source unavailable", tone: "red" };
    case "no_value":
      return { label: "Missing value", tone: "red" };
  }
}

function secretSourceBadge(secret: SecretView, verbose = false): { tone: string; label: string } {
  if (secret.writable) return { tone: "gray", label: verbose ? "Local secret" : "Local" };
  if (secret.source) {
    return {
      tone: "gray",
      label: verbose ? `External · ${escapeControl(secret.source)}` : escapeControl(secret.source),
    };
  }
  if (secret.source_unavailable) return { tone: "amber", label: "Source unavailable" };
  return { tone: "red", label: verbose ? "Missing secret" : "Missing" };
}

function secretWritePrecondition(isMissing: boolean, overwrite: boolean, base: SecretView) {
  if (isMissing) return { createOnly: true };
  if (!overwrite && base.revision) return { revision: base.revision, baseDisplayName: base.display_name };
  return {};
}

function secretSaveNotice(isMissing: boolean, valueChanged: boolean): string {
  if (isMissing) return "Secret created";
  return valueChanged ? "Secret updated" : "Display name updated";
}

function edgeDeliverySummary(secret: SecretView): { label: string; tone: string } {
  if (secret.source_unavailable && !secret.has_value) return { label: "Source unavailable", tone: "amber" };
  if (!secret.has_value) return { label: "Missing value", tone: "red" };
  if (secret.edges.length === 0) return { label: "Core only", tone: "gray" };
  const pending = secret.edges.filter((e) => e.state !== "applied");
  if (pending.length === 0) return { label: `${secret.edges.length} synced`, tone: "green" };
  return { label: `${pending.length} pending`, tone: "amber" };
}

export function LiveSecretsPage({
  selectedId,
  rowLink,
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const secretsQuery = useSecrets();
  const secrets = secretsQuery.data ?? [];

  const shown = filteredRows(secretsQuery, secrets, ["secret", "secrets"], [
    { kind: "source", param: "origin", of: (s) => ({ label: secretSourceBadge(s).label }) },
    { kind: "status", param: "state", of: (s) => ({ label: capitalise(edgeDeliverySummary(s).label.replace(/^\d+ /, "")) }) },
  ], route);
  const list = sortedList(
    shown.rows,
    [
      { column: "name", name: "Secret", value: (s) => secretDisplayName(s) },
      { column: "source", name: "Source", className: "col-secondary", value: (s) => secretSourceBadge(s).label },
      { column: "delivery", name: "Delivery", value: (s) => stateValue(edgeDeliverySummary(s)) },
      { column: "updated", name: "Updated", className: "col-secondary", value: (s) => timeValue(s.updated_at), desc: true },
    ],
    route,
  );

  return (
    <ListPage
      label="Secrets"
      actions={
        <a className="action secondary" {...go.link("secrets", CREATE_ID)}>
          <Plus size={15} />
          New secret
        </a>
      }
      notes={<PageReadNote query={secretsQuery} severity="critical" title="Could not load secrets" />}
      tools={shown.tools}
      columns={list.columns}
      query={secretsQuery}
      loading="Loading secrets…"
      empty={list.rows.length === 0 && (secrets.length === 0 ? "No secrets stored in Core yet." : shown.noMatch)}
      count={shown.count}
    >
      {list.rows.map((s) => {
        const delivery = edgeDeliverySummary(s);
        const label = secretDisplayName(s);
        return (
          <ListRow
            key={s.name}
            selected={selectedId === s.name}
            link={rowLink(s.name)}
            icon={s.writable ? KeyRound : Lock}
            name={
              <span title={escapeControl(s.display_name ? `${label} · ${s.name}` : label)}>
                {escapeControl(label)}
                {s.display_name && <small className="muted"> · {escapeControl(s.name)}</small>}
              </span>
            }
          >
            <td className="col-secondary">
              <State tone={secretSourceBadge(s).tone}>{secretSourceBadge(s).label}</State>
            </td>
            <td>
              <State tone={delivery.tone}>{delivery.label}</State>
            </td>
            <td className="col-secondary">{s.updated_at ? relativeTime(s.updated_at, undefined, { inline: true }) : "—"}</td>
          </ListRow>
        );
      })}
    </ListPage>
  );
}

export function SecretCreateForm({
  isActive,
  onCreated,
  onCancel,
}: Readonly<{
  /** Whether what opened the form still waits for it. */
  isActive?: () => boolean;
  onCreated: (name: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const secretsQuery = useSecrets();
  const saveSecret = useSaveSecret();
  const [displayName, setDisplayName] = useState("");
  const [name, setName] = useState("");
  const [nameEdited, setNameEdited] = useState(false);
  const [value, setValue] = useState("");
  const [saveError, setSaveError] = useState("");

  async function submitCreate() {
    setSaveError("");
    const key = name.trim();
    if (!SECRET_NAME.test(key)) {
      throw new Error("Secret key must be 1–64 lowercase letters, digits, hyphens, or underscores.");
    }
    const existing = (secretsQuery.data ?? []).find((s) => s.name === key);
    if (existing?.source) {
      throw new Error(`Secret "${key}" already exists. Choose a different key or edit the existing secret.`);
    }
    if (existing?.source_unavailable) {
      throw new Error(
        `An external secret source is unavailable, so Core cannot confirm whether "${key}" already exists there. Retry once the source responds.`,
      );
    }
    if (!value) {
      throw new Error("Enter a secret value.");
    }
    try {
      await saveSecret.mutateAsync({
        name: key,
        value,
        display_name: displayName.trim() || null,
        createOnly: true,
      });
      if (isActive && !isActive()) return;
      notify("Secret created");
      onCreated(key);
    } catch (e) {
      if (isActive && !isActive()) return;
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      <p>
        Secret values are encrypted at rest on Core and never returned to the browser. You can rename a local
        secret's display name later without rotating its value or changing references.
      </p>
      <InlineEdit
        dirty
        unsaved={Boolean(displayName || name || value)}
        error={saveError}
        noValidate
        errorTitle="Could not create secret"
        submit="Create secret"
        cancel={onCancel}
        apply={submitCreate}
      >
        <Section title="Secret settings">
          <Field
            label="Display name"
            help="Human-readable label (1–128 characters). References still use the secret key below."
            optional
          >
            <input
              aria-label="Display name"
              placeholder="e.g. Partner feed token"
              value={displayName}
              onChange={(e) => {
                const next = e.target.value;
                setDisplayName(next);
                if (!nameEdited) setName(idFromName(next));
              }}
            />
          </Field>
          <Field
            label="Secret key"
            help="Permanent reference key used in ${secret:name} across providers, proxies, queues and controllers."
          >
            <input
              aria-label="Secret key"
              required
              spellCheck={false}
              placeholder="partner-feed-token"
              value={name}
              onChange={(e) => {
                setNameEdited(true);
                setName(e.target.value);
              }}
            />
          </Field>
          <Field label="Secret value" help="Stored encrypted on Core; never readable again.">
            <input
              aria-label="Secret value"
              type="password"
              autoComplete="new-password"
              required
              value={value}
              onChange={(e) => setValue(e.target.value)}
            />
          </Field>
        </Section>
      </InlineEdit>
    </>
  );
}

function CreateSecretPanel({ go, dismiss }: Readonly<{ go: Go; dismiss: () => void }>) {
  return (
    <InspectorShell title="New secret" startsInForm dismiss={dismiss}>
      <div className="tab-body">
        <SecretCreateForm onCreated={(key) => go("secrets", key)} onCancel={dismiss} />
      </div>
    </InspectorShell>
  );
}

function SecretReadOnlyNotice({
  secret,
  isSourceUnavailable,
  onReloadSecrets,
}: Readonly<{
  secret: SecretView;
  isSourceUnavailable: boolean;
  onReloadSecrets: () => Promise<unknown>;
}>) {
  if (isSourceUnavailable) {
    return (
      <Note
        severity="warning"
        title="External secret source unavailable"
        action={
          <button type="button" className="text-link" onClick={() => void onReloadSecrets()}>
            Retry
          </button>
        }
      >
        <p>
          Core cannot reach an external secret source to confirm whether{" "}
          <code>{`\${secret:${escapeControl(secret.name)}}`}</code> is provided there. Creating a local replacement is
          disabled until the source responds so an existing external secret is not shadowed.
        </p>
      </Note>
    );
  }
  return (
    <Note title="Managed by external source">
      <p>
        This secret is provided by <strong>{escapeControl(secret.source)}</strong>. Its value and display name are
        defined by that source and cannot be edited from Picket Core.
      </p>
    </Note>
  );
}

function SecretSettingsTab({
  secret,
  controllerImpact,
  onReloadSecrets,
  onRetryUsage,
}: Readonly<{
  secret: SecretView;
  controllerImpact: UniFiControllerImpact;
  onReloadSecrets: () => Promise<{ isError: boolean; status: string; error: unknown; data: unknown }>;
  onRetryUsage: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveSecret = useSaveSecret();
  const isSourceUnavailable = !secret.source && secret.source_unavailable;
  const isMissingPlaceholder = !secret.source && !secret.source_unavailable;
  const savedLabel = secret.display_name ?? "";
  const [displayNameDraft, setDisplayNameDraft] = useState<string | null>(null);
  const [newValue, setNewValue] = useState("");
  const [editBase, setEditBase] = useState<SecretView | null>(null);
  const [saveError, setSaveError] = useState("");
  const [staleSecret, setStaleSecret] = useState<StaleSecret | null>(null);

  const baseSecret = editBase ?? secret;
  const baseLabel = baseSecret.display_name ?? "";
  const displayName = displayNameDraft ?? savedLabel;
  const labelChanged = displayNameDraft !== null && displayName.trim() !== baseLabel;
  const valueChanged = newValue.length > 0;
  const dirty = isMissingPlaceholder ? valueChanged : labelChanged || valueChanged;

  function clearDraftState() {
    setDisplayNameDraft(null);
    setNewValue("");
    setEditBase(null);
    setSaveError("");
    setStaleSecret(null);
  }

  const conflictReload = useEntityConflictReload(onReloadSecrets, clearDraftState);

  function resetForm() {
    conflictReload.clearReloadError();
    clearDraftState();
  }

  if (isSourceUnavailable || (!secret.writable && !isMissingPlaceholder)) {
    return (
      <SecretReadOnlyNotice
        secret={secret}
        isSourceUnavailable={isSourceUnavailable}
        onReloadSecrets={onReloadSecrets}
      />
    );
  }

  function handleDisplayNameChange(next: string) {
    setStaleSecret(null);
    conflictReload.clearReloadError();
    if (next === savedLabel || (editBase !== null && next === baseLabel)) {
      setDisplayNameDraft(null);
      if (!newValue) setEditBase(null);
      return;
    }
    if (editBase === null) setEditBase(secret);
    setDisplayNameDraft(next);
  }

  function handleValueChange(next: string) {
    setStaleSecret(null);
    conflictReload.clearReloadError();
    if (!next && displayNameDraft === null) setEditBase(null);
    else if (next && editBase === null) setEditBase(secret);
    setNewValue(next);
  }

  async function applyChanges(overwrite: boolean) {
    setSaveError("");
    setStaleSecret(null);
    conflictReload.clearReloadError();
    if (isMissingPlaceholder && !valueChanged) {
      throw new Error("Enter a secret value to create this local secret.");
    }
    const body: { value?: string; display_name?: string | null } = {};
    if (valueChanged) body.value = newValue;
    if (labelChanged) body.display_name = displayName.trim() || null;
    try {
      await saveSecret.mutateAsync({
        name: secret.name,
        ...body,
        ...secretWritePrecondition(isMissingPlaceholder, overwrite, baseSecret),
      });
      resetForm();
      notify(secretSaveNotice(isMissingPlaceholder, valueChanged));
    } catch (e) {
      if (e instanceof StaleSecret) {
        setStaleSecret(e);
        return;
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      submit={isMissingPlaceholder ? "Create secret" : undefined}
      cancel={resetForm}
      saving={saveSecret.isPending || conflictReload.reloading}
      apply={() => applyChanges(false)}
      footerNote={
        staleSecret && (
          <EntityConflictBanner
            title="Secret changed elsewhere"
            message={staleSecret.message}
            busy={saveSecret.isPending}
            reloading={conflictReload.reloading}
            reloadError={conflictReload.reloadError}
            onReload={conflictReload.reload}
            onOverwrite={
              isMissingPlaceholder
                ? undefined
                : () => void applyChanges(true).catch((err: unknown) => setSaveError(errorMessage(err)))
            }
          />
        )
      }
    >
      <Section title="Secret settings">
        {isMissingPlaceholder && (
          <Note severity="warning" title="Referenced secret is missing">
            <p>
              Configuration references <code>{`\${secret:${escapeControl(secret.name)}}`}</code>, but no source
              provides a value yet. Enter a value below to store it locally in Core.
            </p>
          </Note>
        )}
        <Field
          label="Display name"
          help={`Label shown across the console. Without one, the console shows the secret key. Updating only the display name keeps the stored value, revision and all \${secret:name} references unchanged.`}
          optional
        >
          <input
            aria-label="Display name"
            placeholder="e.g. Partner feed token"
            value={displayName}
            {...editMark(labelChanged)}
            onChange={(e) => handleDisplayNameChange(e.target.value)}
          />
        </Field>
        <Field
          label={isMissingPlaceholder ? "Secret value" : "Rotate secret value"}
          help={
            isMissingPlaceholder
              ? "Stored encrypted on Core; never readable again."
              : "Leave blank to keep the current encrypted value and revision unchanged."
          }
        >
          <input
            aria-label={isMissingPlaceholder ? "Secret value" : "Rotate secret value"}
            type="password"
            autoComplete="new-password"
            placeholder={isMissingPlaceholder ? "Enter secret value" : "Leave blank to keep current value"}
            value={newValue}
            {...editMark(valueChanged)}
            onChange={(e) => handleValueChange(e.target.value)}
          />
          {valueChanged && (
            <p className="hint">
              If this is the key of another service, store it as a new secret and choose that one in the provider or
              proxy. Otherwise the old service can receive it too.
            </p>
          )}
        </Field>
        {valueChanged && (
          <UniFiControllerImpactNote
            impact={controllerImpact}
            actionDescription="Rotating this secret's value"
            confirmedDetail="Changing only the display name leaves controller generations untouched."
            onRetry={onRetryUsage}
          />
        )}
      </Section>
    </InlineEdit>
  );
}

function SecretDeleteControl({
  secret,
  title,
  refsQuery,
  onDelete,
}: Readonly<{
  secret: SecretView;
  title: string;
  refsQuery: ReturnType<typeof useReferences>;
  onDelete: () => Promise<void>;
}>) {
  if (secret.writable) {
    return (
      <LiveDeleteSection
        noun="secret"
        name={title}
        references={refsQuery.data}
        referencesPending={refsQuery.isPending}
        referencesError={refsQuery.isError}
        onRetryReferences={() => void refsQuery.refetch()}
        onDelete={onDelete}
      />
    );
  }
  if (!secret.source) return null;
  return (
    <div className="delete-row">
      <UnavailableAction reason={`Managed by external source "${secret.source}". Delete it in that source.`}>
        Delete secret
      </UnavailableAction>
    </div>
  );
}

function SecretEdgeDeliverySection({
  edges,
  go,
}: Readonly<{
  edges: SecretView["edges"];
  go: Go;
}>) {
  if (edges.length === 0) return null;
  return (
    <Section title="Edge delivery">
      {edges.map((e) => {
        const delivery = edgeDeliveryBadge(e.state);
        const guidance = SECRET_DELIVERY[e.state]?.help;
        return (
          <div key={e.edge} className="live-card">
            <LinkRow
              go={go}
              page="unifi"
              id={e.edge}
              label={escapeControl(e.name || e.edge)}
              meta={
                <span className="row">
                  <State tone={e.online ? "green" : "gray"}>{e.online ? "Online" : "Offline"}</State>
                  <State tone={delivery.tone}>{delivery.label}</State>
                </span>
              }
              icon={<Router size={16} />}
            />
            <details className="settings-group">
              <summary>Delivery details for {escapeControl(e.name || e.edge)}</summary>
              {guidance && <p className="muted">{guidance}</p>}
              <FactList
                rows={[
                  { label: "Connectivity", value: e.online ? "Online" : "Offline" },
                  { label: "Sent revision", value: e.sent_revision ? <code>{escapeControl(e.sent_revision)}</code> : "—" },
                  {
                    label: "Applied revision",
                    value: e.applied_revision ? <code>{escapeControl(e.applied_revision)}</code> : "—",
                  },
                ]}
              />
            </details>
          </div>
        );
      })}
    </Section>
  );
}

function SecretOverviewTab({
  secret,
  matchingControllers,
  controllersError,
  edgeNames,
  refsNotFound,
  go,
  onOpenSettings,
  onRetrySecrets,
  onRetryControllers,
}: Readonly<{
  secret: SecretView;
  matchingControllers: ReturnType<typeof useControllers>["data"];
  controllersError: unknown;
  edgeNames: Map<string, string>;
  refsNotFound: boolean;
  go: Go;
  onOpenSettings: () => void;
  onRetrySecrets: () => void;
  onRetryControllers: () => void;
}>) {
  const title = secretDisplayName(secret);
  const badge = secretSourceBadge(secret, true);
  const controllers = matchingControllers ?? [];
  const isSourceUnavailable = !secret.source && secret.source_unavailable;
  const isConfirmedMissing = !secret.source && !secret.source_unavailable;
  let sourceLabel = "Not stored";
  if (secret.source) sourceLabel = escapeControl(secret.source);
  else if (isSourceUnavailable) sourceLabel = "External source unavailable";

  return (
    <>
      <Identity icon={secret.writable ? <KeyRound size={22} /> : <Lock size={22} />} title={escapeControl(title)}>
        <State tone={badge.tone}>{badge.label}</State>
      </Identity>

      {isSourceUnavailable && (
        <Note
          severity="warning"
          title="External secret source unavailable"
          action={
            <button type="button" className="text-link" onClick={onRetrySecrets}>
              Retry
            </button>
          }
        >
          <p>
            Core cannot reach an external secret source to confirm whether this secret exists there. Wait for the
            source to recover before creating a local secret.
          </p>
        </Note>
      )}

      {isConfirmedMissing && (
        <Note
          severity="warning"
          title="Secret not stored in Core"
          action={
            <button type="button" className="action primary" onClick={onOpenSettings}>
              Create local secret
            </button>
          }
        >
          <p>
            No secret named <code>{escapeControl(secret.name)}</code> is currently provided by Core or an external
            source. Create a local secret in Settings to supply its write-only value.
          </p>
        </Note>
      )}

      <Section title="Secret details">
        <FactList
          rows={[
            { label: "Reference key", value: <CopyValue label="Copy secret reference" value={`\${secret:${secret.name}}`} /> },
            { label: "Source", value: sourceLabel },
            { label: "Value stored", value: secret.has_value ? "Yes (write-only)" : "No" },
            { label: "Revision", value: secret.revision ? <code>{escapeControl(secret.revision)}</code> : "—" },
            { label: "Last updated", value: secret.updated_at ? timestamp(secret.updated_at) : "—" },
          ]}
        />
      </Section>

      <SecretEdgeDeliverySection edges={secret.edges} go={go} />

      {controllersError != null && (
        <ReadErrorNote
          title="Could not check UniFi controllers"
          error={controllersError}
          onRetry={onRetryControllers}
        />
      )}

      {controllers.length > 0 && (
        <Section title="UniFi controllers">
          {controllers.map((ctrl) => (
            <LinkRow
              key={ctrl.edge}
              go={go}
              page="unifi"
              id={ctrl.edge}
              label={escapeControl(edgeNames.get(ctrl.edge) || ctrl.edge)}
              meta={`${escapeControl(ctrl.url)} · ${ctrl.api_key_set ? "Key available" : "Key missing"}`}
              icon={<Router size={16} />}
            />
          ))}
        </Section>
      )}

      {refsNotFound ? (
        <Section title="Related">
          <p className="muted">Not referenced by any configured resource yet.</p>
        </Section>
      ) : (
        <LiveReferences kind="secret" id={secret.name} go={go} showUses={false} />
      )}
    </>
  );
}

export function LiveSecretInspector({
  secretName,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  secretName: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const secretsQuery = useSecrets();
  const refsQuery = useReferences("secret", secretName, secretName !== CREATE_ID);
  const controllersQuery = useControllers();
  const edgesQuery = useEdges();
  const deleteSecret = useDeleteSecret();
  const saveSecret = useSaveSecret();

  if (secretName === CREATE_ID) {
    return <CreateSecretPanel go={go} dismiss={dismiss} />;
  }

  const secret = secretsQuery.data?.find((s) => s.name === secretName);
  const refsNotFound =
    refsQuery.isError && refsQuery.error instanceof ApiError && refsQuery.error.status === 404;
  const refsFailed = refsQuery.isError && !refsQuery.data && !refsNotFound;
  const matchingControllers = (controllersQuery.data ?? []).filter((c) => c.api_key_secret === secretName);
  const refControllerEdges = (refsQuery.data?.used_by ?? [])
    .filter((u) => u.kind === "edge" && u.field === "unifi.api_key_secret")
    .map((u) => u.id);
  const edgeNames = new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", e.name || e.id || ""]));
  const confirmedControllerGateways = [
    ...new Set([...matchingControllers.map((c) => c.edge), ...refControllerEdges]),
  ].map((id) => edgeNames.get(id) || id);
  const controllerImpact: UniFiControllerImpact = {
    gateways: confirmedControllerGateways,
    pending:
      (controllersQuery.isPending && !controllersQuery.data) || (refsQuery.isPending && !refsQuery.data),
    error:
      (controllersQuery.isError && !controllersQuery.data ? controllersQuery.error : null) ??
      (refsFailed ? refsQuery.error : null),
  };

  async function handleDelete() {
    await deleteSecret.mutateAsync(secretName);
    notify("Secret deleted");
    go.list();
  }

  function retryUsageChecks() {
    if (controllersQuery.isError || !controllersQuery.data) void controllersQuery.refetch();
    if (refsFailed || (!refsQuery.data && !refsNotFound)) void refsQuery.refetch();
  }

  function renderBody() {
    if (secretsQuery.isPending && !secret) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading secret…")} />;
    if (secretsQuery.isError && !secret) {
      return (
        <InspectorErrorState
          title="Could not load secret"
          error={secretsQuery.error}
          onRetry={() => void secretsQuery.refetch()}
        />
      );
    }

    let resolvedSecret = secret;
    if (!resolvedSecret) {
      if (!SECRET_NAME.test(secretName)) {
        return (
          <Note severity="warning" title="Secret not stored in Core">
            <p>
              <code>{escapeControl(secretName)}</code> is not a valid secret key (use 1–64 lowercase letters, digits,
              hyphens, or underscores).
            </p>
          </Note>
        );
      }
      if (refsQuery.isPending) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Checking secret references…")} />;
      if (refsFailed) {
        return (
          <InspectorErrorState
            title="Could not check secret references"
            error={refsQuery.error}
            onRetry={() => void refsQuery.refetch()}
          />
        );
      }
      resolvedSecret = {
        name: secretName,
        reference: `\${secret:${secretName}}`,
        source: "",
        writable: false,
        has_value: false,
        source_unavailable: false,
        edges: [],
      };
    }

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          {
            label: "Overview",
            content: (
              <SecretOverviewTab
                secret={resolvedSecret}
                matchingControllers={matchingControllers}
                controllersError={controllersQuery.isError && !controllersQuery.data ? controllersQuery.error : null}
                edgeNames={edgeNames}
                refsNotFound={refsNotFound}
                go={go}
                onOpenSettings={() => setTab("Settings")}
                onRetrySecrets={() => void secretsQuery.refetch()}
                onRetryControllers={() => void controllersQuery.refetch()}
              />
            ),
          },
          {
            label: "Settings",
            content: (
              <>
                <SecretSettingsTab
                  key={resolvedSecret.name}
                  secret={resolvedSecret}
                  controllerImpact={controllerImpact}
                  onReloadSecrets={() => secretsQuery.refetch()}
                  onRetryUsage={retryUsageChecks}
                />
                <SecretDeleteControl
                  secret={resolvedSecret}
                  title={secretDisplayName(resolvedSecret)}
                  refsQuery={refsQuery}
                  onDelete={handleDelete}
                />
              </>
            ),
          },
        ]}
      />
    );
  }

  return (
    <InspectorShell
      title={escapeControl(secret ? secretDisplayName(secret) : secretName)}
      rename={
        secret?.writable && secret.source
          ? {
              id: secret.name,
              name: secretDisplayName(secret),
              save: (name) =>
                saveSecret.mutateAsync({
                  name: secret.name,
                  display_name: name,
                  ...secretWritePrecondition(false, false, secret),
                }),
            }
          : undefined
      }
      dismiss={dismiss}
    >
      {renderBody()}
    </InspectorShell>
  );
}
