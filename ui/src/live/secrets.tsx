import { useMemo, useState } from "react";
import { KeyRound, Lock, Plus, Router, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { StaleSecret, useDeleteSecret, useReferences, useSaveSecret, useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useControllers } from "@/api/queries/unifi";
import type { SecretView } from "@/api/types";
import { slugFromName } from "@/lib/ids";
import { SECRET_NAME } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import {
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingLabel,
  State,
  UnavailableAction,
  editMark,
} from "../../console/primitives";
import { CREATE_ID, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  InspectorErrorState,
  LiveDeleteSection,
  LiveReferences,
  liveCountText,
  secretDisplayName,
  shouldSelectLiveRow,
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
  if (secret.writable) return { tone: "blue", label: verbose ? "Local secret" : "Local" };
  if (secret.source) return { tone: "gray", label: verbose ? `External · ${escapeControl(secret.source)}` : escapeControl(secret.source) };
  return { tone: "red", label: verbose ? "Missing secret" : "Missing" };
}

function secretWritePrecondition(isMissing: boolean, overwrite: boolean, revision: string | null | undefined) {
  if (isMissing) return { createOnly: true };
  if (!overwrite && revision) return { revision };
  return {};
}

function secretSaveNotice(isMissing: boolean, valueChanged: boolean): string {
  if (isMissing) return "Secret created";
  return valueChanged ? "Secret updated" : "Display name updated";
}

function edgeDeliverySummary(secret: SecretView): { label: string; tone: string } {
  if (!secret.has_value) return { label: "Missing value", tone: "red" };
  if (secret.edges.length === 0) return { label: "Core only", tone: "gray" };
  const pending = secret.edges.filter((e) => e.state !== "applied");
  if (pending.length === 0) return { label: `${secret.edges.length} synced`, tone: "green" };
  return { label: `${pending.length} pending`, tone: "amber" };
}

export function LiveSecretsPage({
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
  const secretsQuery = useSecrets();
  const total = secretsQuery.data?.length ?? 0;
  const needle = search.trim().toLowerCase();
  const secrets = useMemo(() => {
    const items = secretsQuery.data ?? [];
    if (!needle) return items;
    return items.filter(
      (s) =>
        s.name.toLowerCase().includes(needle) ||
        (s.display_name ?? "").toLowerCase().includes(needle) ||
        s.source.toLowerCase().includes(needle),
    );
  }, [secretsQuery.data, needle]);

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label="Filter secrets"
          placeholder="Filter by display name, key, or source"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("secrets", CREATE_ID)}>
          <Plus size={15} />
          New secret
        </button>
      </div>
      {secretsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load secrets">
            <p>{errorMessage(secretsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void secretsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Secrets" className="grid">
          <thead>
            <tr>
              <th>Secret</th>
              <th>Source</th>
              <th>Delivery</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {secrets.map((s) => {
              const delivery = edgeDeliverySummary(s);
              const label = secretDisplayName(s);
              return (
                <tr
                  key={s.name}
                  aria-selected={selectedId === s.name || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(s.name);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(s.name)}>
                      {s.writable ? <KeyRound size={16} /> : <Lock size={16} />}
                      <span>
                        {escapeControl(label)}
                        {s.display_name && <small className="muted"> · {escapeControl(s.name)}</small>}
                      </span>
                    </a>
                  </td>
                  <td>
                    <State tone={secretSourceBadge(s).tone}>{secretSourceBadge(s).label}</State>
                  </td>
                  <td>
                    <State tone={delivery.tone}>{delivery.label}</State>
                  </td>
                  <td>{s.updated_at ? relativeTime(s.updated_at, undefined, { inline: true }) : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {secretsQuery.isPending && <p className="log-empty">Loading secrets…</p>}
        {!secretsQuery.isPending && !secretsQuery.error && secrets.length === 0 && (
          <p className="log-empty">
            {needle ? "No secrets match this filter." : "No secrets stored in Core yet."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveCountText(secrets.length, total, "secret", "secrets")}</output>
      </footer>
    </>
  );
}

function CreateSecretPanel({ go, dismiss }: Readonly<{ go: Go; dismiss: () => void }>) {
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
    if ((secretsQuery.data ?? []).some((s) => s.name === key && Boolean(s.source))) {
      throw new Error(`Secret "${key}" already exists. Choose a different key or edit the existing secret.`);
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
      notify("Secret created");
      go("secrets", key);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      <div className="panel-head">
        <strong>New secret</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <p>
            Secret values are encrypted at rest on Core and never returned to the browser. You can rename a local
            secret's display name later without rotating its value or changing references.
          </p>
          <InlineEdit
            dirty={Boolean(displayName || name || value)}
            error={saveError}
            submit="Create secret"
            cancel={dismiss}
            apply={submitCreate}
          >
            <div className="field">
              <SettingLabel
                label="Display name"
                help="Optional human-readable label (1–128 characters). References still use the secret key below."
              />
              <input
                aria-label="Display name"
                placeholder="e.g. Partner feed token"
                value={displayName}
                onChange={(e) => {
                  const next = e.target.value;
                  setDisplayName(next);
                  if (!nameEdited) setName(slugFromName(next));
                }}
              />
            </div>
            <div className="field">
              <SettingLabel
                label="Secret key"
                help="Permanent reference key used in ${secret:name} across providers, proxies, queues and controllers."
              />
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
            </div>
            <div className="field">
              <SettingLabel label="Secret value" help="Stored encrypted on Core; never readable again." />
              <input
                aria-label="Secret value"
                type="password"
                autoComplete="new-password"
                required
                value={value}
                onChange={(e) => setValue(e.target.value)}
              />
            </div>
          </InlineEdit>
        </div>
      </div>
    </>
  );
}

function SecretSettingsTab({
  secret,
  usedByControllers,
}: Readonly<{
  secret: SecretView;
  usedByControllers: boolean;
}>) {
  const { notify } = useLiveSession();
  const saveSecret = useSaveSecret();
  const isMissingPlaceholder = !secret.source;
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

  if (!secret.writable && !isMissingPlaceholder) {
    return (
      <Note title="Managed by external source">
        <p>
          This secret is provided by <strong>{escapeControl(secret.source)}</strong>. Its value and display name are
          defined by that source and cannot be edited from Picket Core.
        </p>
      </Note>
    );
  }

  function resetForm() {
    setDisplayNameDraft(null);
    setNewValue("");
    setEditBase(null);
    setSaveError("");
    setStaleSecret(null);
  }

  async function applyChanges(overwrite: boolean) {
    setSaveError("");
    setStaleSecret(null);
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
        ...secretWritePrecondition(isMissingPlaceholder, overwrite, baseSecret.revision),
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
      apply={() => applyChanges(false)}
      footerNote={
        staleSecret && (
          <EntityConflictBanner
            title="Secret changed elsewhere"
            message={staleSecret.message}
            busy={saveSecret.isPending}
            onReload={resetForm}
            onOverwrite={() => void applyChanges(true).catch((err: unknown) => setSaveError(errorMessage(err)))}
          />
        )
      }
    >
      {isMissingPlaceholder && (
        <Note severity="warning" title="Referenced secret is missing">
          <p>
            Configuration references <code>{`\${secret:${escapeControl(secret.name)}}`}</code>, but no source
            provides a value yet. Enter a value below to store it locally in Core.
          </p>
        </Note>
      )}
      <div className="field">
        <SettingLabel
          label="Display name"
          help="Optional label shown across the console. Updating only the display name keeps the stored value, revision and all ${secret:name} references unchanged."
        />
        <input
          aria-label="Display name"
          placeholder={secret.name}
          value={displayName}
          {...editMark(labelChanged)}
          onChange={(e) => {
            const next = e.target.value;
            setStaleSecret(null);
            if (next === savedLabel || (editBase !== null && next === baseLabel)) {
              setDisplayNameDraft(null);
              if (!newValue) setEditBase(null);
            } else {
              if (editBase === null) setEditBase(secret);
              setDisplayNameDraft(next);
            }
          }}
        />
      </div>
      <div className="field">
        <SettingLabel
          label={isMissingPlaceholder ? "Secret value" : "Rotate secret value"}
          help={
            isMissingPlaceholder
              ? "Stored encrypted on Core; never readable again."
              : "Leave blank to keep the current encrypted value and revision unchanged."
          }
        />
        <input
          aria-label={isMissingPlaceholder ? "Secret value" : "Rotate secret value"}
          type="password"
          autoComplete="new-password"
          placeholder={isMissingPlaceholder ? "Enter secret value" : "Leave blank to keep current value"}
          value={newValue}
          {...editMark(valueChanged)}
          onChange={(e) => {
            const next = e.target.value;
            setStaleSecret(null);
            if (!next && displayNameDraft === null) setEditBase(null);
            else if (next && editBase === null) setEditBase(secret);
            setNewValue(next);
          }}
        />
      </div>
      {usedByControllers && valueChanged && (
        <Note severity="warning" title="UniFi controller generation will renew">
          <p>
            Rotating this secret's value starts a new UniFi controller generation for every gateway using it. Changing
            only the display name leaves controller generations untouched.
          </p>
        </Note>
      )}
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
        onDelete={onDelete}
      />
    );
  }
  if (!secret.source) return null;
  return (
    <Section title="Delete">
      <UnavailableAction reason={`Managed by external source "${secret.source}". Delete it in that source.`}>
        Delete secret
      </UnavailableAction>
    </Section>
  );
}

function SecretOverviewTab({
  secret,
  matchingControllers,
  edgeNames,
  refsQuery,
  go,
  onDelete,
}: Readonly<{
  secret: SecretView;
  matchingControllers: ReturnType<typeof useControllers>["data"];
  edgeNames: Map<string, string>;
  refsQuery: ReturnType<typeof useReferences>;
  go: Go;
  onDelete: () => Promise<void>;
}>) {
  const title = secretDisplayName(secret);
  const badge = secretSourceBadge(secret, true);
  const controllers = matchingControllers ?? [];
  return (
    <>
      <Identity icon={secret.writable ? <KeyRound size={22} /> : <Lock size={22} />} title={escapeControl(title)}>
        <State tone={badge.tone}>{badge.label}</State>
      </Identity>

      <Section title="Secret details">
        <FactList
          rows={[
            { label: "Reference key", value: <CopyValue label="Copy secret reference" value={`\${secret:${secret.name}}`} /> },
            { label: "Display name", value: secret.display_name ? escapeControl(secret.display_name) : "—" },
            { label: "Source", value: secret.source ? escapeControl(secret.source) : "Not stored" },
            { label: "Value stored", value: secret.has_value ? "Yes (write-only)" : "No" },
            { label: "Revision", value: secret.revision ? escapeControl(secret.revision.slice(0, 16)) : "—" },
            { label: "Last updated", value: secret.updated_at ? timestamp(secret.updated_at) : "—" },
          ]}
        />
      </Section>

      {secret.edges.length > 0 && (
        <Section title="Edge delivery">
          {secret.edges.map((e) => {
            const delivery = edgeDeliveryBadge(e.state);
            return (
              <LinkRow
                key={e.edge}
                go={go}
                page="unifi"
                id={e.edge}
                label={escapeControl(e.name || e.edge)}
                meta={<State tone={delivery.tone}>{delivery.label}</State>}
                icon={<Router size={16} />}
              />
            );
          })}
        </Section>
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

      <LiveReferences kind="secret" id={secret.name} go={go} showUses={false} />

      <SecretDeleteControl secret={secret} title={title} refsQuery={refsQuery} onDelete={onDelete} />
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

  if (secretName === CREATE_ID) {
    return <CreateSecretPanel go={go} dismiss={dismiss} />;
  }

  const secret = secretsQuery.data?.find((s) => s.name === secretName);
  const matchingControllers = (controllersQuery.data ?? []).filter((c) => c.api_key_secret === secretName);
  const edgeNames = new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", e.name || e.id || ""]));

  async function handleDelete() {
    await deleteSecret.mutateAsync(secretName);
    notify("Secret deleted");
    go("secrets");
  }

  function renderBody() {
    if (secretsQuery.isPending && !secret) return <p>Loading secret…</p>;
    if (secretsQuery.isError && !secret) {
      return (
        <InspectorErrorState
          title="Could not load secret"
          error={secretsQuery.error}
          onRetry={() => void secretsQuery.refetch()}
        />
      );
    }
    if (!secret) {
      return (
        <>
          <Note severity="warning" title="Secret not stored in Core">
            <p>
              No secret named <code>{escapeControl(secretName)}</code> is currently provided by Core or an external
              source. Any references below are missing and need a secret value.
            </p>
          </Note>
          <LiveReferences kind="secret" id={secretName} go={go} showUses={false} />
        </>
      );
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
                secret={secret}
                matchingControllers={matchingControllers}
                edgeNames={edgeNames}
                refsQuery={refsQuery}
                go={go}
                onDelete={handleDelete}
              />
            ),
          },
          {
            label: "Settings",
            content: (
              <SecretSettingsTab
                key={secret.name}
                secret={secret}
                usedByControllers={matchingControllers.length > 0}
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
        <strong>{escapeControl(secret ? secretDisplayName(secret) : secretName)}</strong>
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
