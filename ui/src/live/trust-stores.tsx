import { useEffect, useMemo, useState, type ChangeEvent, type ReactNode } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Plus, ShieldCheck, Upload, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { reloadAfterConflict, useReferences } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import type { Alert, CertificateSummary, Issue, Outcome, TrustStoreDef } from "@/api/types";
import { isSlug, slugFromName } from "@/lib/ids";
import { pemProblem } from "@/lib/pem";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  Identity,
  InlineEdit,
  ListSearch,
  Note,
  Panels,
  Section,
  SettingLabel,
  State,
  Toggle,
  editMark,
} from "../../console/primitives";
import { CREATE_ID, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  LiveDeleteSection,
  LiveReferences,
  ResourceAlertsSection,
  alertDetailString,
  liveCountText,
  shouldSelectLiveRow,
} from "./references";
import { mapWriteError } from "./write-feedback";

const EXPIRY_WARN_MS = 30 * 86_400 * 1000;

export type CertHealthKind = "expired" | "expiring" | "not_yet_valid" | "unknown" | "valid";

export interface CertHealthBadge {
  kind: CertHealthKind;
  label: string;
  tone: "red" | "amber" | "green" | "gray";
}

interface TrustStoreSaveNotice {
  storeId: string;
  action: "created" | "saved";
  warnings: Issue[];
}

// Handoff for creation warnings across the CREATE_ID -> storeId inspector remount, scoped per QueryClient.
const pendingCreateNotices = new WeakMap<QueryClient, TrustStoreSaveNotice>();

export function appendPemText(current: string, imported: string): string {
  return current.trim() ? `${current.trimEnd()}\n${imported}` : imported;
}

export function trustStoreSaveWarnings(outcome: Outcome | undefined, storeId: string): Issue[] {
  return (outcome?.warnings ?? []).filter(
    (w) =>
      w.severity === "warning" &&
      w.message.trim().length > 0 &&
      (!w.entity || w.entity === "trust_store") &&
      (!w.id || w.id === storeId),
  );
}

export function TrustStoreSaveWarningsNote({
  title,
  lead,
  warnings,
  action,
}: Readonly<{
  title: string;
  lead?: string;
  warnings: readonly Issue[];
  action?: ReactNode;
}>) {
  if (warnings.length === 0) return null;
  return (
    <div role="status" aria-live="polite">
      <Note severity="warning" title={title} action={action}>
        {lead && <p>{lead}</p>}
        {warnings.map((w, idx) => (
          <p key={`${w.code}:${w.field ?? ""}:${idx}`}>{escapeControl(w.message)}</p>
        ))}
      </Note>
    </div>
  );
}

function trustStoreMatchesSearch(store: TrustStoreDef, needle: string): boolean {
  if (!needle) return true;
  if (store.name.toLowerCase().includes(needle) || store.id.toLowerCase().includes(needle)) {
    return true;
  }
  return (store.certificates ?? []).some(
    (c) => typeof c.subject === "string" && c.subject.toLowerCase().includes(needle),
  );
}

function alertMatchesCert(alert: Alert, cert: CertificateSummary): boolean {
  const subject = alertDetailString(alert, "subject");
  const notAfter = alertDetailString(alert, "not_after");
  if (subject === undefined && notAfter === undefined) return false;
  if (subject !== undefined && subject !== cert.subject) return false;
  if (notAfter !== undefined && notAfter !== cert.not_after) return false;
  return true;
}

export function certExpiryState(
  cert: CertificateSummary,
  nowMs: number,
  alerts: readonly Alert[] = [],
): CertHealthBadge {
  const afterMs = Date.parse(cert.not_after);
  const beforeMs = Date.parse(cert.not_before);
  const matching = alerts.filter((a) => alertMatchesCert(a, cert));
  if (
    (Number.isFinite(afterMs) && afterMs <= nowMs) ||
    matching.some((a) => a.kind === "trust_store_certificate_expired")
  ) {
    return { kind: "expired", label: "Expired", tone: "red" };
  }
  if (!Number.isFinite(afterMs)) {
    if (matching.some((a) => a.kind === "trust_store_certificate_expiring")) {
      return { kind: "expiring", label: "Expiring soon", tone: "amber" };
    }
    return { kind: "unknown", label: "Unknown", tone: "gray" };
  }
  if (Number.isFinite(beforeMs) && beforeMs > nowMs) {
    return { kind: "not_yet_valid", label: "Not yet valid", tone: "amber" };
  }
  if (
    afterMs - nowMs <= EXPIRY_WARN_MS ||
    matching.some((a) => a.kind === "trust_store_certificate_expiring")
  ) {
    return { kind: "expiring", label: "Expiring soon", tone: "amber" };
  }
  return { kind: "valid", label: "Valid", tone: "green" };
}

export function storeSummaryBadge(
  store: TrustStoreDef,
  alerts: readonly Alert[],
  nowMs: number,
): { label: string; tone: "red" | "amber" | "green" | "gray" } {
  const certs = store.certificates ?? [];
  const states = certs.map((c) => certExpiryState(c, nowMs, alerts));
  const hasExpired =
    alerts.some((a) => a.kind === "trust_store_certificate_expired") ||
    states.some((s) => s.kind === "expired");
  if (hasExpired) {
    return { label: "Expired cert", tone: "red" };
  }
  const hasExpiring =
    alerts.some((a) => a.kind === "trust_store_certificate_expiring") ||
    states.some((s) => s.kind === "expiring");
  if (hasExpiring) {
    return { label: "Expiring soon", tone: "amber" };
  }
  if (states.some((s) => s.kind === "not_yet_valid")) {
    return { label: "Not yet valid", tone: "amber" };
  }
  if (states.some((s) => s.kind === "unknown")) {
    return { label: "Unknown", tone: "gray" };
  }
  if (certs.length === 0) {
    return { label: store.mozilla_roots !== false ? "Mozilla only" : "Empty", tone: "gray" };
  }
  return { label: `${certs.length} ${certs.length === 1 ? "cert" : "certs"}`, tone: "green" };
}

function alertsForTrustStore(alerts: readonly Alert[], storeId: string): Alert[] {
  return alerts.filter((a) => {
    if (a.state !== "open") return false;
    if (a.kind !== "trust_store_certificate_expiring" && a.kind !== "trust_store_certificate_expired") {
      return false;
    }
    const detailStore = alertDetailString(a, "trust_store");
    return detailStore !== undefined ? detailStore === storeId : a.dedupe_key.startsWith(`${a.kind}:${storeId}:`);
  });
}

export function LiveTrustStoresPage({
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
  const storesQuery = useEntities("trust-stores");
  const openAlertsQuery = useOpenAlerts();
  const [nowMs] = useState(() => Date.now());
  const total = storesQuery.data?.length ?? 0;
  const needle = search.trim().toLowerCase();

  const stores = useMemo(() => {
    const items = storesQuery.data ?? [];
    if (!needle) return items;
    return items.filter((s) => trustStoreMatchesSearch(s, needle));
  }, [storesQuery.data, needle]);
  const openAlerts = openAlertsQuery.data ?? [];

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label="Filter trust stores"
          placeholder="Filter trust stores by name, ID, or certificate subject"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("stores", CREATE_ID)}>
          <Plus size={15} />
          New trust store
        </button>
      </div>
      {storesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load trust stores">
            <p>{errorMessage(storesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void storesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Trust stores" className="grid">
          <thead>
            <tr>
              <th>Trust store</th>
              <th>Mozilla roots</th>
              <th>Certificates</th>
            </tr>
          </thead>
          <tbody>
            {stores.map((s) => {
              const matchingAlerts = alertsForTrustStore(openAlerts, s.id);
              const badge = storeSummaryBadge(s, matchingAlerts, nowMs);
              return (
                <tr
                  key={s.id}
                  aria-selected={selectedId === s.id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(s.id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(s.id)}>
                      <ShieldCheck size={16} />
                      <span>{escapeControl(s.name || s.id)}</span>
                    </a>
                  </td>
                  <td>{s.mozilla_roots !== false ? "Included" : "Custom only"}</td>
                  <td>
                    <State tone={badge.tone}>{badge.label}</State>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {storesQuery.isPending && <p className="log-empty">Loading trust stores…</p>}
        {!storesQuery.isPending && !storesQuery.error && stores.length === 0 && (
          <p className="log-empty">
            {needle ? "No trust stores match this filter." : "No custom trust stores configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveCountText(stores.length, total, "trust store", "trust stores")}</output>
      </footer>
    </>
  );
}

interface TrustStoreDraft {
  name: string;
  id: string;
  mozillaRoots: boolean;
  pem: string;
}

function draftFromTrustStore(store?: TrustStoreDef): TrustStoreDraft {
  return {
    name: store?.name ?? "",
    id: store?.id ?? "",
    mozillaRoots: store?.mozilla_roots ?? true,
    pem: store?.pem ?? "",
  };
}

function trustStoreSavedToast(isNew: boolean, hasWarnings: boolean): string {
  const action = isNew ? "created" : "saved";
  return hasWarnings ? `Trust store ${action} with certificate warnings` : `Trust store ${action}`;
}

export function PemFileImportButton({
  onImport,
  onError,
  onStart,
}: Readonly<{
  onImport: (text: string) => void;
  onError: (err: unknown) => void;
  onStart?: () => void;
}>) {
  async function handleChange(e: ChangeEvent<HTMLInputElement>) {
    const input = e.currentTarget;
    const file = input.files?.[0];
    if (!file) return;
    onStart?.();
    try {
      onImport(await file.text());
    } catch (err) {
      onError(err);
    } finally {
      input.value = "";
    }
  }
  return (
    <label className="text-link upload-label">
      <Upload size={14} /> Import PEM
      <input type="file" accept=".pem,.crt,.cer,text/plain" hidden onChange={(e) => void handleChange(e)} />
    </label>
  );
}

interface TrustStoreUniFiImpact {
  controllers: readonly string[];
  pending: boolean;
  error: unknown;
}

function TrustStoreUniFiImpactNote({
  impact,
  onRetry,
}: Readonly<{
  impact: TrustStoreUniFiImpact;
  onRetry?: () => void;
}>) {
  if (impact.controllers.length > 0) {
    const count = impact.controllers.length;
    const summary =
      count === 1
        ? `gateway ${escapeControl(impact.controllers[0] ?? "")}`
        : `${count} gateways (${impact.controllers.map((c) => escapeControl(c)).join(", ")})`;
    return (
      <Note severity="warning" title="UniFi controller generation will renew">
        <p>
          Changing this trust store's certificates or Mozilla roots starts a new UniFi controller generation for{" "}
          {summary}.
        </p>
      </Note>
    );
  }
  if (impact.pending) {
    return (
      <Note severity="warning" title="Checking UniFi controller usage">
        <p>
          Controller impact is still loading. Changing this trust store's certificates or Mozilla roots starts a new
          UniFi controller generation for every gateway trusting it.
        </p>
      </Note>
    );
  }
  if (impact.error != null) {
    return (
      <Note
        severity="warning"
        title="Could not check UniFi controller usage"
        action={
          onRetry ? (
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          ) : undefined
        }
      >
        <p>
          {errorMessage(impact.error)} Changing this trust store's certificates or Mozilla roots starts a new UniFi
          controller generation if any gateway trusts it.
        </p>
      </Note>
    );
  }
  return null;
}

function TrustStoreForm({
  existing,
  unifiImpact,
  onRetryUsage,
  onReloadStores,
  onSaveStart,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: TrustStoreDef;
  unifiImpact: TrustStoreUniFiImpact;
  onRetryUsage?: () => void;
  onReloadStores?: () => Promise<{ isError: boolean; status: string; error: unknown; data: unknown }>;
  onSaveStart?: () => void;
  onSaved: (id: string, warnings: Issue[]) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveStore = useSaveEntity("trust-stores");
  const isNew = !existing;
  const [edits, setEdits] = useState<TrustStoreDraft | null>(null);
  const [editBase, setEditBase] = useState<TrustStoreDef | undefined>(undefined);
  const [idEdited, setIdEdited] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleEntity, setStaleEntity] = useState<StaleEntity<TrustStoreDef> | null>(null);
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");

  const savedDraft = draftFromTrustStore(existing);
  const draft = edits ?? savedDraft;
  const baseStore = editBase ?? existing;
  const baseDraft = draftFromTrustStore(baseStore);

  const { name, id, mozillaRoots, pem } = draft;
  const trustChanged =
    Boolean(baseStore) && (pem !== baseDraft.pem || mozillaRoots !== baseDraft.mozillaRoots);
  const dirty = isNew
    ? Boolean(name || id || pem || !mozillaRoots)
    : edits !== null && (name !== baseDraft.name || trustChanged);

  function patchDraft(patch: Partial<TrustStoreDraft>) {
    setSaveError("");
    setStaleEntity(null);
    setReloadError("");
    const next = { ...draft, ...patch };
    const matches = (other: TrustStoreDraft) =>
      next.name === other.name && next.mozillaRoots === other.mozillaRoots && next.pem === other.pem;
    if (!isNew && (matches(savedDraft) || (edits !== null && matches(baseDraft)))) {
      setEdits(null);
      setEditBase(undefined);
    } else {
      if (edits === null && existing) setEditBase(existing);
      setEdits(next);
    }
  }

  async function applySave(overwrite: boolean) {
    onSaveStart?.();
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
    setReloadError("");
    const trimmedName = name.trim();
    const trimmedId = (existing?.id ?? id).trim();
    if (!trimmedName) throw new Error("Enter a trust store name.");
    if (isNew && !isSlug(trimmedId)) {
      throw new Error("ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.");
    }
    const problem = pemProblem(pem, mozillaRoots);
    if (problem) {
      setFieldErrors({ pem: problem });
      throw new Error(problem);
    }
    const body: TrustStoreDef = {
      id: trimmedId,
      name: trimmedName,
      mozilla_roots: mozillaRoots,
      pem,
    };
    try {
      const outcome = await saveStore.mutateAsync({
        id: existing?.id,
        body,
        base: overwrite ? undefined : baseStore,
      });
      const warnings = trustStoreSaveWarnings(outcome, trimmedId);
      setEdits(null);
      setEditBase(undefined);
      notify(trustStoreSavedToast(isNew, warnings.length > 0));
      onSaved(trimmedId, warnings);
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<TrustStoreDef>);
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
    setReloadError("");
  };

  async function handleReloadConflict() {
    if (!onReloadStores) {
      resetForm();
      return;
    }
    setReloading(true);
    setReloadError("");
    try {
      const res = await reloadAfterConflict(onReloadStores);
      if (res.ok) resetForm();
      else setReloadError(errorMessage(res.error));
    } finally {
      setReloading(false);
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      submit={isNew ? "Create trust store" : "Apply Changes"}
      cancel={isNew ? onCancel : resetForm}
      apply={() => applySave(false)}
      footerNote={
        staleEntity && (
          <EntityConflictBanner
            title="Trust store changed elsewhere"
            message={staleEntity.message}
            busy={saveStore.isPending}
            reloading={reloading}
            reloadError={reloadError}
            onReload={() => void handleReloadConflict()}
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
          value={name}
          {...editMark(!isNew && name !== baseDraft.name)}
          onChange={(e) => {
            const next = e.target.value;
            patchDraft(isNew && !idEdited ? { name: next, id: slugFromName(next) } : { name: next });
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
            value={id}
            placeholder="internal-ca"
            onChange={(e) => {
              setIdEdited(true);
              patchDraft({ id: e.target.value });
            }}
          />
        </label>
      )}
      <div className="field">
        <SettingLabel
          label="Include Mozilla roots"
          help="Trust standard public certificate authorities alongside any custom CA certificates below."
        />
        <Toggle
          label="Include Mozilla roots"
          value={mozillaRoots}
          edited={!isNew && mozillaRoots !== baseDraft.mozillaRoots}
          onChange={(v) => patchDraft({ mozillaRoots: v })}
        />
      </div>
      <div className="field">
        <div className="row">
          <SettingLabel
            label="Additional CA certificates (PEM)"
            help="Paste one or more PEM certificate blocks. Core validates each certificate and computes summaries on save."
          />
          <PemFileImportButton
            onStart={() => setSaveError("")}
            onImport={(text) => patchDraft({ pem: appendPemText(pem, text) })}
            onError={(err) => setSaveError(errorMessage(err))}
          />
        </div>
        <textarea
          aria-label="Additional CA certificates (PEM)"
          rows={8}
          spellCheck={false}
          placeholder="-----BEGIN CERTIFICATE-----"
          value={pem}
          {...editMark(!isNew && pem !== baseDraft.pem)}
          onChange={(e) => patchDraft({ pem: e.target.value })}
        />
        {fieldErrors.pem && (
          <span className="field-error" role="alert">
            {fieldErrors.pem}
          </span>
        )}
      </div>
      {trustChanged && <TrustStoreUniFiImpactNote impact={unifiImpact} onRetry={onRetryUsage} />}
    </InlineEdit>
  );
}

function trustStoreSaveWarningLead(action: "created" | "saved", count: number): string {
  const noun = count === 1 ? "a certificate warning:" : "certificate warnings:";
  return action === "created"
    ? `The trust store was created, but Core reported ${noun}`
    : `Your changes were saved, but Core reported ${noun}`;
}

export function LiveTrustStoreInspector({
  storeId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  storeId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const qc = useQueryClient();
  const storesQuery = useEntities("trust-stores");
  const openAlertsQuery = useOpenAlerts();
  const refsQuery = useReferences("trust_store", storeId, storeId !== CREATE_ID);
  const deleteStore = useDeleteEntity("trust-stores");
  const [nowMs] = useState(() => Date.now());
  const [saveNotice, setSaveNotice] = useState<TrustStoreSaveNotice | null>(() => {
    if (storeId === CREATE_ID) return null;
    const pending = pendingCreateNotices.get(qc);
    return pending?.storeId === storeId ? pending : null;
  });

  useEffect(() => {
    if (storeId !== CREATE_ID && pendingCreateNotices.get(qc)?.storeId === storeId) {
      pendingCreateNotices.delete(qc);
    }
  }, [qc, storeId]);

  if (storeId === CREATE_ID) {
    return (
      <>
        <div className="panel-head">
          <strong>New trust store</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <TrustStoreForm
              unifiImpact={{ controllers: [], pending: false, error: null }}
              onSaved={(id, warnings) => {
                if (warnings.length > 0) {
                  pendingCreateNotices.set(qc, { storeId: id, action: "created", warnings });
                } else {
                  pendingCreateNotices.delete(qc);
                }
                go("stores", id);
              }}
              onCancel={dismiss}
            />
          </div>
        </div>
      </>
    );
  }

  const store = storesQuery.data?.find((s) => s.id === storeId);
  const matchingAlerts = alertsForTrustStore(openAlertsQuery.data ?? [], storeId);
  const unifiControllers = (refsQuery.data?.used_by ?? [])
    .filter((u) => u.kind === "edge" && u.field === "unifi.trust_store")
    .map((u) => u.name || u.id);
  const unifiImpact: TrustStoreUniFiImpact = {
    controllers: unifiControllers,
    pending: refsQuery.isPending && !refsQuery.data,
    error: refsQuery.isError && !refsQuery.data ? refsQuery.error : null,
  };

  async function handleDelete() {
    await deleteStore.mutateAsync(storeId);
    setSaveNotice(null);
    if (pendingCreateNotices.get(qc)?.storeId === storeId) {
      pendingCreateNotices.delete(qc);
    }
    notify("Trust store deleted");
    go("stores");
  }

  function renderBody() {
    if (storesQuery.isPending && !store) return <p>Loading trust store…</p>;
    if (storesQuery.isError && !store) {
      return (
        <Note severity="critical" title="Could not load trust store">
          <p>{errorMessage(storesQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void storesQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (!store) {
      return (
        <Note severity="warning" title="Trust store not found">
          <p>Core has no trust store named {escapeControl(storeId)}.</p>
        </Note>
      );
    }

    const certs = store.certificates ?? [];
    const summaryBadge = storeSummaryBadge(store, matchingAlerts, nowMs);
    const activeTab = tab === "Settings" ? "Settings" : "Overview";
    const saveWarningsBanner = saveNotice ? (
      <TrustStoreSaveWarningsNote
        title={
          saveNotice.action === "created"
            ? "Trust store created with certificate warnings"
            : "Trust store saved with certificate warnings"
        }
        lead={trustStoreSaveWarningLead(saveNotice.action, saveNotice.warnings.length)}
        warnings={saveNotice.warnings}
        action={
          <button type="button" className="text-link" onClick={() => setSaveNotice(null)}>
            Dismiss
          </button>
        }
      />
    ) : null;
    const overview = (
      <>
        <Identity icon={<ShieldCheck size={22} />} title={escapeControl(store.name || store.id)}>
          <State tone={summaryBadge.tone}>{summaryBadge.label}</State>
          <span> · {store.mozilla_roots !== false ? "Mozilla roots + custom" : "Custom roots only"}</span>
        </Identity>

        {activeTab === "Overview" && saveWarningsBanner}

        <ResourceAlertsSection alerts={matchingAlerts} go={go} title="Certificate alerts" />

        <Section title={`Certificates (${certs.length})`}>
          {certs.length === 0 ? (
            <p>
              {store.mozilla_roots !== false
                ? "No custom certificates; trusts Mozilla's root bundle."
                : "No custom certificates configured."}
            </p>
          ) : (
            certs.map((cert, idx) => {
              const badge = certExpiryState(cert, nowMs, matchingAlerts);
              return (
                <div key={`${cert.subject}:${cert.not_after}:${idx}`} className="cert-card">
                  <div className="admin-line">
                    <strong>{escapeControl(cert.subject || `Certificate ${idx + 1}`)}</strong>
                    <State tone={badge.tone}>{badge.label}</State>
                  </div>
                  <FactList
                    rows={[
                      { label: "Issuer", value: escapeControl(cert.issuer || "—") },
                      { label: "Valid from", value: timestamp(cert.not_before) },
                      { label: "Expires", value: timestamp(cert.not_after) },
                      { label: "CA constraint", value: cert.ca ? "Yes" : "No" },
                    ]}
                  />
                </div>
              );
            })
          )}
        </Section>

        <LiveReferences kind="trust_store" id={store.id} go={go} showUses={false} />

        <LiveDeleteSection
          noun="trust store"
          name={store.name || store.id}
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
              <>
                {activeTab === "Settings" && saveWarningsBanner}
                <TrustStoreForm
                  key={store.id}
                  existing={store}
                  unifiImpact={unifiImpact}
                  onRetryUsage={() => void refsQuery.refetch()}
                  onReloadStores={() => storesQuery.refetch()}
                  onSaveStart={() => setSaveNotice(null)}
                  onSaved={(id, warnings) =>
                    setSaveNotice(warnings.length > 0 ? { storeId: id, action: "saved", warnings } : null)
                  }
                  onCancel={dismiss}
                />
              </>
            ),
          },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(store?.name || storeId)}</strong>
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
