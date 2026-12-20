import { useMemo, useState, type ChangeEvent } from "react";
import { Plus, ShieldCheck, Upload, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences } from "@/api/queries/core";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import type { Alert, CertificateSummary, TrustStoreDef } from "@/api/types";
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

function certExpiryState(cert: CertificateSummary, nowMs: number): { label: string; tone: string } {
  const afterMs = Date.parse(cert.not_after);
  const beforeMs = Date.parse(cert.not_before);
  if (!Number.isFinite(afterMs)) return { label: "Unknown", tone: "gray" };
  if (afterMs <= nowMs) return { label: "Expired", tone: "red" };
  if (Number.isFinite(beforeMs) && beforeMs > nowMs) return { label: "Not yet valid", tone: "amber" };
  if (afterMs - nowMs <= EXPIRY_WARN_MS) return { label: "Expiring soon", tone: "amber" };
  return { label: "Valid", tone: "green" };
}

function storeSummaryBadge(store: TrustStoreDef, alerts: readonly Alert[], nowMs: number): { label: string; tone: string } {
  const certs = store.certificates ?? [];
  if (alerts.length > 0 || certs.some((c) => Date.parse(c.not_after) <= nowMs)) {
    const expired = certs.some((c) => Date.parse(c.not_after) <= nowMs);
    return { label: expired ? "Expired cert" : "Expiring soon", tone: expired ? "red" : "amber" };
  }
  if (certs.some((c) => Date.parse(c.not_after) - nowMs <= EXPIRY_WARN_MS)) {
    return { label: "Expiring soon", tone: "amber" };
  }
  if (certs.length === 0) return { label: store.mozilla_roots ? "Mozilla only" : "Empty", tone: "gray" };
  return { label: `${certs.length} ${certs.length === 1 ? "cert" : "certs"}`, tone: "green" };
}

function alertsForTrustStore(alerts: readonly Alert[], storeId: string): Alert[] {
  return alerts.filter((a) => {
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
    return items.filter(
      (s) => s.name.toLowerCase().includes(needle) || s.id.toLowerCase().includes(needle),
    );
  }, [storesQuery.data, needle]);
  const openAlerts = openAlertsQuery.data ?? [];

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label="Filter trust stores"
          placeholder="Filter trust stores by name or ID"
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
                  <td>{s.mozilla_roots ? "Included" : "Custom only"}</td>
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

function TrustStoreForm({
  existing,
  usedByUniFi,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: TrustStoreDef;
  usedByUniFi: boolean;
  onSaved: (id: string) => void;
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

  async function onUploadFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const nextPem = pem.trim() ? `${pem.trimEnd()}\n${text}` : text;
    patchDraft({ pem: nextPem });
    e.target.value = "";
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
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
      await saveStore.mutateAsync({
        id: existing?.id,
        body,
        base: overwrite ? undefined : baseStore,
      });
      setEdits(null);
      setEditBase(undefined);
      notify(isNew ? "Trust store created" : "Trust store saved");
      onSaved(trimmedId);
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
  };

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
          <label className="text-link upload-label">
            <Upload size={14} /> Import PEM
            <input type="file" accept=".pem,.crt,.cer,text/plain" hidden onChange={(e) => void onUploadFile(e)} />
          </label>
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
      {usedByUniFi && trustChanged && (
        <Note severity="warning" title="UniFi controller generation will renew">
          <p>
            Changing this trust store's certificates or Mozilla roots starts a new UniFi controller generation for
            every gateway trusting it.
          </p>
        </Note>
      )}
    </InlineEdit>
  );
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
  const storesQuery = useEntities("trust-stores");
  const openAlertsQuery = useOpenAlerts();
  const refsQuery = useReferences("trust_store", storeId, storeId !== CREATE_ID);
  const deleteStore = useDeleteEntity("trust-stores");
  const [nowMs] = useState(() => Date.now());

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
              usedByUniFi={false}
              onSaved={(id) => go("stores", id)}
              onCancel={dismiss}
            />
          </div>
        </div>
      </>
    );
  }

  const store = storesQuery.data?.find((s) => s.id === storeId);
  const matchingAlerts = alertsForTrustStore(openAlertsQuery.data ?? [], storeId);
  const usedByUniFi = (refsQuery.data?.used_by ?? []).some(
    (u) => u.kind === "edge" && u.field === "unifi.trust_store",
  );

  async function handleDelete() {
    await deleteStore.mutateAsync(storeId);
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
    const overview = (
      <>
        <Identity icon={<ShieldCheck size={22} />} title={escapeControl(store.name || store.id)}>
          <span>{store.mozilla_roots ? "Mozilla roots + custom" : "Custom roots only"}</span>
        </Identity>

        <ResourceAlertsSection alerts={matchingAlerts} go={go} title="Certificate alerts" />

        <Section title={`Certificates (${certs.length})`}>
          {certs.length === 0 ? (
            <p>
              {store.mozilla_roots
                ? "No custom certificates; trusts Mozilla's root bundle."
                : "No custom certificates configured."}
            </p>
          ) : (
            certs.map((cert, idx) => {
              const badge = certExpiryState(cert, nowMs);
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
              <TrustStoreForm
                key={store.id}
                existing={store}
                usedByUniFi={usedByUniFi}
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
