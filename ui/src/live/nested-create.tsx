import { useEffect, useLayoutEffect, useRef, useState, type SyntheticEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useSaveSecret, useSecrets } from "@/api/queries/core";
import { useSaveEntity } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import type { Issue, TrustStoreDef } from "@/api/types";
import { isSlug, slugFromName } from "@/lib/ids";
import { pemProblem } from "@/lib/pem";
import { SECRET_NAME } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import { Note, SavingFields, SettingLabel, Toggle, type Dependency } from "../../console/primitives";
import { useScopedDiscardDialog } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { useLiveSession } from "./provider";
import { ProxyForm } from "./proxies";
import { QueueForm } from "./queues";
import { PemFileImportButton, TrustStoreSaveWarningsNote, appendPemText, trustStoreSaveWarnings } from "./trust-stores";
import { UpstreamGroupCreateForm } from "./upstreams";
import { mapWriteError } from "./write-feedback";

function NestedSecretForm({
  isActive,
  onCreated,
  onCancel,
}: Readonly<{
  isActive: () => boolean;
  onCreated: (name: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const secretsQuery = useSecrets();
  const saveSecret = useSaveSecret();
  const submittingRef = useRef(false);
  const [displayName, setDisplayName] = useState("");
  const [name, setName] = useState("");
  const [nameEdited, setNameEdited] = useState(false);
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const dirty = displayName !== "" || name !== "" || value !== "";

  async function onSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    if (submittingRef.current || saveSecret.isPending) return;
    setError("");
    const key = name.trim();
    if (!SECRET_NAME.test(key)) {
      setError("Secret key must be 1–64 lowercase letters, digits, hyphens, or underscores.");
      return;
    }
    const duplicate = (secretsQuery.data ?? []).some((s) => s.name === key && Boolean(s.source));
    if (duplicate) {
      setError(`A secret with key "${key}" already exists. Choose a different key or edit it from Secrets.`);
      return;
    }
    if (!value) {
      setError("Enter a secret value.");
      return;
    }
    submittingRef.current = true;
    try {
      await saveSecret.mutateAsync({
        name: key,
        value,
        display_name: displayName.trim() || null,
        createOnly: true,
      });
      if (!isActive()) return;
      notify("Secret created");
      onCreated(key);
    } catch (err) {
      if (!isActive()) return;
      setError(mapWriteError(err).message);
    } finally {
      submittingRef.current = false;
    }
  }

  return (
    <form className="nested-create-form" data-unsaved={dirty || undefined} noValidate onSubmit={(e) => void onSubmit(e)}>
      {error && (
        <div role="alert">
          <Note severity="critical" title="Could not create secret">
            <p>{error}</p>
          </Note>
        </div>
      )}
      <SavingFields saving={saveSecret.isPending}>
        <div className="field">
          <SettingLabel label="Display name" help="Optional label shown in the console. References use the secret key below." />
          <input
            aria-label="Display name"
            value={displayName}
            placeholder="e.g. Partner API token"
            onChange={(e) => {
              const next = e.target.value;
              setDisplayName(next);
              if (!nameEdited) setName(slugFromName(next));
            }}
          />
        </div>
        <div className="field">
          <SettingLabel label="Secret key" help="Used inside ${secret:name} references (lowercase letters, digits, hyphens, underscores)." />
          <input
            aria-label="Secret key"
            required
            spellCheck={false}
            value={name}
            placeholder="partner-api-token"
            onChange={(e) => {
              setNameEdited(true);
              setName(e.target.value);
            }}
          />
        </div>
        <div className="field">
          <SettingLabel label="Secret value" help="Stored encrypted on Core and never displayed again." />
          <input
            aria-label="Secret value"
            type="password"
            autoComplete="new-password"
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        </div>
      </SavingFields>
      <div className="live-conflict-actions">
        <button type="button" className="action secondary" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" className="action primary" disabled={saveSecret.isPending}>
          {saveSecret.isPending ? "Creating…" : "Create secret"}
        </button>
      </div>
    </form>
  );
}

function NestedTrustStoreForm({
  isActive,
  onSelect,
  onCreated,
  onCancel,
}: Readonly<{
  isActive: () => boolean;
  onSelect: (id: string) => void;
  onCreated: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveStore = useSaveEntity("trust-stores");
  const submittingRef = useRef(false);
  const [name, setName] = useState("");
  const [id, setId] = useState("");
  const [idEdited, setIdEdited] = useState(false);
  const [mozillaRoots, setMozillaRoots] = useState(true);
  const [pem, setPem] = useState("");
  const [error, setError] = useState("");
  const dirty = name !== "" || id !== "" || !mozillaRoots || pem !== "";
  const [createdNotice, setCreatedNotice] = useState<{ id: string; name: string; warnings: Issue[] } | null>(null);

  async function onSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    if (submittingRef.current || saveStore.isPending) return;
    setError("");
    const trimmedName = name.trim();
    const trimmedId = id.trim();
    if (!trimmedName) {
      setError("Enter a name for the trust store.");
      return;
    }
    if (!isSlug(trimmedId)) {
      setError("Trust store ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.");
      return;
    }
    const problem = pemProblem(pem, mozillaRoots);
    if (problem) {
      setError(problem);
      return;
    }
    submittingRef.current = true;
    try {
      const body: TrustStoreDef = {
        id: trimmedId,
        name: trimmedName,
        mozilla_roots: mozillaRoots,
        pem,
      };
      const outcome = await saveStore.mutateAsync({ body });
      if (!isActive()) return;
      const warnings = trustStoreSaveWarnings(outcome, trimmedId);
      if (warnings.length > 0) {
        onSelect(trimmedId);
        notify("Trust store created with certificate warnings");
        setCreatedNotice({ id: trimmedId, name: trimmedName, warnings });
        return;
      }
      notify("Trust store created");
      onCreated(trimmedId);
    } catch (err) {
      if (!isActive()) return;
      setError(mapWriteError(err).message);
    } finally {
      submittingRef.current = false;
    }
  }

  if (createdNotice) {
    return (
      <div className="nested-create-form">
        <TrustStoreSaveWarningsNote
          title="Trust store created with certificate warnings"
          lead={`"${escapeControl(createdNotice.name)}" was created and selected for this form. Core reported ${
            createdNotice.warnings.length === 1 ? "a certificate warning" : "certificate warnings"
          }:`}
          warnings={createdNotice.warnings}
        />
        <div className="live-conflict-actions">
          <button type="button" className="action primary" onClick={onCancel}>
            Done
          </button>
        </div>
      </div>
    );
  }

  return (
    <form className="nested-create-form" data-unsaved={dirty || undefined} noValidate onSubmit={(e) => void onSubmit(e)}>
      {error && (
        <div role="alert">
          <Note severity="critical" title="Could not create trust store">
            <p>{error}</p>
          </Note>
        </div>
      )}
      <SavingFields saving={saveStore.isPending}>
        <label className="field">
          <span>Name</span>
          <input
            required
            value={name}
            placeholder="e.g. Internal CA"
            onChange={(e) => {
              const next = e.target.value;
              setName(next);
              if (!idEdited) setId(slugFromName(next));
            }}
          />
        </label>
        <label className="field">
          <span>ID</span>
          <input
            required
            spellCheck={false}
            value={id}
            placeholder="internal-ca"
            onChange={(e) => {
              setIdEdited(true);
              setId(e.target.value);
            }}
          />
        </label>
        <div className="field">
          <SettingLabel label="Include Mozilla roots" />
          <Toggle label="Include Mozilla roots" value={mozillaRoots} onChange={setMozillaRoots} />
        </div>
        <div className="field">
          <div className="row">
            <SettingLabel
              label="Additional CA certificates (PEM)"
              help="Paste one or more -----BEGIN CERTIFICATE----- blocks."
            />
            <PemFileImportButton
              onStart={() => setError("")}
              onImport={(text) => {
                if (isActive()) setPem((prev) => appendPemText(prev, text));
              }}
              onError={(err) => {
                if (isActive()) setError(mapWriteError(err).message);
              }}
            />
          </div>
          <textarea
            aria-label="Additional CA certificates (PEM)"
            rows={6}
            spellCheck={false}
            placeholder="-----BEGIN CERTIFICATE-----"
            value={pem}
            onChange={(e) => setPem(e.target.value)}
          />
        </div>
      </SavingFields>
      <div className="live-conflict-actions">
        <button type="button" className="action secondary" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" className="action primary" disabled={saveStore.isPending}>
          {saveStore.isPending ? "Creating…" : "Create trust store"}
        </button>
      </div>
    </form>
  );
}

const DIALOG_TITLES: Record<Dependency["page"], string> = {
  secrets: "Create secret",
  stores: "Create trust store",
  proxies: "Create proxy",
  queues: "Create SQS queue",
  groups: "Create upstream group",
};

function NestedCreateDialogContent({
  request,
  onClose,
}: Readonly<{
  request: Dependency;
  onClose: () => void;
}>) {
  const qc = useQueryClient();
  const { sessionState, datasetReplaced, identityQuery } = useLiveSession();
  const activeRequestRef = useRef<Dependency | null>(request);
  const onCloseRef = useRef(onClose);
  const active = useShellOverlay();
  const isSecret = request.page === "secrets";
  const identityUpdateCount = qc.getQueryState(qk.identity)?.dataUpdateCount ?? 0;
  const identityRead = identityQuery.dataUpdatedAt;
  const [expiredIdentity, setExpiredIdentity] = useState<{ count: number; at: number } | null>(null);
  const {
    popupRef,
    bodyRef,
    guard,
    reset: resetDiscard,
    beginClose,
    dialog: discardDialog,
    onFocusCapture,
  } = useScopedDiscardDialog();

  const discardForBoundary = datasetReplaced || (isSecret && (!active || sessionState !== "ok"));

  if (
    !isSecret &&
    sessionState === "expired" &&
    (expiredIdentity?.count !== identityUpdateCount || expiredIdentity.at !== identityRead)
  ) {
    setExpiredIdentity({ count: identityUpdateCount, at: identityRead });
  }
  const waitingForIdentity =
    !isSecret &&
    expiredIdentity !== null &&
    (!active ||
      !identityQuery.isSuccess ||
      identityQuery.isFetching ||
      (identityUpdateCount === expiredIdentity.count && identityRead === expiredIdentity.at));
  if (!waitingForIdentity && expiredIdentity !== null) {
    setExpiredIdentity(null);
  }

  useLayoutEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useLayoutEffect(() => {
    if (!discardForBoundary) return;
    activeRequestRef.current = null;
    beginClose();
    onCloseRef.current();
  }, [discardForBoundary, beginClose]);

  useEffect(() => {
    if (discardForBoundary) return;
    activeRequestRef.current = request;
    resetDiscard();
    return () => {
      if (activeRequestRef.current === request) {
        activeRequestRef.current = null;
      }
    };
  }, [request, resetDiscard, discardForBoundary]);

  function isActive() {
    return activeRequestRef.current === request;
  }

  function selectCreated(createdId: string) {
    if (!isActive()) return;
    request.select(createdId);
  }

  function finish(createdId?: string) {
    if (!isActive()) return;
    activeRequestRef.current = null;
    beginClose();
    const trigger = request.trigger.current;
    if (createdId) request.select(createdId);
    onClose();
    queueMicrotask(() => {
      if (trigger?.isConnected) trigger.focus();
    });
  }

  if (discardForBoundary) return null;

  const dialogOpen = active && !waitingForIdentity;

  return (
    <Dialog.Root
      open={dialogOpen}
      onOpenChange={(open, details) => {
        if (!dialogOpen) return;
        if (!open && !guard(() => finish())) {
          details.cancel();
        }
      }}
    >
      <Dialog.Portal keepMounted={!isSecret}>
        <Dialog.Backdrop forceRender className="scrim nested-create-scrim" />
        <Dialog.Popup
          ref={popupRef}
          className="popup nested-create-dialog"
          aria-label={DIALOG_TITLES[request.page]}
          inert={!dialogOpen || undefined}
          finalFocus={dialogOpen ? request.trigger : false}
          onFocusCapture={onFocusCapture}
        >
          <div className="panel-head">
            <Dialog.Title>{DIALOG_TITLES[request.page]}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close">
              <X />
            </Dialog.Close>
          </div>
          <div ref={bodyRef} className="nested-create-body" onChange={(e) => e.stopPropagation()}>
            {request.page === "secrets" && (
              <NestedSecretForm isActive={isActive} onCreated={(id) => finish(id)} onCancel={() => finish()} />
            )}
            {request.page === "stores" && (
              <NestedTrustStoreForm
                isActive={isActive}
                onSelect={selectCreated}
                onCreated={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
            {request.page === "proxies" && (
              <ProxyForm
                coreRequired={request.coreRequired}
                edgesRequired={request.edgesRequired}
                formClassName="nested-create-form"
                isActive={isActive}
                onSaved={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
            {request.page === "groups" && (
              <UpstreamGroupCreateForm
                requirements={{
                  encrypted: request.encrypted,
                  independent: request.independent,
                  lookup: request.lookup,
                  requireCore: request.coreRequired,
                  requireEdges: request.edgesRequired,
                }}
                formClassName="nested-create-form"
                isActive={isActive}
                onCreated={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
            {request.page === "queues" && (
              <QueueForm
                formClassName="nested-create-form"
                isActive={isActive}
                onSaved={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
      {discardDialog}
    </Dialog.Root>
  );
}

export function NestedCreateDialog({
  request,
  onClose,
}: Readonly<{
  request: Dependency | null;
  onClose: () => void;
}>) {
  if (!request) return null;
  return <NestedCreateDialogContent request={request} onClose={onClose} />;
}
