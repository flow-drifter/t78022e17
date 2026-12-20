import { useEffect, useRef, useState, type SyntheticEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import { useSaveSecret, useSecrets } from "@/api/queries/core";
import { useSaveEntity } from "@/api/queries/entities";
import type { ProxyDef, TrustStoreDef } from "@/api/types";
import { PROTOCOLS, isProtocol } from "@/features/proxies/proxy-endpoint";
import { isSlug, slugFromName } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { pemProblem } from "@/lib/pem";
import { SECRET_NAME } from "@/lib/secret-refs";
import { Choice, Note, SettingLabel, Toggle, type Dependency } from "../../console/primitives";
import { useDiscardPrompt } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { useLiveSession } from "./provider";
import { UpstreamGroupCreateForm } from "./upstreams";
import { mapWriteError } from "./write-feedback";

function validateProxyAddress(raw: string): string | null {
  const m = /^(?:\[([:\da-fA-F.]+)\]|([\d.]+)):(\d{1,5})$/.exec(raw.trim());
  const ip = m?.[1] ?? m?.[2] ?? "";
  const port = Number(m?.[3] ?? 0);
  if (!m || !isIpAddress(ip) || (m[1] && !m[1].includes(":")) || port < 1 || port > 65535) {
    return "Enter an IP address and port, e.g. 192.0.2.10:443 or [2001:db8::1]:443.";
  }
  return null;
}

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
  onCreated,
  onCancel,
}: Readonly<{
  isActive: () => boolean;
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
      await saveStore.mutateAsync({ body });
      if (!isActive()) return;
      notify("Trust store created");
      onCreated(trimmedId);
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
          <Note severity="critical" title="Could not create trust store">
            <p>{error}</p>
          </Note>
        </div>
      )}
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
        <SettingLabel label="Additional CA certificates (PEM)" help="Paste one or more -----BEGIN CERTIFICATE----- blocks." />
        <textarea
          aria-label="Additional CA certificates (PEM)"
          rows={6}
          spellCheck={false}
          value={pem}
          onChange={(e) => setPem(e.target.value)}
        />
      </div>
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

function NestedProxyForm({
  coreRequired,
  isActive,
  onCreated,
  onCancel,
}: Readonly<{
  coreRequired?: boolean;
  isActive: () => boolean;
  onCreated: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveProxy = useSaveEntity("proxies");
  const submittingRef = useRef(false);
  const [name, setName] = useState("");
  const [id, setId] = useState("");
  const [idEdited, setIdEdited] = useState(false);
  const [protocol, setProtocol] = useState<NonNullable<ProxyDef["protocol"]>>("https");
  const [address, setAddress] = useState("");
  const [core, setCore] = useState(true);
  const [error, setError] = useState("");
  const dirty = name !== "" || id !== "" || protocol !== "https" || address !== "" || (!coreRequired && !core);

  async function onSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    e.stopPropagation();
    if (submittingRef.current || saveProxy.isPending) return;
    setError("");
    const trimmedName = name.trim();
    const trimmedId = id.trim();
    if (!trimmedName) {
      setError("Enter a proxy name.");
      return;
    }
    if (!isSlug(trimmedId)) {
      setError("Proxy ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.");
      return;
    }
    const addrProblem = validateProxyAddress(address);
    if (addrProblem) {
      setError(addrProblem);
      return;
    }
    submittingRef.current = true;
    try {
      const body: ProxyDef = {
        id: trimmedId,
        name: trimmedName,
        protocol,
        address: address.trim(),
        reachable_from: { core: coreRequired ? true : core, edges: [] },
      };
      await saveProxy.mutateAsync({ body });
      if (!isActive()) return;
      notify("Proxy created");
      onCreated(trimmedId);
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
          <Note severity="critical" title="Could not create proxy">
            <p>{error}</p>
          </Note>
        </div>
      )}
      <label className="field">
        <span>Name</span>
        <input
          required
          value={name}
          placeholder="e.g. Egress proxy"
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
          placeholder="egress-proxy"
          onChange={(e) => {
            setIdEdited(true);
            setId(e.target.value);
          }}
        />
      </label>
      <div className="field">
        <SettingLabel label="Protocol" />
        <Choice
          label="Protocol"
          value={protocol}
          options={PROTOCOLS.filter((p) => p.value !== "mtls_tunnel").map((p) => ({ value: p.value, label: p.label }))}
          onChange={(v) => {
            if (isProtocol(v)) setProtocol(v);
          }}
        />
      </div>
      <div className="field">
        <SettingLabel label="IP address and port" help="Numeric IPv4 or bracketed IPv6 address and port." />
        <input
          aria-label="IP address and port"
          required
          spellCheck={false}
          value={address}
          placeholder="192.0.2.10:3128"
          onChange={(e) => setAddress(e.target.value)}
        />
      </div>
      {!coreRequired && (
        <div className="field">
          <SettingLabel label="Reachable from Core" />
          <Toggle label="Reachable from Core" value={core} onChange={setCore} />
        </div>
      )}
      <div className="live-conflict-actions">
        <button type="button" className="action secondary" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" className="action primary" disabled={saveProxy.isPending}>
          {saveProxy.isPending ? "Creating…" : "Create proxy"}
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
  const activeRequestRef = useRef<Dependency | null>(request);
  const active = useShellOverlay();
  const popupRef = useRef<HTMLDivElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);
  const discardingRef = useRef(false);

  const { guard, clear: clearDiscard, dialog: discardDialog } = useDiscardPrompt(bodyRef, {
    finalFocus: () => {
      if (discardingRef.current) return false;
      const last = lastFocusedRef.current;
      if (last?.isConnected && popupRef.current?.contains(last)) return last;
      return popupRef.current;
    },
  });

  useEffect(() => {
    activeRequestRef.current = request;
    discardingRef.current = false;
    clearDiscard();
    return () => {
      if (activeRequestRef.current === request) {
        activeRequestRef.current = null;
      }
    };
  }, [request, clearDiscard]);

  function isActive() {
    return activeRequestRef.current === request;
  }

  function finish(createdId?: string) {
    if (!isActive()) return;
    discardingRef.current = true;
    activeRequestRef.current = null;
    clearDiscard();
    const trigger = request.trigger.current;
    if (createdId) request.select(createdId);
    onClose();
    queueMicrotask(() => {
      if (trigger?.isConnected) trigger.focus();
    });
  }

  return (
    <Dialog.Root
      open={active}
      onOpenChange={(open, details) => {
        if (!active) return;
        if (!open && !guard(() => finish())) {
          details.cancel();
        }
      }}
    >
      <Dialog.Portal keepMounted>
        <Dialog.Backdrop forceRender className="scrim nested-create-scrim" />
        <Dialog.Popup
          ref={popupRef}
          className="popup nested-create-dialog"
          aria-label={DIALOG_TITLES[request.page]}
          inert={!active || undefined}
          finalFocus={active ? request.trigger : false}
          onFocusCapture={(e) => {
            if (e.target instanceof HTMLElement && popupRef.current?.contains(e.target)) {
              lastFocusedRef.current = e.target;
            }
          }}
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
              <NestedTrustStoreForm isActive={isActive} onCreated={(id) => finish(id)} onCancel={() => finish()} />
            )}
            {request.page === "proxies" && (
              <NestedProxyForm
                coreRequired={request.coreRequired}
                isActive={isActive}
                onCreated={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
            {request.page === "groups" && (
              <UpstreamGroupCreateForm
                requirements={{
                  encrypted: request.encrypted,
                  independent: request.independent,
                  lookup: request.lookup,
                }}
                formClassName="nested-create-form"
                isActive={isActive}
                onCreated={(id) => finish(id)}
                onCancel={() => finish()}
              />
            )}
            {request.page !== "secrets" &&
              request.page !== "stores" &&
              request.page !== "proxies" &&
              request.page !== "groups" && (
                <Note severity="warning" title="Create from its main page">
                  <p>Inline creation is not available for this resource type here.</p>
                </Note>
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
