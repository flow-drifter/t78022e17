import { useMemo, useState, type SyntheticEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { FlaskConical, Globe, Plus, Radar, Waypoints, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { useTestProxy } from "@/api/queries/network";
import type {
  EdgeView,
  ProxyDef,
  ProxyTestResult,
  SecretView,
  TrustStoreDef,
} from "@/api/types";
import { escapeControl } from "@/lib/text";
import {
  Action,
  Choice,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  Toggle,
  type FactRow,
} from "../../console/primitives";
import { lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import {
  asRecord,
  asString,
  liveListCount,
  probeLabel,
  probeTone,
  protocolLabel,
  proxyReachSummary,
  shouldSelectLiveRow,
  slugify,
} from "./helpers";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

type ProxyProtocolValue = "socks5" | "http" | "https" | "mtls_tunnel";
type AuthMode = "none" | "plain_user" | "secret_user" | "client_cert";
type EdgeReachMode = "none" | "all" | "selected";

interface ProxyDraft {
  name: string;
  protocol: ProxyProtocolValue;
  address: string;
  tls_server_name: string;
  trust_store: string;
  authMode: AuthMode;
  username: string;
  username_secret: string;
  password_secret: string;
  client_certificate: string;
  client_key_secret: string;
  coreReachable: boolean;
  edgeMode: EdgeReachMode;
  selectedEdges: string[];
}

function stripSecretRef(raw: string): string {
  const m = /^\$\{secret:([a-z0-9][a-z0-9_-]{0,63})\}$/.exec(raw.trim());
  return m?.[1] ?? raw.trim();
}

function toSecretRef(name: string): string {
  const clean = stripSecretRef(name);
  return clean ? `\${secret:${clean}}` : "";
}

function proxyToDraft(proxy: ProxyDef): ProxyDraft {
  const auth = asRecord(proxy.authentication);
  let authMode: AuthMode = "none";
  if (typeof auth.client_certificate === "string" || typeof auth.client_key_secret === "string") {
    authMode = "client_cert";
  } else if (typeof auth.username_secret === "string") {
    authMode = "secret_user";
  } else if (typeof auth.username === "string" || typeof auth.password_secret === "string") {
    authMode = "plain_user";
  }
  const edgeSet = proxy.reachable_from?.edges;
  let edgeMode: EdgeReachMode = "none";
  let selectedEdges: string[] = [];
  if (edgeSet === "all") {
    edgeMode = "all";
  } else if (Array.isArray(edgeSet) && edgeSet.length > 0) {
    edgeMode = "selected";
    selectedEdges = edgeSet;
  }
  return {
    name: proxy.name || proxy.id,
    protocol: proxy.protocol ?? "socks5",
    address: proxy.address,
    tls_server_name: proxy.tls_server_name ?? "",
    trust_store: proxy.trust_store ?? "",
    authMode,
    username: asString(auth.username),
    username_secret: stripSecretRef(asString(auth.username_secret)),
    password_secret: stripSecretRef(asString(auth.password_secret)),
    client_certificate: asString(auth.client_certificate),
    client_key_secret: stripSecretRef(asString(auth.client_key_secret)),
    coreReachable: proxy.reachable_from?.core !== false,
    edgeMode,
    selectedEdges,
  };
}

function emptyProxyDraft(): ProxyDraft {
  return {
    name: "",
    protocol: "socks5",
    address: "",
    tls_server_name: "",
    trust_store: "",
    authMode: "none",
    username: "",
    username_secret: "",
    password_secret: "",
    client_certificate: "",
    client_key_secret: "",
    coreReachable: true,
    edgeMode: "none",
    selectedEdges: [],
  };
}

function buildProxyAuth(draft: ProxyDraft): Record<string, unknown> | null {
  if (draft.authMode === "plain_user") {
    return { username: draft.username.trim(), password_secret: toSecretRef(draft.password_secret) };
  }
  if (draft.authMode === "secret_user") {
    return {
      username_secret: toSecretRef(draft.username_secret),
      password_secret: toSecretRef(draft.password_secret),
    };
  }
  if (draft.authMode === "client_cert") {
    return {
      client_certificate: draft.client_certificate.trim(),
      client_key_secret: toSecretRef(draft.client_key_secret),
    };
  }
  return null;
}

function buildProxyPayload(id: string, draft: ProxyDraft): ProxyDef {
  const isTls = draft.protocol === "https" || draft.protocol === "mtls_tunnel";
  let edges: "all" | string[] = [];
  if (draft.edgeMode === "all") edges = "all";
  else if (draft.edgeMode === "selected") edges = draft.selectedEdges;
  const auth = buildProxyAuth(draft);
  const body: Record<string, unknown> = {
    id,
    name: draft.name.trim(),
    protocol: draft.protocol,
    address: draft.address.trim(),
    reachable_from: { core: draft.coreReachable, edges },
  };
  if (isTls && draft.tls_server_name.trim()) body.tls_server_name = draft.tls_server_name.trim();
  if (isTls && draft.trust_store) body.trust_store = draft.trust_store;
  if (auth) body.authentication = auth;
  return body as unknown as ProxyDef;
}

function authSummary(proxy: ProxyDef): string {
  const auth = asRecord(proxy.authentication);
  if (typeof auth.client_key_secret === "string") return `Client certificate (${escapeControl(auth.client_key_secret)})`;
  if (typeof auth.username_secret === "string") return `Secret credentials (${escapeControl(auth.username_secret)})`;
  if (typeof auth.username === "string") return `Username ${escapeControl(auth.username)} (password secret)`;
  return "None";
}

function ProxyFormFields({
  draft,
  edges,
  secrets,
  trustStores,
  fieldErrors,
  onChange,
}: {
  draft: ProxyDraft;
  edges: EdgeView[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
  fieldErrors: Record<string, string>;
  onChange: (patch: Partial<ProxyDraft>) => void;
}) {
  const isTls = draft.protocol === "https" || draft.protocol === "mtls_tunnel";
  const secretOptions = [
    { value: "", label: "Select a secret…" },
    ...secrets.map((s) => ({
      value: s.name,
      label: s.has_value ? escapeControl(s.name) : `${escapeControl(s.name)} (empty)`,
    })),
  ];

  function toggleEdge(edgeId: string, checked: boolean) {
    const next = checked
      ? [...new Set([...draft.selectedEdges, edgeId])]
      : draft.selectedEdges.filter((id) => id !== edgeId);
    onChange({ selectedEdges: next });
  }

  return (
    <>
      <div className="field">
        <span>Protocol</span>
        <Choice
          label="Protocol"
          value={draft.protocol}
          options={[
            { value: "socks5", label: "SOCKS5" },
            { value: "http", label: "HTTP CONNECT" },
            { value: "https", label: "HTTPS CONNECT" },
            { value: "mtls_tunnel", label: "mTLS tunnel" },
          ]}
          onChange={(v) => {
            const proto = v as ProxyProtocolValue;
            let nextAuth: AuthMode = draft.authMode;
            if (proto === "mtls_tunnel") nextAuth = "client_cert";
            else if (draft.authMode === "client_cert") nextAuth = "none";
            onChange({ protocol: proto, authMode: nextAuth });
          }}
        />
      </div>

      <div className="field">
        <label htmlFor="proxy-address">Numeric IP and port</label>
        <input
          id="proxy-address"
          aria-label="Numeric IP and port"
          required
          placeholder="192.0.2.10:1080 or [2001:db8::10]:1080"
          value={draft.address}
          onChange={(e) => onChange({ address: e.target.value })}
        />
        {fieldErrors.address && <span className="field-error" role="alert">{fieldErrors.address}</span>}
      </div>

      {isTls && (
        <>
          <div className="field">
            <label htmlFor="proxy-sni">TLS server name (SNI)</label>
            <input
              id="proxy-sni"
              aria-label="TLS server name"
              placeholder="proxy.internal.example (optional)"
              value={draft.tls_server_name}
              onChange={(e) => onChange({ tls_server_name: e.target.value })}
            />
            {fieldErrors.tls_server_name && (
              <span className="field-error" role="alert">{fieldErrors.tls_server_name}</span>
            )}
          </div>
          <div className="field">
            <span>Proxy trust store</span>
            <Choice
              label="Proxy trust store"
              value={draft.trust_store}
              options={[
                { value: "", label: "Public roots (Mozilla)" },
                ...trustStores.map((ts) => ({ value: ts.id, label: escapeControl(ts.name || ts.id) })),
              ]}
              onChange={(trust_store) => onChange({ trust_store })}
            />
          </div>
        </>
      )}

      <div className="field">
        <span>Authentication</span>
        <Choice
          label="Authentication"
          value={draft.authMode}
          options={
            draft.protocol === "mtls_tunnel"
              ? [{ value: "client_cert", label: "Client certificate & key secret" }]
              : [
                  { value: "none", label: "None" },
                  { value: "plain_user", label: "Username + password secret" },
                  { value: "secret_user", label: "Username secret + password secret" },
                ]
          }
          onChange={(v) => onChange({ authMode: v as AuthMode })}
        />
      </div>

      {draft.authMode === "plain_user" && (
        <>
          <div className="field">
            <label htmlFor="proxy-username">Username</label>
            <input
              id="proxy-username"
              aria-label="Username"
              value={draft.username}
              onChange={(e) => onChange({ username: e.target.value })}
            />
          </div>
          <div className="field">
            <span>Password secret</span>
            <Choice
              label="Password secret"
              value={draft.password_secret}
              options={secretOptions}
              onChange={(password_secret) => onChange({ password_secret })}
            />
          </div>
        </>
      )}

      {draft.authMode === "secret_user" && (
        <>
          <div className="field">
            <span>Username secret</span>
            <Choice
              label="Username secret"
              value={draft.username_secret}
              options={secretOptions}
              onChange={(username_secret) => onChange({ username_secret })}
            />
          </div>
          <div className="field">
            <span>Password secret</span>
            <Choice
              label="Password secret"
              value={draft.password_secret}
              options={secretOptions}
              onChange={(password_secret) => onChange({ password_secret })}
            />
          </div>
        </>
      )}

      {draft.authMode === "client_cert" && (
        <>
          <div className="field">
            <label htmlFor="proxy-client-cert">Client certificate (PEM)</label>
            <textarea
              id="proxy-client-cert"
              aria-label="Client certificate (PEM)"
              rows={4}
              value={draft.client_certificate}
              onChange={(e) => onChange({ client_certificate: e.target.value })}
            />
          </div>
          <div className="field">
            <span>Client key secret</span>
            <Choice
              label="Client key secret"
              value={draft.client_key_secret}
              options={secretOptions}
              onChange={(client_key_secret) => onChange({ client_key_secret })}
            />
          </div>
        </>
      )}

      <Section title="Reachable from">
        <Toggle
          label="Picket Core"
          help="Allow Core to connect through this proxy for feed downloads, SQS queues, Core DNS, and lookups."
          value={draft.coreReachable}
          onChange={(coreReachable) => onChange({ coreReachable })}
        />
        <div className="field">
          <span>Gateways</span>
          <Choice
            label="Gateway reachability"
            value={draft.edgeMode}
            options={[
              { value: "none", label: "No gateways" },
              { value: "all", label: "All gateways" },
              { value: "selected", label: "Selected gateways" },
            ]}
            onChange={(v) => onChange({ edgeMode: v as EdgeReachMode })}
          />
        </div>
        {draft.edgeMode === "selected" && (
          <div>
            {edges.length === 0 ? (
              <p>No gateways registered.</p>
            ) : (
              edges.map((e) => {
                const eid = e.id ?? "";
                return (
                  <Toggle
                    key={eid}
                    label={escapeControl(e.name || eid)}
                    value={draft.selectedEdges.includes(eid)}
                    onChange={(checked) => toggleEdge(eid, checked)}
                  />
                );
              })
            )}
          </div>
        )}
        {fieldErrors.reachable_from && (
          <span className="field-error" role="alert">{fieldErrors.reachable_from}</span>
        )}
      </Section>
    </>
  );
}

function ProxyProbeResults({ result }: { result: ProxyTestResult }) {
  return (
    <div className="live-subcard">
      <FactList
        rows={result.senders.map((s) => ({
          label: escapeControl(s.name || s.sender),
          value: (
            <span>
              <State tone={probeTone(s.state)}>{probeLabel(s.state)}</State>
              {s.reason ? ` · ${escapeControl(s.reason)}` : ""}
            </span>
          ),
        }))}
      />
    </div>
  );
}

function ProxySettingsForm({
  proxy,
  edges,
  secrets,
  trustStores,
}: {
  proxy: ProxyDef;
  edges: EdgeView[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
}) {
  const { notify } = useLiveSession();
  const saveProxy = useSaveEntity("proxies");
  const initialDraft = useMemo(() => proxyToDraft(proxy), [proxy]);
  const [draftOverride, setDraftOverride] = useState<ProxyDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const draft = draftOverride ?? initialDraft;
  const dirty = draftOverride !== null;

  function update(patch: Partial<ProxyDraft>) {
    setDraftOverride((prev) => ({ ...(prev ?? initialDraft), ...patch }));
    setFieldErrors({});
    setSaveError("");
  }

  async function handleSave() {
    setSaveError("");
    setFieldErrors({});
    try {
      await saveProxy.mutateAsync({
        id: proxy.id,
        body: buildProxyPayload(proxy.id, draft),
        base: proxy,
      });
      setDraftOverride(null);
      notify("Proxy saved");
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      setSaveError(mapped.message);
      throw new Error(mapped.message, { cause: e });
    }
  }

  return (
    <InlineEdit
      dirty={dirty}
      error={saveError}
      cancel={() => {
        setDraftOverride(null);
        setFieldErrors({});
        setSaveError("");
      }}
      apply={handleSave}
    >
      <div className="field">
        <label htmlFor="proxy-name">Name</label>
        <input
          id="proxy-name"
          aria-label="Name"
          required
          value={draft.name}
          onChange={(e) => update({ name: e.target.value })}
        />
      </div>
      <ProxyFormFields
        draft={draft}
        edges={edges}
        secrets={secrets}
        trustStores={trustStores}
        fieldErrors={fieldErrors}
        onChange={update}
      />
    </InlineEdit>
  );
}

function NewProxyDialog({
  open,
  onOpenChange,
  edges,
  secrets,
  trustStores,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  edges: EdgeView[];
  secrets: SecretView[];
  trustStores: TrustStoreDef[];
  onCreated: (id: string) => void;
}) {
  const { notify } = useLiveSession();
  const saveProxy = useSaveEntity("proxies");
  const [idOverride, setIdOverride] = useState("");
  const [draft, setDraft] = useState<ProxyDraft>(emptyProxyDraft);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const computedId = idOverride.trim() || slugify(draft.name);

  function resetForm() {
    setIdOverride("");
    setDraft(emptyProxyDraft());
    setFieldErrors({});
    setError("");
  }

  async function handleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    setError("");
    setFieldErrors({});
    try {
      await saveProxy.mutateAsync({ body: buildProxyPayload(computedId, draft) });
      notify("Proxy created");
      resetForm();
      onOpenChange(false);
      onCreated(computedId);
    } catch (err) {
      const mapped = mapWriteError(err);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      setError(mapped.message);
    }
  }

  return (
    <Dialog.Root
      open={open}
      onOpenChange={(next) => {
        if (!next) resetForm();
        onOpenChange(next);
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor">
          <div className="editor-head">
            <Dialog.Title>New proxy</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog">
              <X />
            </Dialog.Close>
          </div>
          <form onSubmit={(e) => void handleSubmit(e)}>
            <div className="field">
              <label htmlFor="new-proxy-name">Name</label>
              <input
                id="new-proxy-name"
                aria-label="Name"
                required
                placeholder="e.g. Lab SOCKS proxy"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>
            <div className="field">
              <label htmlFor="new-proxy-id">ID</label>
              <input
                id="new-proxy-id"
                aria-label="ID"
                placeholder={computedId}
                value={idOverride}
                onChange={(e) => setIdOverride(e.target.value)}
              />
            </div>
            <ProxyFormFields
              draft={draft}
              edges={edges}
              secrets={secrets}
              trustStores={trustStores}
              fieldErrors={fieldErrors}
              onChange={(patch) => setDraft({ ...draft, ...patch })}
            />
            {error && (
              <div role="alert">
                <Note severity="warning" title="Could not create proxy">
                  <p>{error}</p>
                </Note>
              </div>
            )}
            <div className="editor-footer">
              <Dialog.Close className="secondary action">Cancel</Dialog.Close>
              <button type="submit" className="primary action" disabled={saveProxy.isPending}>
                Create proxy
              </button>
            </div>
          </form>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function LiveProxiesPage({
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
  const proxiesQuery = useEntities("proxies");
  const edgesQuery = useEdges();
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const [creating, setCreating] = useState(false);

  const proxies = proxiesQuery.data ?? [];
  const edges = edgesQuery.data ?? [];
  const needle = search.trim().toLowerCase();
  const visible = proxies.filter((p) => {
    if (!needle) return true;
    return [p.name, p.id, p.address, p.protocol]
      .filter((v): v is string => typeof v === "string")
      .some((v) => v.toLowerCase().includes(needle));
  });

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.proxies)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => setCreating(true)}>
          <Plus size={14} /> New proxy
        </button>
      </div>
      {proxiesQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load proxies">
            <p>{errorMessage(proxiesQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void proxiesQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}
      <div className="grid-scroll">
        <table aria-label="Proxies" className="grid proxies">
          <thead>
            <tr>
              <th>Proxy</th>
              <th>Protocol</th>
              <th>Address</th>
              <th>Reachable from</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const id = p.id;
              return (
                <tr
                  key={id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <Waypoints size={16} />
                      <span>{escapeControl(p.name || id)}</span>
                    </a>
                  </td>
                  <td>{protocolLabel(p.protocol)}</td>
                  <td>{escapeControl(p.address)}</td>
                  <td>{proxyReachSummary(p, edges)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {proxiesQuery.isPending && <p className="log-empty">Loading proxies…</p>}
        {!proxiesQuery.isPending && !proxiesQuery.error && visible.length === 0 && (
          <p className="log-empty">
            {proxies.length > 0 ? "No matching proxies." : "No proxies configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, proxies.length, "proxy", "proxies")}</output>
      </footer>
      <NewProxyDialog
        open={creating}
        onOpenChange={setCreating}
        edges={edges}
        secrets={secretsQuery.data ?? []}
        trustStores={trustStoresQuery.data ?? []}
        onCreated={(id) => go("proxies", id)}
      />
    </>
  );
}

export function LiveProxyInspector({
  proxyId,
  tab,
  setTab,
  go,
  dismiss,
}: {
  proxyId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}) {
  const { notify } = useLiveSession();
  const proxiesQuery = useEntities("proxies");
  const groupsQuery = useEntities("upstream-groups");
  const lookupsQuery = useEntities("lookup-providers");
  const feedProvidersQuery = useEntities("feed-providers");
  const queuesQuery = useEntities("sqs-queues");
  const edgesQuery = useEdges();
  const secretsQuery = useSecrets();
  const trustStoresQuery = useEntities("trust-stores");
  const deleteProxy = useDeleteEntity("proxies");
  const testProxy = useTestProxy();
  const [probeResult, setProbeResult] = useState<ProxyTestResult | null>(null);
  const [probeError, setProbeError] = useState("");

  const proxy = proxiesQuery.data?.find((p) => p.id === proxyId);
  const edges = edgesQuery.data ?? [];
  const usedGroups = (groupsQuery.data ?? []).filter((g) => g.proxy === proxyId);
  const usedLookups = (lookupsQuery.data ?? []).filter((l) => l.proxy === proxyId);
  const usedFeedProviders = (feedProvidersQuery.data ?? []).filter((f) => f.proxy === proxyId);
  const usedQueues = (queuesQuery.data ?? []).filter((q) => q.proxy === proxyId);
  const totalUses = usedGroups.length + usedLookups.length + usedFeedProviders.length + usedQueues.length;

  async function runTest() {
    setProbeError("");
    try {
      const res = await testProxy.mutateAsync(proxyId);
      setProbeResult(res);
    } catch (e) {
      setProbeError(errorMessage(e));
    }
  }

  function renderBody() {
    if (proxiesQuery.isPending) return <div className="tab-body"><p>Loading proxy…</p></div>;
    if (proxiesQuery.isError && !proxy) {
      return (
        <div className="tab-body">
          <Note severity="critical" title="Could not load proxy">
            <p>{errorMessage(proxiesQuery.error)}</p>
          </Note>
        </div>
      );
    }
    if (!proxy) {
      return (
        <div className="tab-body">
          <Note severity="warning" title="Proxy not found">
            <p>Core has no proxy named {escapeControl(proxyId)}.</p>
          </Note>
        </div>
      );
    }

    const facts: FactRow[] = [
      { label: "Protocol", value: protocolLabel(proxy.protocol) },
      { label: "Address", value: escapeControl(proxy.address) },
      { label: "Authentication", value: authSummary(proxy) },
      { label: "Reachable from", value: proxyReachSummary(proxy, edges) },
    ];
    if (proxy.tls_server_name) facts.push({ label: "TLS server name", value: escapeControl(proxy.tls_server_name) });
    if (proxy.trust_store) facts.push({ label: "Trust store", value: escapeControl(proxy.trust_store) });

    const overview = (
      <>
        <Identity icon={<Waypoints size={22} />} title={escapeControl(proxy.name || proxyId)}>
          <span>{protocolLabel(proxy.protocol)}</span>
          {" · "}
          <span>{escapeControl(proxy.address)}</span>
        </Identity>
        <Section title="Proxy details">
          <FactList rows={facts} />
        </Section>
        <Section title="Reachability test">
          <p>Probes connectivity to the proxy from Picket Core and every registered gateway.</p>
          <QuickActions>
            <button
              type="button"
              className="action secondary"
              disabled={testProxy.isPending}
              onClick={() => void runTest()}
            >
              <FlaskConical size={14} /> {testProxy.isPending ? "Testing…" : "Test reachability"}
            </button>
          </QuickActions>
          {probeError && (
            <Note severity="warning" title="Proxy test failed">
              <p>{probeError}</p>
            </Note>
          )}
          {probeResult && <ProxyProbeResults result={probeResult} />}
        </Section>
        <Section title="Used by">
          {totalUses === 0 ? (
            <p>Not referenced by any upstream group, lookup provider, feed provider, or SQS queue.</p>
          ) : (
            <>
              {usedGroups.map((g) => (
                <LinkRow
                  key={`g:${g.id ?? ""}`}
                  go={go}
                  page="groups"
                  id={g.id}
                  label={escapeControl(g.name || g.id || "")}
                  meta="Upstream group"
                  icon={<Globe size={16} />}
                />
              ))}
              {usedLookups.map((l) => (
                <LinkRow
                  key={`l:${l.id ?? ""}`}
                  go={go}
                  page="lookups"
                  id={l.id}
                  label={escapeControl(l.name || l.id || "")}
                  meta="Lookup provider"
                  icon={<Radar size={16} />}
                />
              ))}
              {usedFeedProviders.length > 0 && (
                <FactList
                  rows={usedFeedProviders.map((f) => ({
                    label: `Feed provider · ${escapeControl(f.name || f.id || "")}`,
                    value: "Routes downloads through this proxy",
                  }))}
                />
              )}
              {usedQueues.length > 0 && (
                <FactList
                  rows={usedQueues.map((q) => ({
                    label: `SQS queue · ${escapeControl(q.name || q.id || "")}`,
                    value: "Routes queue traffic through this proxy",
                  }))}
                />
              )}
            </>
          )}
        </Section>
        <div className="delete-row">
          {totalUses > 0 ? (
            <Note title="Cannot delete while in use">
              <p>Remove this proxy from the consumers listed above before deleting it.</p>
            </Note>
          ) : (
            <Action
              danger
              deletesRecord
              label="Delete proxy"
              title="Delete this proxy?"
              submit="Delete proxy"
              apply={async () => {
                await deleteProxy.mutateAsync(proxyId);
                go("proxies");
                notify("Proxy deleted");
              }}
            >
              <p>{escapeControl(proxy.name || proxyId)}</p>
            </Action>
          )}
        </div>
      </>
    );

    const settings = (
      <ProxySettingsForm
        proxy={proxy}
        edges={edges}
        secrets={secretsQuery.data ?? []}
        trustStores={trustStoresQuery.data ?? []}
      />
    );

    return (
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    );
  }

  return (
    <>
      <div className="panel-head">
        <strong>{escapeControl(proxy?.name || proxyId)}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{renderBody()}</div>
    </>
  );
}
