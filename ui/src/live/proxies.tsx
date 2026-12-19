import { useMemo, useState } from "react";
import { FlaskConical, Network, Plus, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { useTestProxy } from "@/api/queries/network";
import type { Alert, ProxyAuth, ProxyDef, ProxyTestResult, ReachableFrom } from "@/api/types";
import { PROTOCOLS, isProtocol, protocolLabel } from "@/features/proxies/proxy-endpoint";
import { isSlug, slugFromName } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { pemProblem } from "@/lib/pem";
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
  QuickActions,
  Section,
  SettingLabel,
  State,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { CREATE_ID, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { probeLabel, probeTone } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import {
  EntityConflictBanner,
  LiveDeleteSection,
  LiveReferences,
  ResourceAlertsSection,
  alertDetailString,
  buildSecretOptions,
  buildStoreOptions,
  liveCountText,
  shouldSelectLiveRow,
} from "./references";
import { mapWriteError } from "./write-feedback";

type EdgeReachMode = "none" | "all" | "selected";
type UserAuthMode = "none" | "plain" | "secret";

function edgeReachModeOf(rf?: ReachableFrom): EdgeReachMode {
  if (!rf?.edges) return "none";
  if (rf.edges === "all") return "all";
  return rf.edges.length > 0 ? "selected" : "none";
}

function edgeReachLabel(rf?: ReachableFrom): string {
  const mode = edgeReachModeOf(rf);
  if (mode === "all") return "All gateways";
  if (mode === "none") return "No gateways";
  const count = Array.isArray(rf?.edges) ? rf.edges.length : 0;
  return `${count} ${count === 1 ? "gateway" : "gateways"}`;
}

function alertsForProxy(alerts: readonly Alert[], proxyId: string): Alert[] {
  return alerts.filter((a) => {
    if (a.kind === "proxy_unreachable") {
      const detailProxy = alertDetailString(a, "proxy");
      return detailProxy !== undefined ? detailProxy === proxyId : a.dedupe_key === `proxy_unreachable:${proxyId}`;
    }
    if (a.kind === "edge_proxy_unreachable") {
      const detailKey = alertDetailString(a, "key");
      return detailKey !== undefined ? detailKey === proxyId : a.dedupe_key.endsWith(`:${proxyId}`);
    }
    return false;
  });
}

function validateProxyEndpoint(raw: string): string | null {
  const m = /^(?:\[([:\da-fA-F.]+)\]|([\d.]+)):(\d{1,5})$/.exec(raw.trim());
  const ip = m?.[1] ?? m?.[2] ?? "";
  const port = Number(m?.[3] ?? 0);
  if (!m || !isIpAddress(ip) || (m[1] && !m[1].includes(":")) || port < 1 || port > 65535) {
    return "Enter an IP address and port, e.g. 192.0.2.10:443 or [2001:db8::1]:443.";
  }
  return null;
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
  const openAlertsQuery = useOpenAlerts();
  const total = proxiesQuery.data?.length ?? 0;
  const needle = search.trim().toLowerCase();

  const proxies = useMemo(() => {
    const items = proxiesQuery.data ?? [];
    if (!needle) return items;
    return items.filter(
      (p) =>
        p.name.toLowerCase().includes(needle) ||
        p.id.toLowerCase().includes(needle) ||
        p.address.toLowerCase().includes(needle),
    );
  }, [proxiesQuery.data, needle]);
  const openAlerts = openAlertsQuery.data ?? [];

  return (
    <>
      <div className="list-toolbar">
        <ListSearch
          label="Filter proxies"
          placeholder="Filter proxies by name, ID, or address"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("proxies", CREATE_ID)}>
          <Plus size={15} />
          New proxy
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
        <table aria-label="Proxies" className="grid">
          <thead>
            <tr>
              <th>Proxy</th>
              <th className="col-secondary">Protocol</th>
              <th>Address</th>
              <th className="col-secondary">Reachable from</th>
            </tr>
          </thead>
          <tbody>
            {proxies.map((p) => {
              const alerts = alertsForProxy(openAlerts, p.id);
              const coreAllowed = p.reachable_from?.core !== false;
              return (
                <tr
                  key={p.id}
                  aria-selected={selectedId === p.id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(p.id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(p.id)}>
                      <Network size={16} />
                      <span>{escapeControl(p.name || p.id)}</span>
                    </a>
                  </td>
                  <td className="col-secondary">{protocolLabel(p.protocol)}</td>
                  <td>
                    <code>{escapeControl(p.address)}</code>
                  </td>
                  <td className="col-secondary">
                    <span className="row">
                      <span>{coreAllowed ? "Core" : "Edges only"} · {edgeReachLabel(p.reachable_from)}</span>
                      {alerts.length > 0 && <State tone="amber">Unreachable</State>}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {proxiesQuery.isPending && <p className="log-empty">Loading proxies…</p>}
        {!proxiesQuery.isPending && !proxiesQuery.error && proxies.length === 0 && (
          <p className="log-empty">
            {needle ? "No proxies match this filter." : "No outbound proxies configured."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveCountText(proxies.length, total, "proxy", "proxies")}</output>
      </footer>
    </>
  );
}

interface ProxyDraftState {
  name: string;
  id: string;
  protocol: NonNullable<ProxyDef["protocol"]>;
  address: string;
  core: boolean;
  edgeMode: EdgeReachMode;
  selectedEdges: string[];
  userMode: UserAuthMode;
  username: string;
  usernameSecret: string;
  passwordSecret: string;
  clientCert: string;
  clientKeySecret: string;
  tlsServerName: string;
  trustStore: string;
}

function draftFromProxy(p?: ProxyDef): ProxyDraftState {
  const auth = p?.authentication;
  let userMode: UserAuthMode = "none";
  let username = "";
  let usernameSecret = "";
  let passwordSecret = "";
  let clientCert = "";
  let clientKeySecret = "";
  if (auth) {
    if ("client_certificate" in auth) {
      clientCert = auth.client_certificate;
      clientKeySecret = secretNameOf(auth.client_key_secret) ?? "";
    } else if ("username_secret" in auth) {
      userMode = "secret";
      usernameSecret = secretNameOf(auth.username_secret) ?? "";
      passwordSecret = secretNameOf(auth.password_secret) ?? "";
    } else {
      userMode = "plain";
      username = auth.username;
      passwordSecret = secretNameOf(auth.password_secret) ?? "";
    }
  }
  return {
    name: p?.name ?? "",
    id: p?.id ?? "",
    protocol: p?.protocol ?? "https",
    address: p?.address ?? "",
    core: p?.reachable_from?.core !== false,
    edgeMode: edgeReachModeOf(p?.reachable_from),
    selectedEdges: Array.isArray(p?.reachable_from?.edges) ? [...p.reachable_from.edges] : [],
    userMode,
    username,
    usernameSecret,
    passwordSecret,
    clientCert,
    clientKeySecret,
    tlsServerName: p?.tls_server_name ?? "",
    trustStore: p?.trust_store ?? "",
  };
}

function buildProxyAuth(d: ProxyDraftState): ProxyAuth | null {
  if (d.protocol === "mtls_tunnel") {
    const certProblem = pemProblem(d.clientCert, false);
    if (certProblem) throw new Error(certProblem);
    if (!d.clientKeySecret) throw new Error("Select a secret holding the mTLS client private key.");
    return {
      client_certificate: d.clientCert,
      client_key_secret: secretReference(d.clientKeySecret),
    };
  }
  if (d.userMode === "none") return null;
  if (!d.passwordSecret) throw new Error("Select a secret holding the proxy password.");
  if (d.userMode === "secret") {
    if (!d.usernameSecret) throw new Error("Select a secret holding the proxy username.");
    return {
      username_secret: secretReference(d.usernameSecret),
      password_secret: secretReference(d.passwordSecret),
    };
  }
  if (!d.username.trim()) throw new Error("Enter the proxy username or switch to no authentication.");
  return {
    username: d.username,
    password_secret: secretReference(d.passwordSecret),
  };
}

function resolveProxyEdges(d: ProxyDraftState): ReachableFrom["edges"] {
  if (!d.core && d.edgeMode === "none") {
    throw new Error("Allow Core or at least one gateway to reach this proxy.");
  }
  if (d.edgeMode === "selected") {
    if (d.selectedEdges.length === 0) {
      throw new Error("Select at least one gateway or change gateway access.");
    }
    return d.selectedEdges;
  }
  return d.edgeMode === "all" ? "all" : [];
}

function buildProxyDef(d: ProxyDraftState, existingId?: string): ProxyDef {
  const id = (existingId ?? d.id).trim();
  const name = d.name.trim();
  if (!name) throw new Error("Enter a proxy name.");
  if (!existingId && !isSlug(id)) {
    throw new Error("Proxy ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.");
  }
  const addrErr = validateProxyEndpoint(d.address);
  if (addrErr) throw new Error(addrErr);
  const edges = resolveProxyEdges(d);
  const auth = buildProxyAuth(d);
  const tlsCapable = d.protocol === "https" || d.protocol === "mtls_tunnel";
  const tlsServerName = tlsCapable ? d.tlsServerName.trim() : "";
  const trustStore = tlsCapable ? d.trustStore : "";
  return {
    id,
    name,
    protocol: d.protocol,
    address: d.address.trim(),
    reachable_from: { core: d.core, edges },
    ...(auth ? { authentication: auth } : {}),
    ...(tlsServerName ? { tls_server_name: tlsServerName } : {}),
    ...(trustStore ? { trust_store: trustStore } : {}),
  };
}

function ProxyForm({
  existing,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: ProxyDef;
  onSaved: (id: string) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveProxy = useSaveEntity("proxies");
  const secretsQuery = useSecrets();
  const storesQuery = useEntities("trust-stores");
  const edgesQuery = useEdges();

  const isNew = !existing;
  const savedDraft = useMemo(() => draftFromProxy(existing), [existing]);
  const [edits, setEdits] = useState<ProxyDraftState | null>(null);
  const [editBase, setEditBase] = useState<ProxyDef | undefined>(undefined);
  const [idEdited, setIdEdited] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ProxyDef> | null>(null);

  const draft = edits ?? savedDraft;
  const baseProxy = editBase ?? existing;
  const initial = useMemo(() => draftFromProxy(baseProxy), [baseProxy]);

  const dirty = isNew
    ? JSON.stringify(draft) !== JSON.stringify(savedDraft)
    : edits !== null && JSON.stringify(draft) !== JSON.stringify(initial);
  const tlsCapable = draft.protocol === "https" || draft.protocol === "mtls_tunnel";
  const isMtls = draft.protocol === "mtls_tunnel";

  const secretOptions = buildSecretOptions(
    secretsQuery.data,
    [draft.clientKeySecret, draft.usernameSecret, draft.passwordSecret],
    "Select secret",
  );
  const storeOptions = buildStoreOptions(storesQuery.data, draft.trustStore, "Mozilla roots (default)");
  const edges = edgesQuery.data ?? [];

  function patchDraft(nextPatch: Partial<ProxyDraftState>) {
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

  function toggleEdge(edgeId: string) {
    patchDraft({
      selectedEdges: draft.selectedEdges.includes(edgeId)
        ? draft.selectedEdges.filter((e) => e !== edgeId)
        : [...draft.selectedEdges, edgeId],
    });
  }

  async function applySave(overwrite: boolean) {
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);
    const body = buildProxyDef(draft, existing?.id);
    try {
      await saveProxy.mutateAsync({
        id: existing?.id,
        body,
        base: overwrite ? undefined : baseProxy,
      });
      setEdits(null);
      setEditBase(undefined);
      notify(isNew ? "Proxy created" : "Proxy saved");
      onSaved(body.id);
    } catch (e) {
      const mapped = mapWriteError(e);
      if (Object.keys(mapped.fields).length > 0) setFieldErrors(mapped.fields);
      if (mapped.staleEntity) {
        setStaleEntity(mapped.staleEntity as StaleEntity<ProxyDef>);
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
        submit={isNew ? "Create proxy" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Proxy changed elsewhere"
              message={staleEntity.message}
              busy={saveProxy.isPending}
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
              placeholder="egress-proxy"
              onChange={(e) => {
                setIdEdited(true);
                patchDraft({ id: e.target.value });
              }}
            />
          </label>
        )}
        <div className="field">
          <SettingLabel label="Protocol" />
          <Choice
            label="Protocol"
            value={draft.protocol}
            edited={!isNew && draft.protocol !== initial.protocol}
            options={PROTOCOLS.map((p) => ({ value: p.value, label: p.label }))}
            onChange={(v) => {
              if (isProtocol(v)) patchDraft({ protocol: v });
            }}
          />
        </div>
        <div className="field">
          <SettingLabel
            label="IP address and port"
            help="Literal IPv4 or bracketed IPv6 address and TCP port (never DNS names)."
          />
          <input
            aria-label="IP address and port"
            required
            spellCheck={false}
            placeholder="192.0.2.10:3128"
            value={draft.address}
            {...editMark(!isNew && draft.address !== initial.address)}
            onChange={(e) => patchDraft({ address: e.target.value })}
          />
          {fieldErrors.address && (
            <span className="field-error" role="alert">
              {fieldErrors.address}
            </span>
          )}
        </div>
        <div className="field">
          <SettingLabel
            label="Reachable from Core"
            help="Required if feed providers, SQS queues, Core lookups, or Core's resolver/DNSSEC/crosscheck route through this proxy."
          />
          <Toggle
            label="Reachable from Core"
            value={draft.core}
            edited={!isNew && draft.core !== initial.core}
            onChange={(core) => patchDraft({ core })}
          />
          {fieldErrors.reachable_from && (
            <span className="field-error" role="alert">
              {fieldErrors.reachable_from}
            </span>
          )}
        </div>
        <div className="field">
          <SettingLabel label="Gateway access" help="Which gateways can route traffic through this proxy." />
          <Choice
            label="Gateway access"
            value={draft.edgeMode}
            edited={!isNew && draft.edgeMode !== initial.edgeMode}
            options={[
              { value: "none", label: "No gateways" },
              { value: "all", label: "All gateways" },
              { value: "selected", label: "Selected gateways" },
            ]}
            onChange={(v) => {
              if (v === "none" || v === "all" || v === "selected") patchDraft({ edgeMode: v });
            }}
          />
        </div>
        {draft.edgeMode === "selected" && (
          <div className="field">
            <SettingLabel label="Gateways" />
            {edges.length === 0 ? (
              <p>No gateways registered yet.</p>
            ) : (
              edges.map((e) => {
                const edgeId = e.id ?? "";
                return (
                  <label key={edgeId} className="row">
                    <input
                      type="checkbox"
                      checked={draft.selectedEdges.includes(edgeId)}
                      onChange={() => toggleEdge(edgeId)}
                    />
                    <span>{escapeControl(e.name || edgeId)}</span>
                  </label>
                );
              })
            )}
          </div>
        )}
        {isMtls ? (
          <>
            <div className="field">
              <SettingLabel
                label="Client certificate (PEM)"
                help="PEM client certificate chain presented to the mTLS relay."
              />
              <textarea
                aria-label="Client certificate (PEM)"
                rows={5}
                spellCheck={false}
                value={draft.clientCert}
                onChange={(e) => patchDraft({ clientCert: e.target.value })}
              />
            </div>
            <div className="field">
              <SettingLabel label="Client private key" help="Stored secret containing the matching private key PEM." />
              <Choice
                label="Client private key"
                value={draft.clientKeySecret}
                options={secretOptions}
                create={{ page: "secrets", open: setNestedReq }}
                onChange={(clientKeySecret) => patchDraft({ clientKeySecret })}
              />
            </div>
          </>
        ) : (
          <>
            <div className="field">
              <SettingLabel label="Authentication" />
              <Choice
                label="Authentication"
                value={draft.userMode}
                options={[
                  { value: "none", label: "No authentication" },
                  { value: "plain", label: "Username and secret password" },
                  { value: "secret", label: "Secret username and secret password" },
                ]}
                onChange={(v) => {
                  if (v === "none" || v === "plain" || v === "secret") patchDraft({ userMode: v });
                }}
              />
            </div>
            {draft.userMode === "plain" && (
              <label className="field">
                <span>Username</span>
                <input
                  aria-label="Username"
                  required
                  spellCheck={false}
                  value={draft.username}
                  onChange={(e) => patchDraft({ username: e.target.value })}
                />
              </label>
            )}
            {draft.userMode === "secret" && (
              <div className="field">
                <SettingLabel label="Username secret" />
                <Choice
                  label="Username secret"
                  value={draft.usernameSecret}
                  options={secretOptions}
                  create={{ page: "secrets", open: setNestedReq }}
                  onChange={(usernameSecret) => patchDraft({ usernameSecret })}
                />
              </div>
            )}
            {draft.userMode !== "none" && (
              <div className="field">
                <SettingLabel label="Password secret" />
                <Choice
                  label="Password secret"
                  value={draft.passwordSecret}
                  options={secretOptions}
                  create={{ page: "secrets", open: setNestedReq }}
                  onChange={(passwordSecret) => patchDraft({ passwordSecret })}
                />
              </div>
            )}
          </>
        )}
        {tlsCapable && (
          <>
            <div className="field">
              <SettingLabel
                label="TLS server name"
                help="Optional DNS name expected on the proxy certificate (SNI only, never looked up via DNS)."
              />
              <input
                aria-label="TLS server name"
                spellCheck={false}
                placeholder="Verify IP address"
                value={draft.tlsServerName}
                onChange={(e) => patchDraft({ tlsServerName: e.target.value })}
              />
            </div>
            <div className="field">
              <SettingLabel
                label="Trust store"
                help="Trust store verifying the proxy's own TLS certificate (not destinations inside the tunnel)."
              />
              <Choice
                label="Trust store"
                value={draft.trustStore}
                options={storeOptions}
                create={{ page: "stores", open: setNestedReq }}
                onChange={(trustStore) => patchDraft({ trustStore })}
              />
            </div>
          </>
        )}
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
}

function proxyAuthSummary(auth: ProxyAuth | null | undefined): string {
  if (!auth) return "None";
  if ("client_certificate" in auth) return "mTLS client certificate";
  if ("username_secret" in auth) return "Secret username & password";
  return `Username (${escapeControl(auth.username)}) & secret password`;
}

function ProxyProbeResults({ result }: Readonly<{ result: ProxyTestResult }>) {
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

function ProxyReachabilityTestSection({ proxyId }: Readonly<{ proxyId: string }>) {
  const testProxy = useTestProxy();
  const [probeResult, setProbeResult] = useState<ProxyTestResult | null>(null);
  const [probeError, setProbeError] = useState("");

  async function runTest() {
    setProbeError("");
    try {
      const res = await testProxy.mutateAsync(proxyId);
      setProbeResult(res);
    } catch (e) {
      setProbeError(errorMessage(e));
    }
  }

  return (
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
  );
}

export function LiveProxyInspector({
  proxyId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  proxyId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const proxiesQuery = useEntities("proxies");
  const openAlertsQuery = useOpenAlerts();
  const refsQuery = useReferences("proxy", proxyId, proxyId !== CREATE_ID);
  const deleteProxy = useDeleteEntity("proxies");

  if (proxyId === CREATE_ID) {
    return (
      <>
        <div className="panel-head">
          <strong>New proxy</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <ProxyForm onSaved={(id) => go("proxies", id)} onCancel={dismiss} />
          </div>
        </div>
      </>
    );
  }

  const proxy = proxiesQuery.data?.find((p) => p.id === proxyId);
  const matchingAlerts = alertsForProxy(openAlertsQuery.data ?? [], proxyId);

  async function handleDelete() {
    await deleteProxy.mutateAsync(proxyId);
    notify("Proxy deleted");
    go("proxies");
  }

  function renderBody() {
    if (proxiesQuery.isPending && !proxy) return <p>Loading proxy…</p>;
    if (proxiesQuery.isError && !proxy) {
      return (
        <Note severity="critical" title="Could not load proxy">
          <p>{errorMessage(proxiesQuery.error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={() => void proxiesQuery.refetch()}>
              Retry
            </button>
          </div>
        </Note>
      );
    }
    if (!proxy) {
      return (
        <Note severity="warning" title="Proxy not found">
          <p>Core has no proxy named {escapeControl(proxyId)}.</p>
        </Note>
      );
    }

    const authSummary = proxyAuthSummary(proxy.authentication);

    const overview = (
      <>
        <Identity icon={<Network size={22} />} title={escapeControl(proxy.name || proxy.id)}>
          <span>
            {protocolLabel(proxy.protocol)} · {escapeControl(proxy.address)}
          </span>
        </Identity>

        <ResourceAlertsSection alerts={matchingAlerts} go={go} title="Reachability alerts" />

        <ProxyReachabilityTestSection proxyId={proxy.id} />

        <Section title="Proxy details">
          <FactList
            rows={[
              { label: "ID", value: escapeControl(proxy.id) },
              { label: "Protocol", value: protocolLabel(proxy.protocol) },
              { label: "Address", value: <code>{escapeControl(proxy.address)}</code> },
              { label: "Reachable from Core", value: proxy.reachable_from?.core !== false ? "Yes" : "No" },
              { label: "Gateway access", value: edgeReachLabel(proxy.reachable_from) },
              { label: "Authentication", value: authSummary },
              ...(proxy.tls_server_name ? [{ label: "TLS server name", value: escapeControl(proxy.tls_server_name) }] : []),
            ]}
          />
        </Section>

        <LiveReferences kind="proxy" id={proxy.id} go={go} />

        <LiveDeleteSection
          noun="proxy"
          name={proxy.name || proxy.id}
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
              <ProxyForm
                key={proxy.id}
                existing={proxy}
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
        <strong>{escapeControl(proxy?.name || proxyId)}</strong>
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
