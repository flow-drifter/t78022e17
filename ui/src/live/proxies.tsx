import { useEffect, useMemo, useRef, useState, type SyntheticEvent } from "react";
import { FlaskConical, Network, Plus, X } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { useTestProxy } from "@/api/queries/network";
import type { Alert, Issue, ProxyAuth, ProxyDef, ProxyTestResult, ReachableFrom } from "@/api/types";
import { PROTOCOLS, isProtocol, protocolLabel } from "@/features/proxies/proxy-endpoint";
import { isSlug, slugFromName } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { merge3Together } from "@/lib/merge";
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
  SavingFields,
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
  SavedWarningsNote,
  alertDetailString,
  buildSecretOptions,
  buildStoreOptions,
  liveCountText,
  shouldSelectLiveRow,
} from "./references";
import { mapWriteError, type WriteFeedback } from "./write-feedback";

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
        <a className="action primary" {...go.link("proxies", CREATE_ID)}>
          <Plus size={15} />
          New proxy
        </a>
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

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.codePointAt(i) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

interface ProxyDraftDefaults {
  coreRequired?: boolean;
  edgesRequired?: boolean;
}

function draftFromProxy(p?: ProxyDef, defaults: ProxyDraftDefaults = {}): ProxyDraftState {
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
  const defaultEdgeMode: EdgeReachMode = defaults.edgesRequired ? "all" : "none";
  return {
    name: p?.name ?? "",
    id: p?.id ?? "",
    protocol: p?.protocol ?? "https",
    address: p?.address ?? "",
    core: defaults.coreRequired ? true : p?.reachable_from?.core !== false,
    edgeMode: p ? edgeReachModeOf(p.reachable_from) : defaultEdgeMode,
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

function validateMtlsAuth(d: ProxyDraftState, errors: Record<string, string>): ProxyAuth | null {
  if (!d.clientCert.trim()) {
    errors["authentication.client_certificate"] =
      "Paste the PEM client certificate chain (-----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----).";
  } else {
    const certProblem = pemProblem(d.clientCert, false);
    if (certProblem) errors["authentication.client_certificate"] = certProblem;
  }
  if (!d.clientKeySecret) {
    errors["authentication.client_key_secret"] = "Select a secret holding the mTLS client private key.";
  }
  if (errors["authentication.client_certificate"] || errors["authentication.client_key_secret"]) {
    return null;
  }
  return {
    client_certificate: d.clientCert,
    client_key_secret: secretReference(d.clientKeySecret),
  };
}

function validatePlainOrSecretAuth(d: ProxyDraftState, errors: Record<string, string>): ProxyAuth | null {
  if (!d.passwordSecret) {
    errors["authentication.password_secret"] = "Select a secret holding the proxy password.";
  }
  if (d.userMode === "secret") {
    if (!d.usernameSecret) {
      errors["authentication.username_secret"] = "Select a secret holding the proxy username.";
    }
    if (errors["authentication.username_secret"] || errors["authentication.password_secret"]) return null;
    return {
      username_secret: secretReference(d.usernameSecret),
      password_secret: secretReference(d.passwordSecret),
    };
  }
  if (!d.username.trim()) {
    errors["authentication.username"] = "Enter the proxy username or switch to no authentication.";
  } else if (d.protocol !== "socks5" && (d.username.includes(":") || hasControlChar(d.username))) {
    errors["authentication.username"] =
      "Basic proxy authentication forbids colons and control characters in the username.";
  }
  if (errors["authentication.username"] || errors["authentication.password_secret"]) return null;
  return {
    username: d.username,
    password_secret: secretReference(d.passwordSecret),
  };
}

function validateProxyAuth(d: ProxyDraftState, errors: Record<string, string>): ProxyAuth | null {
  if (d.protocol === "mtls_tunnel") return validateMtlsAuth(d, errors);
  if (d.userMode === "none") return null;
  return validatePlainOrSecretAuth(d, errors);
}

function validateProxyReachability(
  d: ProxyDraftState,
  coreRequired: boolean | undefined,
  errors: Record<string, string>,
): ReachableFrom {
  const core = coreRequired ? true : d.core;
  if (!core && d.edgeMode === "none") {
    errors.reachable_from = "Allow Core or at least one gateway to reach this proxy.";
  }
  if (d.edgeMode === "all") return { core, edges: "all" };
  if (d.edgeMode !== "selected") return { core, edges: [] };
  if (d.selectedEdges.length === 0) {
    errors["reachable_from.edges"] = "Select at least one gateway or change gateway access.";
    return { core, edges: [] };
  }
  return { core, edges: d.selectedEdges };
}

function validateProxyDraft(
  d: ProxyDraftState,
  opts: { existingId?: string; coreRequired?: boolean },
): { body?: ProxyDef; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const id = (opts.existingId ?? d.id).trim();
  const name = d.name.trim();
  if (!name) errors.name = "Enter a proxy name.";
  if (!opts.existingId && !isSlug(id)) {
    errors.id = "Proxy ID must start with a lowercase letter or digit and use only a–z, 0–9, - or _.";
  }
  const addrErr = validateProxyEndpoint(d.address);
  if (addrErr) errors.address = addrErr;

  const reachableFrom = validateProxyReachability(d, opts.coreRequired, errors);
  const auth = validateProxyAuth(d, errors);
  if (Object.keys(errors).length > 0) {
    return { errors };
  }

  const tlsCapable = d.protocol === "https" || d.protocol === "mtls_tunnel";
  const tlsServerName = tlsCapable ? d.tlsServerName.trim() : "";
  const trustStore = tlsCapable ? d.trustStore : "";
  return {
    errors,
    body: {
      id,
      name,
      protocol: d.protocol,
      address: d.address.trim(),
      reachable_from: reachableFrom,
      ...(auth ? { authentication: auth } : {}),
      ...(tlsServerName ? { tls_server_name: tlsServerName } : {}),
      ...(trustStore ? { trust_store: trustStore } : {}),
    },
  };
}

/** The edits from `base` to `mine` on `current`. A login stays whole, and stays with its protocol once that changed. */
function proxyOver(base: ProxyDef, mine: ProxyDef, current: ProxyDef): ProxyDef {
  const switched = [mine, current].some((side) => side.protocol !== base.protocol);
  return merge3Together(
    base,
    mine,
    current,
    switched ? ["protocol", "authentication", "tls_server_name", "trust_store"] : ["authentication"],
  );
}

const DRAFT_TO_ERROR_KEYS: Record<keyof ProxyDraftState, readonly string[]> = {
  name: ["name"],
  id: ["id"],
  protocol: [
    "protocol",
    "authentication",
    "authentication.username",
    "authentication.username_secret",
    "authentication.password_secret",
    "authentication.client_certificate",
    "authentication.client_key_secret",
    "tls_server_name",
    "trust_store",
  ],
  address: ["address"],
  core: ["reachable_from"],
  edgeMode: ["reachable_from", "reachable_from.edges"],
  selectedEdges: ["reachable_from", "reachable_from.edges"],
  userMode: [
    "authentication",
    "authentication.username",
    "authentication.username_secret",
    "authentication.password_secret",
  ],
  username: ["authentication", "authentication.username"],
  usernameSecret: ["authentication", "authentication.username_secret"],
  passwordSecret: ["authentication", "authentication.password_secret"],
  clientCert: ["authentication", "authentication.client_certificate"],
  clientKeySecret: ["authentication", "authentication.client_key_secret"],
  tlsServerName: ["tls_server_name"],
  trustStore: ["trust_store"],
};

function visibleProxyErrorFields(draft: ProxyDraftState, isNew: boolean): Set<string> {
  const fields = new Set<string>([
    "name",
    "protocol",
    "address",
    "reachable_from",
    "reachable_from.edges",
    "authentication",
  ]);
  if (isNew) fields.add("id");
  if (draft.protocol === "mtls_tunnel") {
    fields.add("authentication.client_certificate");
    fields.add("authentication.client_key_secret");
  } else {
    if (draft.userMode === "plain") fields.add("authentication.username");
    if (draft.userMode === "secret") fields.add("authentication.username_secret");
    if (draft.userMode !== "none") fields.add("authentication.password_secret");
  }
  if (draft.protocol === "https" || draft.protocol === "mtls_tunnel") {
    fields.add("tls_server_name");
    fields.add("trust_store");
  }
  return fields;
}

function pushFieldError(target: Record<string, string>, key: string, message: string) {
  const prev = target[key];
  if (!prev) {
    target[key] = message;
  } else if (!prev.includes(message)) {
    target[key] = `${prev} ${message}`;
  }
}

function mapProxyIssueField(issue: Issue): string | null {
  if (issue.code === "proxy_unreachable_from") {
    return issue.message.toLowerCase().startsWith("edge ") ? "reachable_from.edges" : "reachable_from";
  }
  return issue.field ?? null;
}

function collectMappedEntries(
  entries: readonly [string | null, string][],
  visibleFields: ReadonlySet<string>,
  fields: Record<string, string>,
  unmapped: string[],
) {
  for (const [target, message] of entries) {
    if (target && visibleFields.has(target)) {
      pushFieldError(fields, target, message);
    } else {
      unmapped.push(message);
    }
  }
}

function extractProxyWriteErrors(
  mapped: WriteFeedback,
  visibleFields: ReadonlySet<string>,
): { fields: Record<string, string>; bannerMessage: string } {
  const fields: Record<string, string> = {};
  const unmapped: string[] = [];
  const errorIssues = (mapped.issues ?? []).filter((i) => i.severity === "error");
  const entries: [string | null, string][] =
    errorIssues.length > 0
      ? errorIssues.map((issue) => [mapProxyIssueField(issue), issue.message])
      : Object.entries(mapped.fields);
  collectMappedEntries(entries, visibleFields, fields, unmapped);

  if (unmapped.length > 0) {
    return { fields, bannerMessage: unmapped.join("; ") };
  }
  if (Object.keys(fields).length > 0) {
    return { fields, bannerMessage: "Fix the highlighted fields before saving." };
  }
  return { fields, bannerMessage: mapped.message };
}

function formatProxySaveNotice(warnings: readonly Issue[], isNew: boolean, isNested: boolean): string {
  if (warnings.length === 0) return isNew ? "Proxy created" : "Proxy saved";
  if (isNested) {
    const summary = warnings.map((w) => escapeControl(w.message)).join(" ");
    return `Proxy created with warning${warnings.length === 1 ? "" : "s"}: ${summary}`;
  }
  return isNew ? "Proxy created with warnings" : "Proxy saved with warnings";
}

function FieldError({ message }: Readonly<{ message?: string }>) {
  if (!message) return null;
  return (
    <span className="field-error" role="alert">
      {message}
    </span>
  );
}

function ProxyGatewayAccessFields({
  draft,
  initialEdgeMode,
  isNew,
  edgesRequired,
  edgesQuery,
  fieldErrors,
  onChangeEdgeMode,
  onToggleEdge,
}: Readonly<{
  draft: ProxyDraftState;
  initialEdgeMode: EdgeReachMode;
  isNew: boolean;
  edgesRequired: boolean;
  edgesQuery: ReturnType<typeof useEdges>;
  fieldErrors: Record<string, string>;
  onChangeEdgeMode: (mode: EdgeReachMode) => void;
  onToggleEdge: (edgeId: string) => void;
}>) {
  const edges = edgesQuery.data ?? [];
  const knownEdgeIds = new Set(edges.map((e) => e.id).filter((id): id is string => Boolean(id)));
  const missingSelectedEdges = draft.selectedEdges.filter((id) => !knownEdgeIds.has(id));
  const missingSuffix = edgesQuery.isError ? "(unavailable)" : "(missing)";

  return (
    <>
      <div className="field">
        <SettingLabel label="Gateway access" help="Which gateways can route traffic through this proxy." />
        <Choice
          label="Gateway access"
          value={draft.edgeMode}
          edited={!isNew && draft.edgeMode !== initialEdgeMode}
          options={[
            { value: "none", label: "No gateways" },
            { value: "all", label: "All gateways" },
            { value: "selected", label: "Selected gateways" },
          ]}
          onChange={(v) => {
            if (v === "none" || v === "all" || v === "selected") onChangeEdgeMode(v);
          }}
        />
        {edgesRequired && (
          <p className="hint">Gateways need access for this route (defaulted to all gateways).</p>
        )}
        {draft.edgeMode !== "selected" && <FieldError message={fieldErrors["reachable_from.edges"]} />}
      </div>
      {draft.edgeMode === "selected" && (
        <div className="field">
          <SettingLabel label="Gateways" />
          {edgesQuery.isError && (
            <Note
              severity="warning"
              title="Could not load gateways"
              action={
                <button type="button" className="text-link" onClick={() => void edgesQuery.refetch()}>
                  Retry
                </button>
              }
            >
              <p>{errorMessage(edgesQuery.error)}</p>
            </Note>
          )}
          {edgesQuery.isPending && edges.length === 0 && <p>Loading gateways…</p>}
          {edges.map((e) => {
            const edgeId = e.id ?? "";
            if (!edgeId) return null;
            return (
              <label key={edgeId} className="row">
                <input
                  type="checkbox"
                  checked={draft.selectedEdges.includes(edgeId)}
                  onChange={() => onToggleEdge(edgeId)}
                />
                <span>{escapeControl(e.name || edgeId)}</span>
              </label>
            );
          })}
          {missingSelectedEdges.map((edgeId) => (
            <label key={`missing-${edgeId}`} className="row">
              <input type="checkbox" checked onChange={() => onToggleEdge(edgeId)} />
              <span>{`${escapeControl(edgeId)} ${missingSuffix}`}</span>
            </label>
          ))}
          {!edgesQuery.isPending && !edgesQuery.isError && edges.length === 0 && missingSelectedEdges.length === 0 && (
            <p>No gateways registered yet.</p>
          )}
          <FieldError message={fieldErrors["reachable_from.edges"]} />
        </div>
      )}
    </>
  );
}

function ProxyAuthFields({
  draft,
  secretOptions,
  fieldErrors,
  onPatch,
  onOpenNested,
}: Readonly<{
  draft: ProxyDraftState;
  secretOptions: { value: string; label: string }[];
  fieldErrors: Record<string, string>;
  onPatch: (patch: Partial<ProxyDraftState>) => void;
  onOpenNested: (req: Dependency) => void;
}>) {
  if (draft.protocol === "mtls_tunnel") {
    return (
      <>
        <FieldError message={fieldErrors.authentication} />
        <div className="field">
          <SettingLabel
            label="Client certificate (PEM)"
            help="PEM client certificate chain presented to the mTLS relay."
          />
          <textarea
            aria-label="Client certificate (PEM)"
            aria-invalid={Boolean(fieldErrors["authentication.client_certificate"]) || undefined}
            rows={5}
            spellCheck={false}
            value={draft.clientCert}
            onChange={(e) => onPatch({ clientCert: e.target.value })}
          />
          <FieldError message={fieldErrors["authentication.client_certificate"]} />
        </div>
        <div className="field">
          <SettingLabel label="Client private key" help="Stored secret containing the matching private key PEM." />
          <Choice
            label="Client private key"
            value={draft.clientKeySecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(clientKeySecret) => onPatch({ clientKeySecret })}
          />
          <FieldError message={fieldErrors["authentication.client_key_secret"]} />
        </div>
      </>
    );
  }

  const showPlainAuthWarning =
    (draft.protocol === "http" || draft.protocol === "socks5") && draft.userMode !== "none";

  return (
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
            if (v === "none" || v === "plain" || v === "secret") onPatch({ userMode: v });
          }}
        />
        <FieldError message={fieldErrors.authentication} />
      </div>
      {showPlainAuthWarning && (
        <Note severity="warning" title="Unencrypted proxy credentials">
          <p>
            {draft.protocol === "http" ? "Plain HTTP" : "SOCKS5"} does not encrypt the connection to the proxy, so proxy
            credentials are sent without transport encryption.
          </p>
        </Note>
      )}
      {draft.userMode === "plain" && (
        <label className="field">
          <span>Username</span>
          <input
            aria-label="Username"
            aria-invalid={Boolean(fieldErrors["authentication.username"]) || undefined}
            required
            spellCheck={false}
            value={draft.username}
            onChange={(e) => onPatch({ username: e.target.value })}
          />
          <FieldError message={fieldErrors["authentication.username"]} />
        </label>
      )}
      {draft.userMode === "secret" && (
        <div className="field">
          <SettingLabel label="Username secret" />
          <Choice
            label="Username secret"
            value={draft.usernameSecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(usernameSecret) => onPatch({ usernameSecret })}
          />
          <FieldError message={fieldErrors["authentication.username_secret"]} />
        </div>
      )}
      {draft.userMode !== "none" && (
        <div className="field">
          <SettingLabel label="Password secret" />
          <Choice
            label="Password secret"
            value={draft.passwordSecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(passwordSecret) => onPatch({ passwordSecret })}
          />
          <FieldError message={fieldErrors["authentication.password_secret"]} />
        </div>
      )}
    </>
  );
}

export function ProxyForm({
  existing,
  coreRequired = false,
  edgesRequired = false,
  formClassName,
  isActive,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: ProxyDef;
  coreRequired?: boolean;
  edgesRequired?: boolean;
  formClassName?: string;
  isActive?: () => boolean;
  onSaved: (id: string, warnings: readonly Issue[]) => void;
  onCancel: () => void;
}>) {
  const { notify } = useLiveSession();
  const saveProxy = useSaveEntity("proxies");
  const secretsQuery = useSecrets();
  const storesQuery = useEntities("trust-stores");
  const edgesQuery = useEdges();
  const submittingRef = useRef(false);

  const isNew = !existing;
  const defaultOpts = useMemo(
    () => ({ coreRequired, edgesRequired }),
    [coreRequired, edgesRequired],
  );
  const savedDraft = useMemo(() => draftFromProxy(existing, defaultOpts), [existing, defaultOpts]);
  const [editState, setEditState] = useState<{ base?: ProxyDef; draft: ProxyDraftState } | null>(null);
  const [idEdited, setIdEdited] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ProxyDef> | null>(null);

  const draft = editState?.draft ?? savedDraft;
  const baseProxy = editState?.base ?? existing;
  const initial = useMemo(() => draftFromProxy(baseProxy, defaultOpts), [baseProxy, defaultOpts]);

  const dirty = isNew
    ? editState !== null && JSON.stringify(draft) !== JSON.stringify(savedDraft)
    : editState !== null && JSON.stringify(draft) !== JSON.stringify(initial);
  const tlsCapable = draft.protocol === "https" || draft.protocol === "mtls_tunnel";

  const secretOptions = buildSecretOptions(
    secretsQuery.data,
    [draft.clientKeySecret, draft.usernameSecret, draft.passwordSecret],
    "Select secret",
  );
  const storeOptions = buildStoreOptions(storesQuery.data, draft.trustStore, "Mozilla roots (default)");

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const stillActive = () => mountedRef.current && (!isActive || isActive());

  function clearFieldErrorsForKeys(keysToClear: readonly string[]) {
    if (keysToClear.length === 0) return;
    setFieldErrors((prev) => {
      if (Object.keys(prev).length === 0) return prev;
      let changed = false;
      const next: Record<string, string> = {};
      for (const [k, v] of Object.entries(prev)) {
        if (keysToClear.includes(k)) {
          changed = true;
        } else {
          next[k] = v;
        }
      }
      return changed ? next : prev;
    });
  }

  function patchDraft(patchOrFn: Partial<ProxyDraftState> | ((current: ProxyDraftState) => Partial<ProxyDraftState>)) {
    setSaveError("");
    setStaleEntity(null);
    if (typeof patchOrFn !== "function") {
      const errorKeys = (Object.keys(patchOrFn) as (keyof ProxyDraftState)[]).flatMap(
        (key) => DRAFT_TO_ERROR_KEYS[key],
      );
      clearFieldErrorsForKeys(errorKeys);
    }
    setEditState((prev) => {
      const current = prev?.draft ?? savedDraft;
      const patch = typeof patchOrFn === "function" ? patchOrFn(current) : patchOrFn;
      const next = { ...current, ...patch };
      if (!isNew) {
        const nextJson = JSON.stringify(next);
        const prevBaseDraft = prev?.base ? draftFromProxy(prev.base, defaultOpts) : savedDraft;
        if (nextJson === JSON.stringify(savedDraft) || nextJson === JSON.stringify(prevBaseDraft)) {
          return null;
        }
      }
      return { base: prev?.base ?? existing, draft: next };
    });
  }

  function toggleEdge(edgeId: string) {
    clearFieldErrorsForKeys(["reachable_from", "reachable_from.edges"]);
    patchDraft((current) => ({
      selectedEdges: current.selectedEdges.includes(edgeId)
        ? current.selectedEdges.filter((e) => e !== edgeId)
        : [...current.selectedEdges, edgeId],
    }));
  }

  function handleSaveError(e: unknown) {
    const mapped = mapWriteError(e);
    if (mapped.staleEntity) {
      setStaleEntity(mapped.staleEntity as StaleEntity<ProxyDef>);
      return;
    }
    const { fields, bannerMessage } = extractProxyWriteErrors(mapped, visibleProxyErrorFields(draft, isNew));
    setFieldErrors(fields);
    setSaveError(bannerMessage);
  }

  async function applySave(overwrite: boolean) {
    if (submittingRef.current || saveProxy.isPending) return;
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);

    const validated = validateProxyDraft(draft, { existingId: existing?.id, coreRequired });
    if (!validated.body) {
      setFieldErrors(validated.errors);
      setSaveError("Fix the highlighted fields before saving.");
      return;
    }

    const mine = validated.body;
    submittingRef.current = true;
    try {
      const outcome = await saveProxy.mutateAsync({
        id: existing?.id,
        body: mine,
        base: baseProxy,
        over: overwrite ? (current) => proxyOver(baseProxy ?? current, mine, current) : undefined,
      });
      if (!stillActive()) return;
      const warnings: Issue[] = Array.isArray(outcome.warnings) ? outcome.warnings : [];
      setEditState(null);
      setFieldErrors({});
      setSaveError("");
      setStaleEntity(null);
      notify(formatProxySaveNotice(warnings, isNew, Boolean(formClassName)));
      onSaved(validated.body.id, warnings);
    } catch (e) {
      if (stillActive()) handleSaveError(e);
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
    setEditState(null);
    setFieldErrors({});
    setSaveError("");
    setStaleEntity(null);
  };

  const fields = (
    <>
      <label className="field">
        <span>Name</span>
        <input
          aria-label="Name"
          aria-invalid={Boolean(fieldErrors.name) || undefined}
          required
          placeholder={isNew ? "e.g. Egress proxy" : undefined}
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
        <FieldError message={fieldErrors.name} />
      </label>
      {isNew && (
        <label className="field">
          <span>ID</span>
          <input
            aria-label="ID"
            aria-invalid={Boolean(fieldErrors.id) || undefined}
            required
            spellCheck={false}
            value={draft.id}
            placeholder="egress-proxy"
            onChange={(e) => {
              setIdEdited(true);
              patchDraft({ id: e.target.value });
            }}
          />
          <FieldError message={fieldErrors.id} />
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
        <FieldError message={fieldErrors.protocol} />
      </div>
      <div className="field">
        <SettingLabel
          label="IP address and port"
          help="Literal IPv4 or bracketed IPv6 address and TCP port (never DNS names)."
        />
        <input
          aria-label="IP address and port"
          aria-invalid={Boolean(fieldErrors.address) || undefined}
          required
          spellCheck={false}
          placeholder="192.0.2.10:3128"
          value={draft.address}
          {...editMark(!isNew && draft.address !== initial.address)}
          onChange={(e) => patchDraft({ address: e.target.value })}
        />
        <FieldError message={fieldErrors.address} />
      </div>
      <div className="field">
        <SettingLabel
          label="Reachable from Core"
          help="Required if feed providers, SQS queues, Core lookups, or Core's resolver/DNSSEC/crosscheck route through this proxy."
        />
        {coreRequired ? (
          <p className="hint">
            <strong>Enabled</strong> — required because Picket Core uses this route.
          </p>
        ) : (
          <Toggle
            label="Reachable from Core"
            value={draft.core}
            edited={!isNew && draft.core !== initial.core}
            onChange={(core) => patchDraft({ core })}
          />
        )}
        <FieldError message={fieldErrors.reachable_from} />
      </div>
      <ProxyGatewayAccessFields
        draft={draft}
        initialEdgeMode={initial.edgeMode}
        isNew={isNew}
        edgesRequired={edgesRequired}
        edgesQuery={edgesQuery}
        fieldErrors={fieldErrors}
        onChangeEdgeMode={(edgeMode) => patchDraft({ edgeMode })}
        onToggleEdge={toggleEdge}
      />
      <ProxyAuthFields
        draft={draft}
        secretOptions={secretOptions}
        fieldErrors={fieldErrors}
        onPatch={patchDraft}
        onOpenNested={setNestedReq}
      />
      {tlsCapable && (
        <>
          <div className="field">
            <SettingLabel
              label="TLS server name"
              help="Optional DNS name expected on the proxy certificate (SNI only, never looked up via DNS)."
            />
            <input
              aria-label="TLS server name"
              aria-invalid={Boolean(fieldErrors.tls_server_name) || undefined}
              spellCheck={false}
              placeholder="Verify IP address"
              value={draft.tlsServerName}
              onChange={(e) => patchDraft({ tlsServerName: e.target.value })}
            />
            <FieldError message={fieldErrors.tls_server_name} />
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
            <FieldError message={fieldErrors.trust_store} />
          </div>
        </>
      )}
    </>
  );

  if (formClassName) {
    return (
      <>
        <form className={formClassName} data-unsaved={dirty || undefined} noValidate onSubmit={handleNestedSubmit}>
          {saveError && (
            <div role="alert">
              <Note severity="critical" title="Could not create proxy">
                <p>{saveError}</p>
              </Note>
            </div>
          )}
          <SavingFields saving={saveProxy.isPending}>
            {fields}
          </SavingFields>
          <div className="live-conflict-actions">
            <button type="button" className="action secondary" onClick={onCancel}>
              Cancel
            </button>
            <button type="submit" className="action primary" disabled={saveProxy.isPending}>
              {saveProxy.isPending ? "Creating…" : "Create proxy"}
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
        noValidate
        dirty={isNew || dirty}
        unsaved={dirty}
        error={saveError}
        submit={isNew ? "Create proxy" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        saving={saveProxy.isPending}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Proxy changed elsewhere"
              message={staleEntity.message}
              busy={saveProxy.isPending}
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
          key: s.sender,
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
  const mountedRef = useRef(true);
  const [probeResult, setProbeResult] = useState<ProxyTestResult | null>(null);
  const [probeError, setProbeError] = useState("");

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function runTest() {
    setProbeError("");
    try {
      const res = await testProxy.mutateAsync(proxyId);
      if (!mountedRef.current) return;
      setProbeResult(res);
    } catch (e) {
      if (!mountedRef.current) return;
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

const pendingProxyWarnings = new Map<string, readonly Issue[]>();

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
  const [savedWarnings, setSavedWarnings] = useState<{ proxyId: string; warnings: readonly Issue[] } | null>(() => {
    if (proxyId === CREATE_ID) return null;
    const carried = pendingProxyWarnings.get(proxyId);
    return carried && carried.length > 0 ? { proxyId, warnings: carried } : null;
  });

  useEffect(() => {
    if (proxyId !== CREATE_ID) {
      pendingProxyWarnings.delete(proxyId);
    }
  }, [proxyId]);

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
            <ProxyForm
              onSaved={(id, warnings) => {
                if (warnings.length > 0) {
                  pendingProxyWarnings.set(id, warnings);
                } else {
                  pendingProxyWarnings.delete(id);
                }
                go("proxies", id);
              }}
              onCancel={dismiss}
            />
          </div>
        </div>
      </>
    );
  }

  const proxy = proxiesQuery.data?.find((p) => p.id === proxyId);
  const matchingAlerts = alertsForProxy(openAlertsQuery.data ?? [], proxyId);
  const activeWarnings = savedWarnings?.proxyId === proxyId ? savedWarnings.warnings : [];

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

        <ProxyReachabilityTestSection key={`probe-${proxy.id}`} proxyId={proxy.id} />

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
          key={`delete-${proxy.id}`}
          noun="proxy"
          name={proxy.name || proxy.id}
          references={refsQuery.data}
          referencesPending={refsQuery.isPending}
          referencesError={refsQuery.isError}
          onRetryReferences={() => void refsQuery.refetch()}
          onDelete={handleDelete}
        />
      </>
    );

    return (
      <>
        <SavedWarningsNote
          warnings={activeWarnings.map((w) => w.message)}
          title={activeWarnings.length === 1 ? "Proxy saved with warning" : "Proxy saved with warnings"}
          onDismiss={() => setSavedWarnings(null)}
        />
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
                  onSaved={(id, warnings) =>
                    setSavedWarnings(warnings.length > 0 ? { proxyId: id, warnings } : null)
                  }
                  onCancel={dismiss}
                />
              ),
            },
          ]}
        />
      </>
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
