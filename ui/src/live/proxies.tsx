import { useEffect, useMemo, useRef, useState } from "react";
import { FlaskConical, Network, Plus } from "lucide-react";
import { StaleEntity, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useReferences, useSecrets } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useDeleteEntity, useEntities, useSaveEntity } from "@/api/queries/entities";
import { useTestProxy } from "@/api/queries/network";
import type { Alert, Issue, ProxyAuth, ProxyDef, ProxyTestResult, ReachableFrom } from "@/api/types";
import { PROTOCOLS, isProtocol, protocolLabel } from "@/features/proxies/proxy-endpoint";
import { idFromName, isSlug } from "@/lib/ids";
import { isIpAddress } from "@/lib/ip";
import { merge3Together } from "@/lib/merge";
import { holdsPrivateKey, pemProblem, PRIVATE_KEY_DISCARDED } from "@/lib/pem";
import { secretNameOf, secretReference } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import {
  ActionHint,
  Choice,
  FactList,
  Identity,
  InlineEdit,
  Note,
  Panels,
  QuickActions,
  MultiChoice,
  Section,
  State,
  Toggle,
  editMark,
  type Dependency,
} from "../../console/primitives";
import { CREATE_ID, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { InspectorShell, useRenameEntity } from "./inspector-shell";
import { ListPage, ListRow } from "./list-page";
import { sortedList, type ListRoute } from "./sorting";
import { Loading, loadingPanels } from "./loading";
import { copyableList, CopyPanel, copyName, copyNameProblem, DuplicateSection, freeId, useCopySeed } from "./duplicate";
import { Field } from "./field";
import { FieldError } from "./field-error";
import { probeLabel, probeTone } from "./helpers";
import { NestedCreateDialog } from "./nested-create";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import {
  EntityConflictBanner,
  LiveDeleteSection,
  LiveReferences,
  ResourceAlertsSection,
  alertDetailString,
  buildSecretOptions,
  buildStoreOptions,
  liveCountText,
  useEntityConflictReload,
  type ReloadEntity,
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
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const proxiesQuery = useEntities("proxies");
  const openAlertsQuery = useOpenAlerts();
  const proxies = proxiesQuery.data ?? [];
  const openAlerts = openAlertsQuery.data ?? [];

  const list = sortedList(
    proxies,
    [
      { column: "name", name: "Proxy", value: (p) => p.name || p.id },
      { column: "protocol", name: "Protocol", className: "col-secondary", value: (p) => protocolLabel(p.protocol) },
      { column: "address", name: "Address", value: (p) => p.address },
      { column: "reach", name: "Reachable from", className: "col-secondary", value: (p) => `${p.reachable_from?.core !== false ? "Core" : "Edges only"} ${edgeReachLabel(p.reachable_from)}` },
    ],
    route,
  );

  return (
    <ListPage
      label="Proxies"
      actions={
        <a className="action secondary" {...go.link("proxies", CREATE_ID)}>
          <Plus size={15} />
          New proxy
        </a>
      }
      notes={<PageReadNote query={proxiesQuery} severity="critical" title="Could not load proxies" />}
      columns={list.columns}
      query={proxiesQuery}
      loading="Loading proxies…"
      empty={proxies.length === 0 && "No outbound proxies configured."}
      count={liveCountText(proxies.length, "proxy", "proxies")}
    >
      {list.rows.map((p) => (
        <ListRow
          key={p.id}
          selected={selectedId === p.id}
          link={rowLink(p.id)}
          icon={Network}
          name={escapeControl(p.name || p.id)}
        >
          <td className="col-secondary">{protocolLabel(p.protocol)}</td>
          <td>
            <code>{escapeControl(p.address)}</code>
          </td>
          <td className="col-secondary">
            <span className="row">
              <span>
                {p.reachable_from?.core !== false ? "Core" : "Edges only"} · {edgeReachLabel(p.reachable_from)}
              </span>
              {alertsForProxy(openAlerts, p.id).length > 0 && <State tone="amber">Unreachable</State>}
            </span>
          </td>
        </ListRow>
      ))}
    </ListPage>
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
    // Not the certificate's: back at mTLS, the form still has to say that a pasted one was discarded.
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

/** Whether a certificate that the proxy needs was pasted with a private key, and discarded. */
const discardedCertificate = (draft: ProxyDraftState, errors: Record<string, string>) =>
  draft.protocol === "mtls_tunnel" && errors["authentication.client_certificate"] === PRIVATE_KEY_DISCARDED;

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

function ProxyGatewayAccessFields({
  draft,
  initialEdgeMode,
  isNew,
  edgesRequired,
  edgesQuery,
  fieldErrors,
  onChangeEdgeMode,
  onChangeEdges,
}: Readonly<{
  draft: ProxyDraftState;
  initialEdgeMode: EdgeReachMode;
  isNew: boolean;
  edgesRequired: boolean;
  edgesQuery: ReturnType<typeof useEdges>;
  fieldErrors: Record<string, string>;
  onChangeEdgeMode: (mode: EdgeReachMode) => void;
  onChangeEdges: (edgeIds: string[]) => void;
}>) {
  const edges = edgesQuery.data ?? [];
  const knownEdgeIds = new Set(edges.map((e) => e.id).filter((id): id is string => Boolean(id)));
  let missingSuffix = " (missing)";
  if (edgesQuery.isError) missingSuffix = " (unavailable)";
  else if (edgesQuery.isPending) missingSuffix = "";
  const edgeOptions = [
    ...edges.flatMap((e) =>
      e.id ? [{ value: e.id, label: escapeControl(e.name || e.id), search: [e.name, e.id].join(" ") }] : [],
    ),
    ...draft.selectedEdges
      .filter((id) => !knownEdgeIds.has(id))
      .map((id) => ({ value: id, label: `${escapeControl(id)}${missingSuffix}` })),
  ];

  return (
    <>
      <Field label="Gateway access" help="Which gateways can route traffic through this proxy.">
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
      </Field>
      {draft.edgeMode === "selected" && (
        <Field label="Gateways" error={fieldErrors["reachable_from.edges"]}>
          {edgesQuery.isError && (
            <ReadErrorNote
              title="Could not load gateways"
              error={edgesQuery.error}
              onRetry={() => void edgesQuery.refetch()}
            />
          )}
          {edgesQuery.isPending && edges.length === 0 && <Loading>Loading gateways…</Loading>}
          {edgeOptions.length > 0 && (
            <MultiChoice
              label="Gateways"
              noun="gateways"
              options={edgeOptions}
              value={draft.selectedEdges}
              onChange={onChangeEdges}
            />
          )}
          {!edgesQuery.isPending && !edgesQuery.isError && edgeOptions.length === 0 && (
            <p>No gateways registered yet.</p>
          )}
        </Field>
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
        <Field
          label="Client certificate (PEM)"
          help="PEM client certificate chain presented to the mTLS relay."
          error={fieldErrors["authentication.client_certificate"]}
        >
          <textarea
            aria-label="Client certificate (PEM)"
            rows={5}
            spellCheck={false}
            value={draft.clientCert}
            onChange={(e) => onPatch({ clientCert: e.target.value })}
          />
        </Field>
        <Field
          label="Client private key"
          help="Stored secret containing the matching private key PEM."
          error={fieldErrors["authentication.client_key_secret"]}
        >
          <Choice
            label="Client private key"
            value={draft.clientKeySecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(clientKeySecret) => onPatch({ clientKeySecret })}
          />
        </Field>
      </>
    );
  }

  const showPlainAuthWarning =
    (draft.protocol === "http" || draft.protocol === "socks5") && draft.userMode !== "none";

  return (
    <>
      <Field label="Authentication" error={fieldErrors.authentication} help="How Picket signs in to the proxy. Passwords are always kept as secrets.">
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
      </Field>
      {showPlainAuthWarning && (
        <Note severity="warning" title="Unencrypted proxy credentials">
          <p>
            {draft.protocol === "http" ? "Plain HTTP" : "SOCKS5"} does not encrypt the connection to the proxy, so proxy
            credentials are sent without transport encryption.
          </p>
        </Note>
      )}
      {draft.userMode === "plain" && (
        <Field label="Username" error={fieldErrors["authentication.username"]}>
          <input
            aria-label="Username"
            required
            spellCheck={false}
            value={draft.username}
            onChange={(e) => onPatch({ username: e.target.value })}
          />
        </Field>
      )}
      {draft.userMode === "secret" && (
        <Field label="Username secret" error={fieldErrors["authentication.username_secret"]}>
          <Choice
            label="Username secret"
            value={draft.usernameSecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(usernameSecret) => onPatch({ usernameSecret })}
          />
        </Field>
      )}
      {draft.userMode !== "none" && (
        <Field label="Password secret" error={fieldErrors["authentication.password_secret"]}>
          <Choice
            label="Password secret"
            value={draft.passwordSecret}
            options={secretOptions}
            create={{ page: "secrets", open: onOpenNested }}
            onChange={(passwordSecret) => onPatch({ passwordSecret })}
          />
        </Field>
      )}
    </>
  );
}

const CORE_REACH_HELP =
  "Required if feed providers, SQS queues, Core lookups, or Core's resolver/DNSSEC/crosscheck route through this proxy.";

export function ProxyForm({
  existing,
  copy,
  duplicateProblem,
  onDuplicate,
  coreRequired = false,
  edgesRequired = false,
  isActive,
  onReload,
  onSaved,
  onCancel,
}: Readonly<{
  existing?: ProxyDef;
  /** What a new proxy starts with, as a copy of another, and all proxies. */
  copy?: { start: ProxyDef; proxies: readonly ProxyDef[] };
  duplicateProblem?: string;
  onDuplicate?: () => void;
  coreRequired?: boolean;
  edgesRequired?: boolean;
  isActive?: () => boolean;
  onReload?: ReloadEntity;
  onSaved?: (id: string) => void;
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
  const savedDraft = useMemo(() => draftFromProxy(copy?.start ?? existing, defaultOpts), [copy?.start, existing, defaultOpts]);
  const [editState, setEditState] = useState<{ base?: ProxyDef; draft: ProxyDraftState } | null>(null);
  const [idEdited, setIdEdited] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState("");
  const [staleEntity, setStaleEntity] = useState<StaleEntity<ProxyDef> | null>(null);
  const conflictReload = useEntityConflictReload(onReload, () => resetForm(), staleEntity);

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

  function patchDraft(patch: Partial<ProxyDraftState>) {
    if (holdsPrivateKey(patch.clientCert ?? "")) {
      setFieldErrors((prev) => ({ ...prev, "authentication.client_certificate": PRIVATE_KEY_DISCARDED }));
      return;
    }
    setSaveError("");
    setStaleEntity(null);
    clearFieldErrorsForKeys((Object.keys(patch) as (keyof ProxyDraftState)[]).flatMap((key) => DRAFT_TO_ERROR_KEYS[key]));
    setEditState((prev) => {
      const current = prev?.draft ?? savedDraft;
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
    // Said once more, so that nobody saves without the certificate that was pasted with the key.
    if (discardedCertificate(draft, fieldErrors)) {
      clearFieldErrorsForKeys(["authentication.client_certificate"]);
      setSaveError(PRIVATE_KEY_DISCARDED);
      return;
    }
    setSaveError("");
    setFieldErrors({});
    setStaleEntity(null);

    const validated = validateProxyDraft(draft, { existingId: existing?.id, coreRequired });
    const nameProblem = copy && copyNameProblem("proxy", draft.name, copy.proxies);
    if (!validated.body || nameProblem) {
      setFieldErrors(nameProblem ? { ...validated.errors, name: nameProblem } : validated.errors);
      setSaveError("Fix the highlighted fields before saving.");
      return;
    }

    const mine = validated.body;
    submittingRef.current = true;
    try {
      await saveProxy.mutateAsync({
        id: existing?.id,
        body: mine,
        base: baseProxy,
        over: overwrite ? (current) => proxyOver(baseProxy ?? current, mine, current) : undefined,
      });
      if (!stillActive()) return;
      setEditState(null);
      setFieldErrors({});
      setSaveError("");
      setStaleEntity(null);
      if (copy) notify("Proxy duplicated");
      else notify(isNew ? "Proxy created" : "Proxy saved");
      onSaved?.(validated.body.id);
    } catch (e) {
      if (stillActive()) handleSaveError(e);
    } finally {
      submittingRef.current = false;
    }
  }

  function resetForm() {
    setEditState(null);
    setFieldErrors({});
    setSaveError("");
    setStaleEntity(null);
  }

  const fields = (
    <>
      <Field label="Name" error={fieldErrors.name}>
        <input
          aria-label="Name"
          required
          placeholder={isNew ? "e.g. Egress proxy" : undefined}
          value={draft.name}
          {...editMark(!isNew && draft.name !== initial.name)}
          onChange={(e) => {
            const nextName = e.target.value;
            patchDraft({
              name: nextName,
              ...(isNew && !idEdited ? { id: freeId(idFromName(nextName), copy?.proxies ?? []) } : {}),
            });
          }}
        />
      </Field>
      {isNew && (
        <Field label="ID" error={fieldErrors.id}>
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
        </Field>
      )}
      <Field
        label="Protocol"
        help="Choose how Picket connects to the proxy. HTTPS and mTLS encrypt this connection. An mTLS tunnel also requires a client certificate."
        error={fieldErrors.protocol}
      >
        <Choice
          label="Protocol"
          value={draft.protocol}
          edited={!isNew && draft.protocol !== initial.protocol}
          options={PROTOCOLS.map((p) => ({ value: p.value, label: p.label }))}
          onChange={(v) => {
            if (isProtocol(v)) patchDraft({ protocol: v });
          }}
        />
      </Field>
      <Field
        label="IP address and port"
        help="Literal IPv4 or bracketed IPv6 address and TCP port (never DNS names)."
        error={fieldErrors.address}
      >
        <input
          aria-label="IP address and port"
          required
          spellCheck={false}
          placeholder="192.0.2.10:3128"
          value={draft.address}
          {...editMark(!isNew && draft.address !== initial.address)}
          onChange={(e) => patchDraft({ address: e.target.value })}
        />
      </Field>
      {coreRequired ? (
        <Field label="Reachable from Core" help={CORE_REACH_HELP}>
          <p className="hint">
            <strong>Enabled</strong> — required because Picket Core uses this route.
          </p>
        </Field>
      ) : (
        <Toggle
          label="Reachable from Core"
          help={CORE_REACH_HELP}
          value={draft.core}
          edited={!isNew && draft.core !== initial.core}
          onChange={(core) => patchDraft({ core })}
        />
      )}
      <FieldError message={fieldErrors.reachable_from} />
      <ProxyGatewayAccessFields
        draft={draft}
        initialEdgeMode={initial.edgeMode}
        isNew={isNew}
        edgesRequired={edgesRequired}
        edgesQuery={edgesQuery}
        fieldErrors={fieldErrors}
        onChangeEdgeMode={(edgeMode) => patchDraft({ edgeMode })}
        onChangeEdges={(selectedEdges) => patchDraft({ selectedEdges })}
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
          <Field
            label="TLS server name"
            help="DNS name expected on the proxy certificate (SNI only, never looked up via DNS). Without one, the certificate has to be for the proxy's IP address."
            optional
            error={fieldErrors.tls_server_name}
          >
            <input
              aria-label="TLS server name"
              spellCheck={false}
              placeholder="proxy.example.net"
              value={draft.tlsServerName}
              onChange={(e) => patchDraft({ tlsServerName: e.target.value })}
            />
          </Field>
          <Field
            label="Trust store"
            help="Trust store verifying the proxy's own TLS certificate (not destinations inside the tunnel)."
            error={fieldErrors.trust_store}
          >
            <Choice
              label="Trust store"
              value={draft.trustStore}
              options={storeOptions}
              create={{ page: "stores", open: setNestedReq }}
              onChange={(trustStore) => patchDraft({ trustStore })}
            />
          </Field>
        </>
      )}
    </>
  );

  return (
    <>
      <InlineEdit
        noValidate
        dirty={isNew || dirty}
        unsaved={dirty}
        error={saveError}
        errorTitle={isNew ? "Could not create proxy" : undefined}
        submit={isNew ? "Create proxy" : "Apply Changes"}
        cancel={isNew ? onCancel : resetForm}
        saving={saveProxy.isPending || conflictReload.reloading}
        apply={() => applySave(false)}
        footerNote={
          staleEntity && (
            <EntityConflictBanner
              title="Proxy changed elsewhere"
              message={staleEntity.message}
              busy={saveProxy.isPending}
              reloading={conflictReload.reloading}
              reloadError={conflictReload.reloadError}
              onReload={conflictReload.reload}
              onOverwrite={() => void applySave(true)}
            />
          )
        }
      >
        <Section title="Proxy settings">{fields}</Section>
        {onDuplicate && <DuplicateSection noun="proxy" dirty={dirty} problem={duplicateProblem} onDuplicate={onDuplicate} />}
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </>
  );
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

function ProxyReachabilityTest({ proxyId }: Readonly<{ proxyId: string }>) {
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
    <>
      <QuickActions>
        <ActionHint hint="Checks from Picket Core and every registered gateway whether the proxy can be reached.">
          <button type="button" className="action secondary" disabled={testProxy.isPending} onClick={() => void runTest()}>
            <FlaskConical size={14} /> {testProxy.isPending ? "Testing…" : "Test reachability"}
          </button>
        </ActionHint>
      </QuickActions>
      {(probeError || probeResult) && (
        <Section title="Reachability test">
          {probeError && (
            <Note severity="warning" title="Proxy test failed">
              <p>{probeError}</p>
            </Note>
          )}
          {probeResult && <ProxyProbeResults result={probeResult} />}
        </Section>
      )}
    </>
  );
}

function copyOfProxy(source: ProxyDef, proxies: readonly ProxyDef[]): ProxyDef {
  const name = copyName(source, proxies);
  return { ...source, name, id: freeId(idFromName(name), proxies) };
}

export function LiveProxyInspector({
  proxyId,
  tab: routeTab,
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
  // Until a copy can start, its settings say what is missing.
  const tab = routeTab === "Duplicate" ? "Settings" : routeTab;
  const saveName = useRenameEntity("proxies", proxyId);
  const { notify } = useLiveSession();
  const proxiesQuery = useEntities("proxies");
  const openAlertsQuery = useOpenAlerts();
  const refsQuery = useReferences("proxy", proxyId, proxyId !== CREATE_ID);
  const deleteProxy = useDeleteEntity("proxies");
  const proxy = proxiesQuery.data?.find((p) => p.id === proxyId);
  const { data: proxies, problem: duplicateProblem } = copyableList(proxiesQuery);
  const copy = useCopySeed(routeTab === "Duplicate", proxy && proxies ? () => copyOfProxy(proxy, proxies) : undefined);
  if (proxyId === CREATE_ID) {
    return (
      <InspectorShell title="New proxy" dismiss={dismiss}>
        <div className="tab-body">
          <ProxyForm
            onSaved={(id) => go("proxies", id)}
            onCancel={dismiss}
          />
        </div>
      </InspectorShell>
    );
  }

  if (copy) {
    return (
      <CopyPanel title="Duplicate proxy" onClose={() => setTab("Settings")}>
        {(close) => (
          <ProxyForm
            copy={{ start: copy, proxies: proxiesQuery.data ?? [] }}
            onSaved={(id) => go("proxies", id)}
            onCancel={close}
          />
        )}
      </CopyPanel>
    );
  }

  const matchingAlerts = alertsForProxy(openAlertsQuery.data ?? [], proxyId);

  async function handleDelete() {
    await deleteProxy.mutateAsync(proxyId);
    notify("Proxy deleted");
    go.list();
  }

  function renderBody() {
    if (proxiesQuery.isPending && !proxy) return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading proxy…")} />;
    if (proxiesQuery.isError && !proxy) {
      return (
        <ReadErrorNote
          severity="critical"
          title="Could not load proxy"
          error={proxiesQuery.error}
          inCard
          onRetry={() => void proxiesQuery.refetch()}
        />
      );
    }
    if (!proxy) {
      return (
        <Note severity="warning" title="Proxy not found">
          <p>Core has no proxy named {escapeControl(proxyId)}.</p>
        </Note>
      );
    }

    const overview = (
      <>
        <Identity icon={<Network size={22} />} title={escapeControl(proxy.name || proxy.id)}>
          <span>
            {protocolLabel(proxy.protocol)} · {escapeControl(proxy.address)}
          </span>
          <span>
            · <code>{escapeControl(proxy.id)}</code>
          </span>
        </Identity>

        <ProxyReachabilityTest key={`probe-${proxy.id}`} proxyId={proxy.id} />

        <ResourceAlertsSection alerts={matchingAlerts} go={go} title="Reachability alerts" />

        <LiveReferences kind="proxy" id={proxy.id} go={go} />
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
                <ProxyForm
                  key={proxy.id}
                  existing={proxy}
                  onReload={() => proxiesQuery.refetch()}
                  duplicateProblem={duplicateProblem}
                  onDuplicate={() => setTab("Duplicate")}
                  onCancel={dismiss}
                />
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
            ),
          },
        ]}
      />
    );
  }

  return (
    <InspectorShell
      title={escapeControl(proxy?.name || proxyId)}
      rename={proxy ? { id: proxyId, name: proxy.name || proxyId, save: saveName } : undefined}
      dismiss={dismiss}
    >
      {renderBody()}
    </InspectorShell>
  );
}
