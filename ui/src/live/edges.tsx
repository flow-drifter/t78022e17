import { useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { Dialog } from "@base-ui/react/dialog";
import {
  AlertTriangle,
  ArrowUpRight,
  Download,
  Globe,
  Layers,
  Plus,
  Radar,
  RefreshCw,
  Router,
  ScrollText,
  ServerCog,
  X,
} from "lucide-react";
import { ApiError, StaleEntity, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useSecrets, useSettings } from "@/api/queries/core";
import {
  saveEdgeComposed,
  useApprovePendingEdge,
  useDeleteEdge,
  useDismissPendingEdge,
  useEdgeMutation,
  useEdgeResolved,
  useEdges,
  useEdgeStatus,
  useFlushEdgeCache,
  usePendingEdges,
  useRegisterEdge,
  useUpdateEdgeRelease,
} from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import {
  useControllers,
  useControllerStatus,
  useDismissNatCleanup,
  useSaveController,
  useUnifiDevices,
  useUnifiNetworkPolicies,
  useUnifiWrites,
} from "@/api/queries/unifi";
import type {
  ActivationFailure,
  AllowGrant,
  ControllerBody,
  ControllerView,
  DnsEndpoint,
  EdgeDef,
  EdgeStatusView,
  EdgeView,
  GuardStatus,
  PendingEdge,
  PolicyRow,
  ProfileDef,
  ResolvedView,
  UnifiDeviceView,
  UnifiEdgeStatus,
  WriteView,
} from "@/api/types";
import {
  KEY_RE,
  conditionsOf,
  conditionWords,
  connectionWords,
  isNatCleanupDismissible,
  normalizeEdgeKey,
  releaseNextWords,
  releaseOf,
  summarizeEdgePoliciesForDelete,
} from "@/features/edges/facts";
import { assignmentReason } from "@/features/unifi/reasons";
import { filterEdgeDeviceWrites } from "@/features/unifi/writes";
import { deepEqual } from "@/lib/merge";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { DeviceArt, deviceKind } from "../../console/art";
import { CopyValue } from "../../console/copy";
import { hasDraft } from "../../console/drafts";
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
  SettingInput,
  State,
  Toggle,
  type Dependency,
  type FactRow,
} from "../../console/primitives";
import { CREATE_ID, fmt, lowerLabel, pages, type Go, type LinkProps, type SelectTab } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import type { TimeSpan } from "../../console/time-span";
import { corePortDefaults } from "./defaults";
import { LiveEdgeActivity, LiveEdgePerformance } from "./edge-telemetry";
import { NestedCreateDialog } from "./nested-create";
import { cleanupOwnershipKind, encodeNetworkKey } from "./network-model";
import { useLiveSession } from "./provider";
import { shouldSelectLiveRow } from "./helpers";
import { ReadErrorNote } from "./read-note";
import { LiveReferences, secretDisplayName } from "./references";
import {
  decodeUnifiDeviceId,
  findUnifiDevice,
  unifiDeviceKey,
  unifiDeviceRowId,
} from "./unifi-identity";
import {
  GATEWAY_OWN_TRAFFIC_NOTE,
  GATEWAY_OWN_TRAFFIC_SCOPE,
  UnifiProfileAssignmentSection,
  UnifiRenameSection,
  UnifiWriteHistorySection,
} from "./unifi-writes";
import { mapWriteError } from "./write-feedback";

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isNotFoundError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 404;
}

function resolvedKeyOf(view: unknown): string | null {
  if (!isPlainObject(view)) return null;
  if (isPlainObject(view.effective) && typeof view.effective.key === "string" && view.effective.key) {
    return view.effective.key;
  }
  if (isPlainObject(view.stored) && typeof view.stored.key === "string" && view.stored.key) {
    return view.stored.key;
  }
  return null;
}

class KeyReplacementRequired extends Error {
  readonly currentKey: string;
  constructor(currentKey: string) {
    super("Confirm replacing the gateway key fingerprint before saving.");
    this.currentKey = currentKey;
  }
}

export function guardDisplay(guard: GuardStatus | null | undefined): {
  label: string;
  tone: string;
  attention: boolean;
} {
  if (!guard) return { label: "Unknown", tone: "gray", attention: false };
  switch (guard.state) {
    case "ok":
      return {
        label: guard.mode === "monitor" ? "Monitoring" : "Enforcing",
        tone: "green",
        attention: false,
      };
    case "repaired":
      return { label: "Repaired", tone: "amber", attention: false };
    case "failed":
      return { label: "Failed", tone: "red", attention: true };
    case "not_installed":
      return { label: "Not installed", tone: "amber", attention: true };
    default:
      return { label: "Unknown", tone: "gray", attention: false };
  }
}

function connectionBadgeTone(tone: string): string {
  if (tone === "ok") return "green";
  if (tone === "critical") return "red";
  return "amber";
}

function CoreEnrolmentSection({
  title = "Connect to Core",
  awaitingFirstReport = false,
}: Readonly<{ title?: string; awaitingFirstReport?: boolean }>) {
  const { identity } = useLiveSession();
  const settingsQuery = useSettings();
  if (!identity) return null;
  const edgePort = settingsQuery.data?.settings.edge_api?.port ?? corePortDefaults.edge_api;
  return (
    <Section title={title} action={<ServerCog size={14} aria-hidden />}>
      {awaitingFirstReport && (
        <p>
          This gateway has not reported to Core yet. Point <code>picket-edge</code> at the enrolment address below and
          verify Core’s fingerprint; these setup details hide after the gateway’s first report.
        </p>
      )}
      {identity.services.edge_api ? (
        <div className="subscription">
          <small>Core enrolment address</small>
          <CopyValue label="Copy Core enrolment address" value={identity.services.edge_api} />
        </div>
      ) : (
        <p>
          Edges require Core's literal IP address on port <code>{edgePort}</code> (for example{" "}
          <code>https://&lt;core-ip&gt;:{edgePort}</code>). Configure <code>web.addresses</code> or open the console by
          IP address to show a copyable address.
        </p>
      )}
      <div className="subscription">
        <small>Core fingerprint</small>
        <CopyValue label="Copy Core fingerprint" value={identity.fingerprint} />
      </div>
    </Section>
  );
}

function PendingKeysBanner({
  pending,
  onOpenNew,
}: Readonly<{
  pending: PendingEdge[];
  onOpenNew: () => void;
}>) {
  if (pending.length === 0) return null;
  return (
    <div className="log-gap">
      <Note
        severity="warning"
        title={`${fmt(pending.length)} pending gateway ${pending.length === 1 ? "key" : "keys"} awaiting approval`}
        action={
          <button type="button" className="text-link" onClick={onOpenNew}>
            Review keys
          </button>
        }
      >
        <p>Unregistered keys expire automatically 72 hours after their last sighting.</p>
      </Note>
    </div>
  );
}

export function findGatewayDevice(
  devices: readonly UnifiDeviceView[] | undefined,
  edgeId: string,
  gatewayId: string | null | undefined,
): UnifiDeviceView | undefined {
  if (!gatewayId || !devices) return undefined;
  return devices.find((d) => d.edge === edgeId && d.id === gatewayId);
}

export function isPrimaryGatewayDevice(device: UnifiDeviceView, edges: readonly EdgeView[]): boolean {
  const edge = edges.find((e) => e.id === device.edge);
  if (!edge) return false;
  return edge.gateway_id ? edge.gateway_id === device.id : Boolean(device.is_gateway);
}

export function LiveUnifiPage({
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
  const edgesQuery = useEdges();
  const pendingQuery = usePendingEdges(30_000);
  const devicesQuery = useUnifiDevices();

  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const pending = pendingQuery.data ?? [];
  const allDevices = useMemo(() => devicesQuery.data ?? [], [devicesQuery.data]);
  const nonGatewayDevices = useMemo(
    () => allDevices.filter((d) => !isPrimaryGatewayDevice(d, edges)),
    [allDevices, edges],
  );
  const edgeNames = useMemo(
    () => new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""])),
    [edges],
  );

  const needle = search.trim().toLowerCase();
  const visibleEdges = useMemo(
    () =>
      edges.filter((e) => {
        if (!needle) return true;
        const g = guardDisplay(e.status?.guard).label;
        const conn = connectionWords(e.status?.online, e.status?.last_seen).word;
        const gw = e.id ? findGatewayDevice(allDevices, e.id, e.gateway_id) : undefined;
        return [
          e.name,
          e.id,
          e.gateway_id,
          g,
          conn,
          e.status?.edge_version,
          gw?.name,
          gw?.mac,
          gw?.model,
          gw?.type,
          ...(gw?.ips ?? []),
        ]
          .filter((v): v is string => typeof v === "string")
          .some((v) => v.toLowerCase().includes(needle));
      }),
    [edges, allDevices, needle],
  );
  const visibleDevices = useMemo(
    () =>
      nonGatewayDevices.filter((d) => {
        if (!needle) return true;
        const label = d.name || d.model || d.mac || d.id || "";
        return [
          d.name,
          d.id,
          d.model,
          d.type,
          deviceKind({ name: label, model: d.model, is_gateway: Boolean(d.is_gateway) }),
          d.mac,
          d.edge,
          edgeNames.get(d.edge),
          ...(d.ips ?? []),
        ]
          .filter((v): v is string => typeof v === "string")
          .some((v) => v.toLowerCase().includes(needle));
      }),
    [nonGatewayDevices, edgeNames, needle],
  );

  const gatewayNoun = visibleEdges.length === 1 ? "gateway" : "gateways";
  const deviceNoun = visibleDevices.length === 1 ? "device" : "devices";
  const deviceSummary = visibleDevices.length > 0 ? ` and ${fmt(visibleDevices.length)} UniFi ${deviceNoun}` : "";
  const listLoading =
    edgesQuery.isPending || (devicesQuery.isPending && visibleEdges.length === 0);
  const canConfirmEmpty =
    !edgesQuery.isPending &&
    !devicesQuery.isPending &&
    !edgesQuery.error &&
    !devicesQuery.error &&
    visibleEdges.length === 0 &&
    visibleDevices.length === 0;
  const noSearchMatches =
    !listLoading &&
    visibleEdges.length === 0 &&
    visibleDevices.length === 0 &&
    (edges.length > 0 || nonGatewayDevices.length > 0);

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.unifi)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <button type="button" className="action primary" onClick={() => go("unifi", CREATE_ID)}>
          <Plus size={15} /> New gateway
        </button>
      </div>

      {pendingQuery.error && (
        <div className="log-gap">
          <ReadErrorNote
            title={
              pendingQuery.data !== undefined
                ? "Showing last loaded pending gateway keys"
                : "Could not load pending gateway keys"
            }
            prefix={pendingQuery.data !== undefined ? "Could not refresh pending gateway keys: " : ""}
            error={pendingQuery.error}
            retrying={pendingQuery.isFetching}
            onRetry={() => void pendingQuery.refetch()}
          />
        </div>
      )}

      <PendingKeysBanner pending={pending} onOpenNew={() => go("unifi", CREATE_ID)} />

      {edgesQuery.error && (
        <div className="log-gap">
          <ReadErrorNote
            severity={edgesQuery.data !== undefined ? "warning" : "critical"}
            title={edgesQuery.data !== undefined ? "Showing last loaded gateways" : "Could not load gateways"}
            prefix={edgesQuery.data !== undefined ? "Could not refresh gateways: " : ""}
            error={edgesQuery.error}
            retrying={edgesQuery.isFetching}
            onRetry={() => void edgesQuery.refetch()}
          />
        </div>
      )}

      {devicesQuery.error && (
        <div className="log-gap">
          <ReadErrorNote
            title={
              devicesQuery.data !== undefined
                ? "Showing last loaded UniFi devices"
                : "Could not load UniFi devices"
            }
            prefix={devicesQuery.data !== undefined ? "Could not refresh UniFi devices: " : ""}
            error={devicesQuery.error}
            retrying={devicesQuery.isFetching}
            onRetry={() => void devicesQuery.refetch()}
          />
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="UniFi Devices" className="grid unifi">
          <thead>
            <tr>
              <th>Device</th>
              <th className="col-secondary">Type</th>
              <th className="col-status">Status</th>
              <th className="col-secondary">Guard</th>
              <th className="col-time">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {visibleEdges.map((e) => {
              const id = e.id ?? "";
              const conn = connectionWords(e.status?.online, e.status?.last_seen);
              const guard = guardDisplay(e.status?.guard);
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
                      <Router size={16} />
                      <span>{escapeControl(e.name || id)}</span>
                    </a>
                  </td>
                  <td className="col-secondary">Gateway</td>
                  <td>
                    <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
                  </td>
                  <td className="col-secondary">
                    <State tone={guard.tone} attention={guard.attention}>
                      {guard.label}
                    </State>
                  </td>
                  <td>{relativeTime(e.status?.last_seen, undefined, { inline: true })}</td>
                </tr>
              );
            })}
            {visibleDevices.map((d) => {
              const devKey = unifiDeviceKey(d);
              const rowId = unifiDeviceRowId(d);
              const label = escapeControl(d.name || d.model || d.mac || devKey);
              return (
                <tr
                  key={rowId}
                  aria-selected={selectedId === rowId || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(rowId);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(rowId)}>
                      <DeviceArt device={{ name: label, model: d.model, is_gateway: Boolean(d.is_gateway) }} size={20} />
                      <span>{label}</span>
                    </a>
                  </td>
                  <td className="col-secondary">{escapeControl(deviceKind({ name: label, model: d.model, is_gateway: Boolean(d.is_gateway) }))}</td>
                  <td>
                    <State tone={d.connected ? "green" : "gray"}>
                      {d.connected ? "Online" : "Offline"}
                    </State>
                  </td>
                  <td className="col-secondary">—</td>
                  <td>{relativeTime(d.last_seen, undefined, { inline: true })}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {listLoading && <p className="log-empty">Loading UniFi devices…</p>}
        {canConfirmEmpty && (
          <p className="log-empty">
            {edges.length === 0 && nonGatewayDevices.length === 0
              ? "No gateways or UniFi devices registered."
              : "No matching gateways or UniFi devices."}
          </p>
        )}
        {!canConfirmEmpty && noSearchMatches && (
          <p className="log-empty">No matching gateways or UniFi devices.</p>
        )}
      </div>
      <footer className="live-pager">
        <output>
          Showing {fmt(visibleEdges.length)} {gatewayNoun}
          {deviceSummary}
        </output>
      </footer>
    </>
  );
}

function PendingKeyRow({
  item,
  onApproved,
  onDismissed,
  onExpired,
}: Readonly<{
  item: PendingEdge;
  onApproved: (id?: string) => void;
  onDismissed: () => void;
  onExpired: (fingerprint: string, detail: string) => void;
}>) {
  const approve = useApprovePendingEdge();
  const dismiss = useDismissPendingEdge();
  const [name, setName] = useState(item.claimed_name || "");
  const [err, setErr] = useState("");
  const busyRef = useRef(false);
  const busy = approve.isPending || dismiss.isPending;

  async function handleApprove() {
    if (busyRef.current) return;
    setErr("");
    const trimmed = name.trim();
    if (!trimmed) {
      setErr("Enter a gateway name before approving.");
      return;
    }
    if (!item.key_path) {
      setErr("Pending key path is missing; reload pending keys before approving.");
      return;
    }
    busyRef.current = true;
    try {
      const outcome = await approve.mutateAsync({ fp: item.key_path, name: trimmed });
      onApproved(outcome.id);
    } catch (e) {
      const message = mapWriteError(e).message;
      if (isNotFoundError(e)) {
        onExpired(item.key, message);
      } else {
        setErr(message);
      }
    } finally {
      busyRef.current = false;
    }
  }

  async function handleDismiss() {
    if (busyRef.current) return;
    setErr("");
    if (!item.key_path) {
      setErr("Pending key path is missing; reload pending keys before dismissing.");
      return;
    }
    busyRef.current = true;
    try {
      await dismiss.mutateAsync(item.key_path);
      onDismissed();
    } catch (e) {
      const message = mapWriteError(e).message;
      if (isNotFoundError(e)) {
        onExpired(item.key, message);
      } else {
        setErr(message);
      }
    } finally {
      busyRef.current = false;
    }
  }

  return (
    <div className="live-card">
      <FactList
        rows={[
          { label: "Fingerprint", value: <code>{escapeControl(item.key)}</code> },
          { label: "Address", value: escapeControl(item.addr ?? "—") },
          { label: "First seen", value: timestamp(item.first_seen) },
          { label: "Last seen", value: relativeTime(item.last_seen) },
        ]}
      />
      <label className="field">
        Gateway name
        <SettingInput
          aria-label={`Name for ${item.key}`}
          value={name}
          placeholder="e.g. Home gateway"
          onChange={(e) => {
            setErr("");
            setName(e.target.value);
          }}
        />
      </label>
      {err && (
        <p className="field-error" role="alert">
          {err}
        </p>
      )}
      <div className="live-banner-actions">
        <button type="button" className="action primary" disabled={busy} onClick={() => void handleApprove()}>
          Approve gateway
        </button>
        <button type="button" className="action secondary" disabled={busy} onClick={() => void handleDismiss()}>
          Dismiss
        </button>
      </div>
    </div>
  );
}

function NewEdgeInspector({ go, dismiss }: Readonly<{ go: Go; dismiss: () => void }>) {
  const { notify } = useLiveSession();
  const pendingQuery = usePendingEdges(15_000);
  const register = useRegisterEdge();
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const [ackWaitMs, setAckWaitMs] = useState("20");
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [expiredNotice, setExpiredNotice] = useState<string | null>(null);

  async function handleCreate() {
    setFieldErrors({});
    const trimmedName = name.trim();
    const trimmedKey = key.trim();
    const errs: Record<string, string> = {};
    if (!trimmedName) errs.name = "Enter a gateway name.";
    if (!KEY_RE.test(trimmedKey)) {
      errs.key = "Enter a SHA256 key fingerprint as printed by picket-edge key.";
    }
    const parsedAck = Number(ackWaitMs.trim());
    if (!Number.isInteger(parsedAck) || parsedAck < 0) {
      errs["firewall.ack_wait_ms"] = "Enter a whole number of milliseconds.";
    }
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error("Fix the highlighted fields before registering the gateway.");
    }
    try {
      const body: EdgeDef = {
        name: trimmedName,
        key: trimmedKey,
        firewall: { ack_wait_ms: parsedAck },
      };
      const created = await register.mutateAsync(body);
      notify("Gateway registered");
      if (created.id) go("unifi", created.id);
      else go("unifi");
    } catch (e) {
      const fb = mapWriteError(e);
      if (Object.keys(fb.fields).length > 0) setFieldErrors(fb.fields);
      throw new Error(fb.message, { cause: e });
    }
  }

  const pending = pendingQuery.data ?? [];
  const showPendingSection =
    pendingQuery.isPending || Boolean(pendingQuery.error) || pending.length > 0 || Boolean(expiredNotice);

  return (
    <>
      <div className="panel-head">
        <strong>New gateway</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <div className="tab-body">
          <CoreEnrolmentSection title="Connect gateways to Core" />
          {showPendingSection && (
            <Section title="Pending keys">
              {expiredNotice && (
                <div role="alert">
                  <Note
                    severity="warning"
                    title="Pending key no longer available"
                    action={
                      <button type="button" className="text-link" onClick={() => setExpiredNotice(null)}>
                        Dismiss
                      </button>
                    }
                  >
                    <p>{expiredNotice}</p>
                  </Note>
                </div>
              )}
              {pendingQuery.error && (
                <ReadErrorNote
                  title={
                    pendingQuery.data !== undefined
                      ? "Showing last loaded pending gateway keys"
                      : "Could not load pending gateway keys"
                  }
                  prefix={pendingQuery.data !== undefined ? "Could not refresh pending gateway keys: " : ""}
                  error={pendingQuery.error}
                  retrying={pendingQuery.isFetching}
                  onRetry={() => void pendingQuery.refetch()}
                />
              )}
              {pendingQuery.isPending && (
                <p>Checking for pending gateway keys…</p>
              )}
              {pending.length > 0 && (
                <>
                  <p>
                    Verify each key fingerprint against <code>picket-edge key</code> on the gateway before approving.
                  </p>
                  {pending.map((item) => (
                    <PendingKeyRow
                      key={item.key_path || item.key}
                      item={item}
                      onApproved={(id) => {
                        setExpiredNotice(null);
                        notify("Gateway approved");
                        if (id) go("unifi", id);
                        else go("unifi");
                      }}
                      onDismissed={() => {
                        setExpiredNotice(null);
                        notify("Pending key dismissed");
                      }}
                      onExpired={(fp, detail) =>
                        setExpiredNotice(
                          `Key ${escapeControl(fp)} expired or was already handled before this action completed (${detail}).`,
                        )
                      }
                    />
                  ))}
                </>
              )}
            </Section>
          )}

          <Section title="Register by fingerprint">
            <p>Check the fingerprint against <code>picket-edge key</code> on the gateway.</p>
            <InlineEdit
              dirty={Boolean(name || key || ackWaitMs !== "20")}
              cancel={() => {
                setName("");
                setKey("");
                setAckWaitMs("20");
                setFieldErrors({});
                dismiss();
              }}
              apply={handleCreate}
              submit="Register gateway"
            >
              <label className="field">
                Name
                <SettingInput
                  aria-label="Gateway name"
                  value={name}
                  placeholder="Home gateway"
                  onChange={(e) => setName(e.target.value)}
                />
                {fieldErrors.name && <span className="field-error">{fieldErrors.name}</span>}
              </label>
              <label className="field">
                Key fingerprint
                <SettingInput
                  aria-label="Key fingerprint"
                  value={key}
                  placeholder="SHA256:…"
                  onChange={(e) => setKey(e.target.value)}
                />
                {fieldErrors.key && <span className="field-error">{fieldErrors.key}</span>}
              </label>
              <label className="field">
                Firewall acknowledgement wait (ms)
                <SettingInput
                  aria-label="Firewall acknowledgement wait (ms)"
                  type="number"
                  min={0}
                  value={ackWaitMs}
                  onChange={(e) => setAckWaitMs(e.target.value)}
                />
                {fieldErrors["firewall.ack_wait_ms"] && (
                  <span className="field-error">{fieldErrors["firewall.ack_wait_ms"]}</span>
                )}
              </label>
            </InlineEdit>
          </Section>
        </div>
      </div>
    </>
  );
}

function guardDetailRows(guard: GuardStatus): FactRow[] {
  const rows: FactRow[] = [];
  if (guard.mode) rows.push({ label: "Mode", value: escapeControl(guard.mode) });
  if (guard.version) rows.push({ label: "Version", value: escapeControl(guard.version) });
  if (guard.checked_at) rows.push({ label: "Last self-test", value: relativeTime(guard.checked_at) });
  if (guard.repair_count != null) rows.push({ label: "Repairs", value: fmt(guard.repair_count) });
  if (guard.last_repair_at) rows.push({ label: "Last repair", value: relativeTime(guard.last_repair_at) });
  if (guard.summary) rows.push({ label: "Summary", value: escapeControl(guard.summary) });
  return rows;
}

function GuardOverviewSection({
  edgeId,
  online,
  guard,
  go,
}: Readonly<{
  edgeId: string;
  online: boolean;
  guard: GuardStatus | null | undefined;
  go: Go;
}>) {
  const alertsQuery = useOpenAlerts();
  const guardAlert = alertsQuery.data?.find(
    (a) => a.edge === edgeId && a.kind === "guard_missing" && a.state === "open",
  );
  const badge = guardDisplay(guard);

  if (guard?.state === "not_installed") {
    return (
      <Note
        severity="warning"
        title="Picket Guard · Not installed"
        action={
          guardAlert ? (
            <a className="text-link" {...go.link("alerts", String(guardAlert.id))}>
              Open alert <ArrowUpRight size={14} />
            </a>
          ) : undefined
        }
      >
        <p>Picket Guard installation was confirmed absent on this gateway.</p>
      </Note>
    );
  }

  const hasDetails = guard != null && (guard.state === "ok" || guard.state === "repaired" || guard.state === "failed");
  const rows = hasDetails ? guardDetailRows(guard) : [];
  const failures = hasDetails ? (guard.failures ?? []) : [];
  const repairedIssues = hasDetails ? (guard.repaired_issues ?? []) : [];

  return (
    <Section
      title="Picket Guard"
      action={
        <State tone={badge.tone} attention={badge.attention}>
          {badge.label}
        </State>
      }
    >
      {hasDetails ? (
        <>
          <FactList rows={rows} />
          {failures.length > 0 && (
            <Note severity="warning" title="Guard self-test failures">
              <ul>
                {failures.map((f, i) => (
                  <li key={`${i}:${f}`}>{escapeControl(f)}</li>
                ))}
              </ul>
            </Note>
          )}
          {repairedIssues.length > 0 && <p>Repaired: {repairedIssues.map(escapeControl).join(", ")}</p>}
        </>
      ) : (
        <p>
          {online
            ? "Guard installation could not be confirmed from the last report."
            : "Guard status cannot be verified while offline."}
        </p>
      )}
    </Section>
  );
}

function DnsEndpointsSection({ endpoints }: Readonly<{ endpoints: DnsEndpoint[] | undefined }>) {
  if (!endpoints || endpoints.length === 0) return null;
  return (
    <Section title="DNS endpoints">
      <FactList
        rows={endpoints.map((ep) => ({
          label: `${ep.proto.toUpperCase()} · ${escapeControl(ep.id)}`,
          value: (
            <span>
              <State tone={ep.bound ? "green" : "amber"}>{ep.bound ? "Bound" : "Unbound"}</State>{" "}
              <code>
                {escapeControl((ep.addresses && ep.addresses.length > 0 ? ep.addresses.join(", ") : ep.bind) || "—")}
              </code>
            </span>
          ),
        }))}
      />
    </Section>
  );
}

function EdgeControllerSummarySection({
  unifiStatus,
  controller,
  controllersQuery,
  unifiStatusQuery,
}: Readonly<{
  unifiStatus: UnifiEdgeStatus | undefined;
  controller: ControllerView | undefined;
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
}>) {
  const ctlLoading = controllersQuery.isPending;
  const statusLoading = unifiStatusQuery.isPending;
  const ctlError = controllersQuery.error;
  const statusError = unifiStatusQuery.error;
  if (!controller && !unifiStatus?.controller) {
    if (ctlLoading || statusLoading) {
      return (
        <Section title="UniFi controller">
          <p>Loading UniFi controller status…</p>
        </Section>
      );
    }
    if (ctlError || statusError) {
      return (
        <Section title="UniFi controller">
          {ctlError && (
            <ReadErrorNote
              title="Could not load UniFi controller configuration"
              error={ctlError}
              retrying={controllersQuery.isFetching}
              onRetry={() => void controllersQuery.refetch()}
            />
          )}
          {statusError && (
            <ReadErrorNote
              title="Could not load UniFi controller status"
              error={statusError}
              retrying={unifiStatusQuery.isFetching}
              onRetry={() => void unifiStatusQuery.refetch()}
            />
          )}
        </Section>
      );
    }
    return (
      <Section title="UniFi controller">
        <p>No UniFi controller configured. Configure one in Settings to sync networks and devices.</p>
      </Section>
    );
  }
  const rows: FactRow[] = [];
  if (controller?.url) rows.push({ label: "Console URL", value: <code>{escapeControl(controller.url)}</code> });
  if (unifiStatus?.site.name) rows.push({ label: "Site", value: escapeControl(unifiStatus.site.name) });
  if (unifiStatus?.state) rows.push({ label: "State", value: escapeControl(unifiStatus.state) });
  if (unifiStatus?.last_complete_read?.observed_at) {
    rows.push({ label: "Last complete read", value: relativeTime(unifiStatus.last_complete_read.observed_at) });
  }
  if (unifiStatus?.lease_expires_at) {
    rows.push({
      label: "Assignment lease",
      value: (
        <>
          {timestamp(unifiStatus.lease_expires_at)} ({relativeTime(unifiStatus.lease_expires_at)})
        </>
      ),
    });
  }
  return (
    <Section title="UniFi controller">
      {ctlError && (
        <ReadErrorNote
          title="Showing last loaded UniFi controller configuration"
          prefix="Could not refresh UniFi controller configuration: "
          error={ctlError}
          retrying={controllersQuery.isFetching}
          onRetry={() => void controllersQuery.refetch()}
        />
      )}
      {statusError && (
        <ReadErrorNote
          title={
            unifiStatusQuery.data !== undefined
              ? "Showing last loaded UniFi controller status"
              : "Could not load UniFi controller status"
          }
          prefix={unifiStatusQuery.data !== undefined ? "Could not refresh UniFi controller status: " : ""}
          error={statusError}
          retrying={unifiStatusQuery.isFetching}
          onRetry={() => void unifiStatusQuery.refetch()}
        />
      )}
      <FactList rows={rows} />
      {unifiStatus?.last_read?.error && (
        <Note severity="warning" title="Latest controller read error">
          <p>
            {escapeControl(unifiStatus.last_read.error.code ?? "error")}:{" "}
            {escapeControl(unifiStatus.last_read.error.detail ?? "")}
          </p>
        </Note>
      )}
    </Section>
  );
}

function buildEdgeStoredBody(
  baseStored: Record<string, unknown>,
  edgeId: string,
  fields: { name: string; key: string; autoUpdate: boolean; ackWaitMs: number },
  initial: { autoUpdate: boolean; ackWaitMs: number },
): EdgeDef {
  const out: Record<string, unknown> = {
    ...baseStored,
    id: edgeId,
    name: fields.name,
    key: fields.key,
  };
  if (fields.autoUpdate !== initial.autoUpdate || Object.hasOwn(baseStored, "auto_update")) {
    out.auto_update = fields.autoUpdate;
  }
  const existingFw = isPlainObject(baseStored.firewall) ? { ...baseStored.firewall } : {};
  if (fields.ackWaitMs !== initial.ackWaitMs || Object.hasOwn(existingFw, "ack_wait_ms")) {
    out.firewall = { ...existingFw, ack_wait_ms: fields.ackWaitMs };
  }
  return out;
}

interface EdgeDraft {
  baseRevision: string | null;
  baseStored: Record<string, unknown>;
  baseAutoUpdate: boolean;
  baseAckWaitMs: number;
  name: string;
  key: string;
  autoUpdate: boolean;
  ackWaitMs: string;
}

interface KeyReplaceConfirmState {
  forceOverwrite: boolean;
  oldKey: string;
  newKey: string;
  gatewayLabel: string;
}

function EdgeSettingsForm({
  edge,
  resolved,
  staleError,
  retryingResolved,
  onReloadResolved,
  onSaved,
}: Readonly<{
  edge: EdgeView;
  resolved: ResolvedView;
  staleError?: unknown;
  retryingResolved?: boolean;
  onReloadResolved: () => Promise<void>;
  onSaved: () => void;
}>) {
  const edgeId = edge.id ?? "";
  const loadedStored = useMemo(() => (isPlainObject(resolved.stored) ? resolved.stored : {}), [resolved.stored]);
  const loadedRevision = resolved.revision ?? null;
  const effective = useMemo<EdgeView>(
    () => (isPlainObject(resolved.effective) ? resolved.effective : edge),
    [resolved.effective, edge],
  );
  const initName = effective.name || "";
  const initKey = effective.key || "";
  const initAutoUpdate = effective.auto_update ?? true;
  const initAckWaitMs = effective.firewall?.ack_wait_ms ?? 20;

  const [draft, setDraft] = useState<EdgeDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string | null>(null);
  const [conflictLatestKey, setConflictLatestKey] = useState<string | null>(null);
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [keyConfirm, setKeyConfirm] = useState<KeyReplaceConfirmState | null>(null);
  const savingRef = useRef(false);

  function patchDraft(patch: Partial<Omit<EdgeDraft, "baseRevision" | "baseStored" | "baseAutoUpdate" | "baseAckWaitMs">>) {
    setSaveError("");
    setDraft((prev) => {
      const base: EdgeDraft = prev ?? {
        baseRevision: loadedRevision,
        baseStored: loadedStored,
        baseAutoUpdate: initAutoUpdate,
        baseAckWaitMs: initAckWaitMs,
        name: initName,
        key: initKey,
        autoUpdate: initAutoUpdate,
        ackWaitMs: String(initAckWaitMs),
      };
      return { ...base, ...patch };
    });
  }

  const name = draft?.name ?? initName;
  const key = draft?.key ?? initKey;
  const autoUpdate = draft?.autoUpdate ?? initAutoUpdate;
  const ackWaitMs = draft?.ackWaitMs ?? String(initAckWaitMs);

  const saveMutation = useEdgeMutation(
    ({
      fields,
      baseRevision,
      baseStored,
      baseAutoUpdate,
      baseAckWaitMs,
      forceOverwrite,
      confirmedFromKey,
    }: {
      fields: { name: string; key: string; autoUpdate: boolean; ackWaitMs: number };
      baseRevision: string | null;
      baseStored: Record<string, unknown>;
      baseAutoUpdate: boolean;
      baseAckWaitMs: number;
      forceOverwrite: boolean;
      confirmedFromKey: string | null;
    }) =>
      saveEdgeComposed(edgeId, async () => {
        const current = await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id: edgeId } } }));
        if (!isPlainObject(current.stored)) {
          throw new Error("Core could not read what this gateway sets here, so it was not changed.");
        }
        const currentRevision = current.revision ?? null;
        if (!forceOverwrite) {
          if (!currentRevision || currentRevision !== baseRevision || !deepEqual(current.stored, baseStored)) {
            throw new StaleEntity(current);
          }
        } else {
          const currentKey = resolvedKeyOf(current);
          if (
            currentKey &&
            normalizeEdgeKey(fields.key) !== normalizeEdgeKey(currentKey) &&
            (!confirmedFromKey || normalizeEdgeKey(confirmedFromKey) !== normalizeEdgeKey(currentKey))
          ) {
            throw new KeyReplacementRequired(currentKey);
          }
        }
        const body = buildEdgeStoredBody(current.stored, edgeId, fields, {
          autoUpdate: baseAutoUpdate,
          ackWaitMs: baseAckWaitMs,
        });
        return {
          body,
          revision: forceOverwrite ? (currentRevision ?? undefined) : (baseRevision ?? undefined),
        };
      }),
  );

  const dirty =
    draft !== null &&
    (name !== initName ||
      key !== initKey ||
      autoUpdate !== initAutoUpdate ||
      ackWaitMs !== String(initAckWaitMs));

  function resetDraft() {
    setDraft(null);
    setFieldErrors({});
    setConflict(null);
    setConflictLatestKey(null);
    setSaveError("");
    setKeyConfirm(null);
  }

  function validateEdgeFields():
    | { ok: true; fields: { name: string; key: string; autoUpdate: boolean; ackWaitMs: number } }
    | { ok: false; errs: Record<string, string> } {
    const trimmedName = name.trim();
    const trimmedKey = key.trim();
    const parsedAck = Number(ackWaitMs.trim());
    const errs: Record<string, string> = {};
    if (!trimmedName) errs.name = "Gateway name is required.";
    if (!KEY_RE.test(trimmedKey)) errs.key = "Enter a valid SHA256 fingerprint.";
    if (!Number.isInteger(parsedAck) || parsedAck < 0) {
      errs["firewall.ack_wait_ms"] = "Enter a whole number of milliseconds.";
    }
    if (Object.keys(errs).length > 0) return { ok: false, errs };
    return {
      ok: true,
      fields: { name: trimmedName, key: trimmedKey, autoUpdate, ackWaitMs: parsedAck },
    };
  }

  async function executeSave(forceOverwrite: boolean, confirmedFromKey: string | null) {
    if (savingRef.current || reloading) return;
    setFieldErrors({});
    setSaveError("");
    if (!forceOverwrite) setConflict(null);
    const validated = validateEdgeFields();
    if (!validated.ok) {
      setFieldErrors(validated.errs);
      setSaveError("Fix the highlighted fields before saving.");
      setKeyConfirm(null);
      return;
    }
    const baseRevision = draft?.baseRevision ?? loadedRevision;
    const baseStored = draft?.baseStored ?? loadedStored;
    const baseAutoUpdate = draft?.baseAutoUpdate ?? initAutoUpdate;
    const baseAckWaitMs = draft?.baseAckWaitMs ?? initAckWaitMs;
    if (!forceOverwrite && !baseRevision) {
      setSaveError("Gateway revision is unavailable; reload before saving.");
      setKeyConfirm(null);
      return;
    }
    savingRef.current = true;
    setSaving(true);
    try {
      await saveMutation.mutateAsync({
        fields: validated.fields,
        baseRevision,
        baseStored,
        baseAutoUpdate,
        baseAckWaitMs,
        forceOverwrite,
        confirmedFromKey,
      });
      setDraft(null);
      setConflict(null);
      setConflictLatestKey(null);
      setSaveError("");
      setKeyConfirm(null);
      onSaved();
    } catch (e) {
      if (e instanceof KeyReplacementRequired) {
        setConflictLatestKey(e.currentKey);
        setKeyConfirm({
          forceOverwrite,
          oldKey: e.currentKey,
          newKey: validated.fields.key,
          gatewayLabel: escapeControl(initName || edgeId),
        });
        return;
      }
      setKeyConfirm(null);
      if (e instanceof StaleEntity || (e instanceof ApiError && e.status === 409)) {
        const msg = errorMessage(e);
        if (e instanceof StaleEntity) {
          const latestKey = resolvedKeyOf(e.current);
          if (latestKey) setConflictLatestKey(latestKey);
        }
        setConflict(msg);
        setSaveError(msg);
        return;
      }
      const fb = mapWriteError(e);
      if (Object.keys(fb.fields).length > 0) setFieldErrors(fb.fields);
      setSaveError(fb.message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }

  async function requestSave(forceOverwrite: boolean) {
    if (savingRef.current || reloading) return;
    setFieldErrors({});
    setSaveError("");
    const validated = validateEdgeFields();
    if (!validated.ok) {
      setFieldErrors(validated.errs);
      setSaveError("Fix the highlighted fields before saving.");
      return;
    }
    const baselineKey = forceOverwrite ? (conflictLatestKey ?? initKey) : initKey;
    if (baselineKey && normalizeEdgeKey(validated.fields.key) !== normalizeEdgeKey(baselineKey)) {
      setKeyConfirm({
        forceOverwrite,
        oldKey: baselineKey,
        newKey: validated.fields.key,
        gatewayLabel: escapeControl(initName || edgeId),
      });
      return;
    }
    await executeSave(forceOverwrite, null);
  }

  async function handleReload() {
    if (savingRef.current || reloading) return;
    setReloading(true);
    setSaveError("");
    try {
      await onReloadResolved();
      resetDraft();
    } catch (e) {
      setSaveError(`Could not reload latest gateway settings: ${errorMessage(e)}`);
    } finally {
      setReloading(false);
    }
  }

  const busy = saving || reloading;

  return (
    <Section title="Gateway settings">
      {Boolean(staleError) && (
        <ReadErrorNote
          title="Showing last loaded gateway settings"
          prefix="Could not refresh gateway settings: "
          error={staleError}
          retrying={Boolean(retryingResolved)}
          onRetry={() => void onReloadResolved().catch(() => {})}
        />
      )}
      {conflict && (
        <Note severity="warning" title="Gateway changed elsewhere">
          <p>{conflict}</p>
          <div className="live-banner-actions">
            <button
              type="button"
              className="action secondary"
              disabled={busy}
              onClick={() => void handleReload()}
            >
              {reloading ? "Reloading…" : "Reload"}
            </button>
            <button
              type="button"
              className="action primary"
              disabled={busy}
              onClick={() => void requestSave(true)}
            >
              Save mine over it
            </button>
          </div>
        </Note>
      )}
      <InlineEdit
        dirty={dirty}
        submitDisabled={busy}
        error={saveError}
        cancel={resetDraft}
        apply={() => requestSave(false)}
        submit="Apply Changes"
      >
        <label className="field">
          Name
          <SettingInput aria-label="Gateway name" value={name} onChange={(e) => patchDraft({ name: e.target.value })} />
          {fieldErrors.name && <span className="field-error">{fieldErrors.name}</span>}
        </label>
        <label className="field">
          Key fingerprint
          <SettingInput aria-label="Key fingerprint" value={key} onChange={(e) => patchDraft({ key: e.target.value })} />
          {fieldErrors.key && <span className="field-error">{fieldErrors.key}</span>}
        </label>
        <Toggle
          label="Install Picket edge updates automatically"
          value={autoUpdate}
          onChange={(v) => patchDraft({ autoUpdate: v })}
        />
        <label className="field">
          Firewall acknowledgement wait (ms)
          <SettingInput
            aria-label="Firewall acknowledgement wait (ms)"
            type="number"
            min={0}
            value={ackWaitMs}
            onChange={(e) => patchDraft({ ackWaitMs: e.target.value })}
          />
          {fieldErrors["firewall.ack_wait_ms"] && (
            <span className="field-error">{fieldErrors["firewall.ack_wait_ms"]}</span>
          )}
        </label>
      </InlineEdit>
      <Dialog.Root
        open={keyConfirm !== null}
        onOpenChange={(open) => {
          if (!open && !saving) setKeyConfirm(null);
        }}
      >
        <Dialog.Portal>
          <Dialog.Backdrop className="scrim" />
          <Dialog.Popup className="popup editor">
            <div className="editor-head">
              <Dialog.Title>Replace gateway key fingerprint?</Dialog.Title>
              <Dialog.Close className="icon" aria-label="Close dialog" disabled={saving}>
                <X />
              </Dialog.Close>
            </div>
            {keyConfirm && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  void executeSave(keyConfirm.forceOverwrite, keyConfirm.oldKey);
                }}
              >
                <p>
                  Core will immediately stop accepting reports from the previous key and disconnect any active session
                  using it. Only a gateway presenting the new key can connect and report.
                </p>
                <p>
                  Gateway identity, settings, UniFi configuration, and recorded query history stay intact.
                </p>
                <FactList
                  rows={[
                    { label: "Gateway", value: `${keyConfirm.gatewayLabel} (${escapeControl(edgeId)})` },
                    { label: "Current key fingerprint", value: <code>{escapeControl(keyConfirm.oldKey)}</code> },
                    { label: "Proposed key fingerprint", value: <code>{escapeControl(keyConfirm.newKey)}</code> },
                  ]}
                />
                <div className="editor-footer">
                  <Dialog.Close className="secondary action" disabled={saving}>
                    Cancel
                  </Dialog.Close>
                  <button type="submit" className="primary action destructive" disabled={saving}>
                    Replace key
                  </button>
                </div>
              </form>
            )}
          </Dialog.Popup>
        </Dialog.Portal>
      </Dialog.Root>
    </Section>
  );
}

interface ControllerDraft {
  baseRevision: string;
  url: string;
  secretName: string;
  trustStore: string;
  pinSha256: string;
  refreshS: string;
  maxAgeS: string;
}

const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

function validateControllerFields(
  url: string,
  secretName: string,
  trustStore: string,
  pinSha256: string,
  refresh: number,
  maxAge: number,
): Record<string, string> {
  const errs: Record<string, string> = {};
  if (!url.trim()) errs.url = "Enter the UniFi console HTTPS URL.";
  if (!secretName.trim()) errs.api_key_secret = "Select or create the stored API key secret.";
  const pin = pinSha256.trim();
  if (pin && !SHA256_HEX_RE.test(pin)) {
    errs.pin_sha256 = "Enter a 64-character hexadecimal SHA-256 certificate fingerprint.";
  } else if (pin && trustStore.trim()) {
    errs.pin_sha256 = "Choose either a trust store or a pinned SHA-256 certificate, not both.";
  }
  if (!Number.isInteger(refresh) || refresh < 60 || refresh > 3600) {
    errs.refresh_s = "Refresh interval must be between 60 and 3600 seconds.";
  }
  if (!Number.isInteger(maxAge) || maxAge < 900 || maxAge > 604800 || maxAge < refresh * 2) {
    errs.max_age_s = "Assignment max age must be 900–604800 seconds and at least 2× refresh.";
  }
  return errs;
}

function ControllerSettingsForm({
  edgeId,
  controller,
  staleError,
  retryingControllers,
  onReloadControllers,
  onSaved,
}: Readonly<{
  edgeId: string;
  controller: ControllerView | undefined;
  staleError?: unknown;
  retryingControllers?: boolean;
  onReloadControllers: () => Promise<void>;
  onSaved: () => void;
}>) {
  const secretsQuery = useSecrets();
  const storesQuery = useEntities("trust-stores");
  const saveController = useSaveController();

  const savedUrl = controller?.url ?? "";
  const savedSecretName = controller?.api_key_secret ?? "";
  const savedTrustStore = controller?.trust_store ?? "";
  const savedPinSha256 = controller?.pin_sha256 ?? "";
  const savedRefreshS = String(controller?.refresh_s ?? 300);
  const savedMaxAgeS = String(controller?.max_age_s ?? 86400);
  const currentRevision = controller ? `${controller.generation}@${controller.updated_at}` : "new";

  const [draft, setDraft] = useState<ControllerDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string | null>(null);
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const savingRef = useRef(false);

  function patchDraft(patch: Partial<Omit<ControllerDraft, "baseRevision">>) {
    setSaveError("");
    setDraft((prev) => {
      const base: ControllerDraft = prev ?? {
        baseRevision: currentRevision,
        url: savedUrl,
        secretName: savedSecretName,
        trustStore: savedTrustStore,
        pinSha256: savedPinSha256,
        refreshS: savedRefreshS,
        maxAgeS: savedMaxAgeS,
      };
      return { ...base, ...patch };
    });
  }

  const url = draft?.url ?? savedUrl;
  const secretName = draft?.secretName ?? savedSecretName;
  const trustStore = draft?.trustStore ?? savedTrustStore;
  const pinSha256 = draft?.pinSha256 ?? savedPinSha256;
  const refreshS = draft?.refreshS ?? savedRefreshS;
  const maxAgeS = draft?.maxAgeS ?? savedMaxAgeS;

  const dirty =
    draft !== null &&
    (url !== savedUrl ||
      secretName !== savedSecretName ||
      trustStore !== savedTrustStore ||
      pinSha256 !== savedPinSha256 ||
      refreshS !== savedRefreshS ||
      maxAgeS !== savedMaxAgeS);

  function resetDraft() {
    setDraft(null);
    setFieldErrors({});
    setConflict(null);
    setSaveError("");
  }

  async function handleSave(forceOverwrite = false) {
    if (savingRef.current || reloading) return;
    setFieldErrors({});
    setSaveError("");
    if (!forceOverwrite) setConflict(null);
    const refresh = Number(refreshS.trim());
    const maxAge = Number(maxAgeS.trim());
    const errs = validateControllerFields(url, secretName, trustStore, pinSha256, refresh, maxAge);
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      setSaveError("Fix the highlighted controller fields.");
      return;
    }
    const body: ControllerBody = {
      url: url.trim(),
      api_key_secret: secretName.trim(),
      trust_store: trustStore.trim() || null,
      pin_sha256: pinSha256.trim().toLowerCase() || null,
      refresh_s: refresh,
      max_age_s: maxAge,
    };
    const baseRevision = draft?.baseRevision ?? currentRevision;
    savingRef.current = true;
    setSaving(true);
    try {
      let revision: string | undefined = baseRevision;
      if (forceOverwrite) {
        const latestList = await unwrap(client.GET("/api/ui/v1/unifi/controllers"));
        const latest = latestList.find((c) => c.edge === edgeId);
        const latestRevision = latest ? `${latest.generation}@${latest.updated_at}` : "new";
        revision = latestRevision !== baseRevision ? latestRevision : undefined;
      }
      await saveController.mutateAsync({ edge: edgeId, body, revision });
      resetDraft();
      onSaved();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        const msg = errorMessage(e);
        setConflict(msg);
        setSaveError(msg);
        return;
      }
      const fb = mapWriteError(e);
      if (Object.keys(fb.fields).length > 0) setFieldErrors(fb.fields);
      setSaveError(fb.message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }

  async function handleReload() {
    if (savingRef.current || reloading) return;
    setReloading(true);
    setSaveError("");
    try {
      await onReloadControllers();
      resetDraft();
    } catch (e) {
      setSaveError(`Could not reload latest controller settings: ${errorMessage(e)}`);
    } finally {
      setReloading(false);
    }
  }

  const secretOptions = (secretsQuery.data ?? []).map((s) => ({
    value: s.name,
    label: escapeControl(secretDisplayName(s)),
  }));
  const choiceSecretOptions =
    secretName && !secretOptions.some((o) => o.value === secretName)
      ? [{ value: secretName, label: escapeControl(secretName) }, ...secretOptions]
      : [{ value: "", label: "Select secret…" }, ...secretOptions];
  const loadedStoreOptions = (storesQuery.data ?? []).map((s) => ({
    value: s.id,
    label: escapeControl(s.name || s.id),
  }));
  const storeOptions = [
    { value: "", label: "Public roots / leaf pin" },
    ...(trustStore && !loadedStoreOptions.some((o) => o.value === trustStore)
      ? [{ value: trustStore, label: escapeControl(trustStore) }]
      : []),
    ...loadedStoreOptions,
  ];
  const busy = saving || reloading;

  return (
    <Section title="UniFi controller">
      <p>
        Controller credentials stay in Secrets; enter only the secret reference, origin URL and certificate trust fields
        here. Single-site controllers only.
      </p>
      {Boolean(staleError) && (
        <ReadErrorNote
          title="Showing last loaded UniFi controller settings"
          prefix="Could not refresh UniFi controller settings: "
          error={staleError}
          retrying={Boolean(retryingControllers)}
          onRetry={() => void onReloadControllers().catch(() => {})}
        />
      )}
      {conflict && (
        <Note severity="warning" title="Controller changed elsewhere">
          <p>{conflict}</p>
          <div className="live-banner-actions">
            <button
              type="button"
              className="action secondary"
              disabled={busy}
              onClick={() => void handleReload()}
            >
              {reloading ? "Reloading…" : "Reload"}
            </button>
            <button
              type="button"
              className="action primary"
              disabled={busy}
              onClick={() => void handleSave(true)}
            >
              Save mine over it
            </button>
          </div>
        </Note>
      )}
      <InlineEdit
        dirty={dirty}
        submitDisabled={busy}
        error={saveError}
        cancel={resetDraft}
        apply={() => handleSave(false)}
        submit="Save controller"
      >
        <label className="field">
          Console URL
          <SettingInput
            aria-label="Console URL"
            value={url}
            placeholder="https://192.168.1.1"
            onChange={(e) => patchDraft({ url: e.target.value })}
          />
          {fieldErrors.url && <span className="field-error">{fieldErrors.url}</span>}
        </label>
        <div className="field">
          <span>API key secret name</span>
          <Choice
            label="API key secret name"
            value={secretName}
            options={choiceSecretOptions}
            create={{ page: "secrets", open: setNestedReq }}
            onChange={(v) => patchDraft({ secretName: v })}
          />
          {secretsQuery.error && (
            <ReadErrorNote
              title="Could not load secrets"
              error={secretsQuery.error}
              retrying={secretsQuery.isFetching}
              onRetry={() => void secretsQuery.refetch()}
            />
          )}
          {fieldErrors.api_key_secret && <span className="field-error">{fieldErrors.api_key_secret}</span>}
        </div>
        <div className="field">
          <span>Trust store</span>
          <Choice
            label="Trust store"
            value={trustStore}
            options={storeOptions}
            create={{ page: "stores", open: setNestedReq }}
            onChange={(v) => patchDraft({ trustStore: v })}
          />
          {storesQuery.error && (
            <ReadErrorNote
              title="Could not load trust stores"
              error={storesQuery.error}
              retrying={storesQuery.isFetching}
              onRetry={() => void storesQuery.refetch()}
            />
          )}
        </div>
        <label className="field">
          Certificate SHA-256 pin
          <SettingInput
            aria-label="Certificate SHA-256 pin"
            value={pinSha256}
            placeholder="64 lowercase hex digits (optional)"
            onChange={(e) => patchDraft({ pinSha256: e.target.value })}
          />
          {fieldErrors.pin_sha256 && <span className="field-error">{fieldErrors.pin_sha256}</span>}
        </label>
        <label className="field">
          Refresh interval (seconds, 60–3600)
          <SettingInput
            aria-label="Refresh interval (seconds)"
            type="number"
            min={60}
            max={3600}
            value={refreshS}
            onChange={(e) => patchDraft({ refreshS: e.target.value })}
          />
          {fieldErrors.refresh_s && <span className="field-error">{fieldErrors.refresh_s}</span>}
        </label>
        <label className="field">
          Assignment max age (seconds, 900–604800)
          <SettingInput
            aria-label="Assignment max age (seconds)"
            type="number"
            min={900}
            max={604800}
            value={maxAgeS}
            onChange={(e) => patchDraft({ maxAgeS: e.target.value })}
          />
          {fieldErrors.max_age_s && <span className="field-error">{fieldErrors.max_age_s}</span>}
        </label>
      </InlineEdit>
      <NestedCreateDialog request={nestedReq} onClose={() => setNestedReq(null)} />
    </Section>
  );
}

interface NatCleanupEntry {
  networkId: string;
  network: string;
  family: string;
  state: "cleanup_pending";
  marker?: string | null;
  ruleKey: string;
  ruleDescription?: string | null;
  error?: { code?: string; detail?: string } | null;
  dismissible: boolean;
}

function NatCleanupRow({
  edgeId,
  item,
  go,
  onDismiss,
}: Readonly<{
  edgeId: string;
  item: NatCleanupEntry;
  go: Go;
  onDismiss: (marker: string) => Promise<void>;
}>) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const ownership = cleanupOwnershipKind(item);
  const manualCleanup = ownership === "manual_dismissible" || ownership === "manual_unmarked" || item.dismissible;
  const marker = item.marker && item.marker.length > 0 ? item.marker : undefined;
  const canDismiss = ownership === "manual_dismissible" || (Boolean(marker) && item.dismissible);
  const networkLabel = escapeControl(item.network);
  const detailText = item.error?.detail ? escapeControl(item.error.detail) : null;

  return (
    <div className="live-card">
      <div className="row">
        <span>
          {item.networkId ? (
            <a className="text-link" {...go.link("networks", encodeNetworkKey(edgeId, item.networkId))}>
              {networkLabel}
            </a>
          ) : (
            networkLabel
          )}{" "}
          ({item.family})
        </span>
        <State tone="amber">{manualCleanup ? "Manual cleanup" : "Removing automatically"}</State>
      </div>
      {manualCleanup ? (
        <p>{detailText ?? "Picket cannot verify or remove this rule automatically on the current controller."}</p>
      ) : (
        <p>
          Picket still owns this rule and will remove it automatically.
          {detailText ? ` ${detailText}` : ""}
        </p>
      )}
      {marker && (canDismiss || dialogOpen) && (
        <Action
          label="Dismiss cleanup record"
          title="Dismiss NAT cleanup record?"
          submit="Dismiss record"
          onOpenChange={setDialogOpen}
          apply={() => onDismiss(marker)}
        >
          <p>
            Remove the {item.family} DNS redirect rule for <strong>{networkLabel}</strong> in UniFi if it is still
            present.
          </p>
          <p>Dismissing clears Core’s cleanup record; it does not modify rules on the UniFi controller.</p>
          {item.ruleDescription && (
            <p>
              Rule: <code>{escapeControl(item.ruleDescription)}</code>
            </p>
          )}
        </Action>
      )}
    </div>
  );
}

function EdgeDeleteRow({
  edgeId,
  edgeOnline,
  policiesQuery,
  unifiStatusQuery,
  controllersQuery,
  go,
}: Readonly<{
  edgeId: string;
  edgeOnline: boolean | undefined;
  policiesQuery: UseQueryResult<PolicyRow[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
  controllersQuery: UseQueryResult<ControllerView[]>;
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const deleteEdge = useDeleteEdge();
  const dismissCleanup = useDismissNatCleanup();

  const policiesKnown = policiesQuery.data !== undefined;
  const policiesStale = Boolean(policiesQuery.error && policiesKnown);
  const policiesSummary = useMemo(
    () => (policiesKnown ? summarizeEdgePoliciesForDelete(policiesQuery.data) : null),
    [policiesKnown, policiesQuery.data],
  );
  const natCleanupRows: NatCleanupEntry[] = useMemo(
    () =>
      (policiesQuery.data ?? []).flatMap((p) =>
        p.nat
          .filter((n) => n.state === "cleanup_pending")
          .map((n) => ({
            networkId: p.network,
            network: p.name || p.network,
            family: (n.family ?? "ipv4").toUpperCase(),
            state: "cleanup_pending" as const,
            marker: n.marker,
            ruleKey: n.key ?? "",
            ruleDescription: n.rule_description,
            error: n.error,
            dismissible: isNatCleanupDismissible(p, n),
          })),
      ),
    [policiesQuery.data],
  );
  const unifiStatusKnown = unifiStatusQuery.data !== undefined;
  const unifiStatusStale = Boolean(unifiStatusQuery.error && unifiStatusKnown);
  const unifiStatus = unifiStatusQuery.data?.edges.find((e) => e.edge === edgeId);
  const controllerKnown = controllersQuery.data !== undefined;
  const controller = controllersQuery.data?.find((c) => c.edge === edgeId);
  const leaseDeadline = unifiStatus?.lease_expires_at ?? null;

  const cleanupEntries = policiesSummary?.cleanupEntries ?? [];
  const incompleteNat = policiesSummary?.incompleteNat ?? [];
  const redirected = policiesSummary?.redirected ?? [];

  let redirectsValue: ReactNode;
  if (policiesQuery.isPending && !policiesKnown) {
    redirectsValue = "Loading redirect status…";
  } else if (policiesQuery.error && !policiesKnown) {
    redirectsValue = "Unknown (could not load network policies)";
  } else if (redirected.length > 0) {
    const items = redirected
      .map((r) => `${escapeControl(r.label)} (${escapeControl(r.familySummary)})`)
      .join("; ");
    redirectsValue = policiesStale ? `${items} (stale — last loaded)` : items;
  } else {
    redirectsValue = policiesStale ? "None in last loaded read (refresh failed)" : "None";
  }

  let cleanupValue: ReactNode;
  if (policiesQuery.isPending && !policiesKnown) {
    cleanupValue = "Loading cleanup status…";
  } else if (policiesQuery.error && !policiesKnown) {
    cleanupValue = "Unknown (could not load cleanup status)";
  } else if (cleanupEntries.length > 0 || incompleteNat.length > 0) {
    const parts: string[] = [];
    for (const c of cleanupEntries) {
      const detail = c.code ? ` · ${escapeControl(c.code)}` : "";
      parts.push(`${escapeControl(c.networkLabel)} (${c.family} cleanup pending${detail})`);
    }
    for (const n of incompleteNat) {
      parts.push(`${escapeControl(n.networkLabel)} (${n.family} ${escapeControl(n.state)})`);
    }
    const summaryText = parts.join("; ");
    cleanupValue = policiesStale ? `${summaryText} (stale — last loaded)` : summaryText;
  } else {
    cleanupValue = policiesStale ? "No pending NAT cleanup in last loaded read (refresh failed)" : "No pending NAT cleanup";
  }

  let leaseValue: ReactNode;
  if (unifiStatusQuery.isPending && !unifiStatusKnown) {
    leaseValue = "Loading lease status…";
  } else if (unifiStatusQuery.error && !unifiStatusKnown) {
    leaseValue = "Unknown (could not load UniFi status)";
  } else if (leaseDeadline) {
    leaseValue = (
      <>
        {timestamp(leaseDeadline)} ({relativeTime(leaseDeadline)})
        {unifiStatusStale ? " · stale — last loaded" : ""}
      </>
    );
  } else if (unifiStatus?.state === "expired") {
    leaseValue = unifiStatusStale
      ? "Expired in last loaded read (refresh failed)"
      : "Expired (gateway refuses DNS)";
  } else if (!unifiStatus && !controllerKnown) {
    leaseValue = controllersQuery.error
      ? "Unknown (could not load UniFi controller)"
      : "Loading controller status…";
  } else if (!unifiStatus && controller) {
    leaseValue = unifiStatusStale
      ? "Unknown (refresh failed)"
      : "No active lease (awaiting complete controller read)";
  } else {
    leaseValue = unifiStatusStale ? "No active lease in last loaded read (refresh failed)" : "No active lease";
  }

  const hasUncertainDeleteStatus =
    policiesQuery.isPending ||
    Boolean(policiesQuery.error) ||
    unifiStatusQuery.isPending ||
    Boolean(unifiStatusQuery.error) ||
    controllersQuery.isPending ||
    Boolean(controllersQuery.error);

  async function handleDismissCleanup(marker: string) {
    try {
      await dismissCleanup.mutateAsync(marker);
      notify("NAT cleanup record dismissed");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.code === "still_owned") {
        throw new Error(
          "Picket now owns this rule again under the current controller and will remove it automatically.",
          { cause: e },
        );
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <>
      {policiesQuery.error && !policiesKnown && (
        <Section title="Pending NAT cleanup">
          <ReadErrorNote
            title="Could not load network policies and cleanup status"
            error={policiesQuery.error}
            retrying={policiesQuery.isFetching}
            onRetry={() => void policiesQuery.refetch()}
          />
        </Section>
      )}
      {natCleanupRows.length > 0 && (
        <Section title="Pending NAT cleanup">
          {policiesStale && (
            <ReadErrorNote
              title="Showing last loaded cleanup records"
              prefix="Could not refresh cleanup status: "
              error={policiesQuery.error}
              retrying={policiesQuery.isFetching}
              onRetry={() => void policiesQuery.refetch()}
            />
          )}
          {natCleanupRows.map((item) => (
            <NatCleanupRow
              key={`${item.networkId}:${item.family}:${item.marker ?? item.ruleKey}`}
              edgeId={edgeId}
              item={item}
              go={go}
              onDismiss={handleDismissCleanup}
            />
          ))}
        </Section>
      )}
      <div className="delete-row">
        <Action
          danger
          deletesRecord
          label="Delete gateway"
          title="Delete this gateway?"
          submit="Delete gateway"
          apply={async () => {
            if (hasDraft()) {
              throw new Error("Apply or cancel your unsaved changes before deleting this gateway.");
            }
            try {
              await deleteEdge.mutateAsync(edgeId);
              go("unifi");
              notify("Gateway deleted");
            } catch (e) {
              throw new Error(mapWriteError(e).message, { cause: e });
            }
          }}
        >
          <p>Core will forget the gateway and its controller inventory. Recorded queries remain in the log.</p>
          {hasUncertainDeleteStatus && (
            <Note severity="warning" title="Redirect, cleanup, or lease status could not be verified">
              <p>
                Some gateway policy or controller status reads are still loading, stale, or unavailable. Retry before
                deleting if you need to confirm there are no active redirects, pending NAT cleanups, or active leases.
              </p>
              <div className="live-banner-actions">
                <button
                  type="button"
                  className="action secondary"
                  onClick={() => {
                    void policiesQuery.refetch();
                    void unifiStatusQuery.refetch();
                    void controllersQuery.refetch();
                  }}
                >
                  Retry status reads
                </button>
              </div>
            </Note>
          )}
          <FactList
            rows={[
              { label: "Active DNS redirects", value: redirectsValue },
              { label: "Cleanup and NAT status", value: cleanupValue },
              { label: "Assignment lease deadline", value: leaseValue },
            ]}
          />
          {redirected.length > 0 && (
            <p>
              Remove or unmanage redirects before removing the gateway. A running gateway refuses DNS once its
              assignment lease expires.
            </p>
          )}
          {edgeOnline === false && (
            <p>
              This gateway is currently offline. Deleting it removes it from Core immediately without waiting for a new
              heartbeat; any UniFi NAT rules stay on the controller until cleaned up or dismissed.
            </p>
          )}
        </Action>
      </div>
    </>
  );
}

function EdgeActivationFailureSection({ failure, go }: Readonly<{ failure: ActivationFailure; go: Go }>) {
  const rows: FactRow[] = [];
  if (failure.component) rows.push({ label: "Component", value: escapeControl(failure.component) });
  if (failure.id) rows.push({ label: "Resource", value: escapeControl(failure.id) });
  if (failure.stage) rows.push({ label: "Stage", value: escapeControl(failure.stage) });
  if (failure.part) rows.push({ label: "Part", value: escapeControl(failure.part) });
  if (failure.head) rows.push({ label: "Version", value: escapeControl(failure.head.slice(0, 16)) });
  if (failure.attempts != null) rows.push({ label: "Attempts", value: fmt(failure.attempts) });
  if (failure.retry_at) rows.push({ label: "Next retry", value: timestamp(failure.retry_at) });

  return (
    <Section title="Activation failure">
      {failure.reason && <p>{escapeControl(failure.reason)}</p>}
      <FactList rows={rows} />
      {failure.component === "bundle" && failure.id && (
        <LinkRow
          go={go}
          page="bundles"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Bundle"
          icon={<Layers size={16} />}
        />
      )}
      {failure.component === "verdict_set" && failure.id && (
        <LinkRow
          go={go}
          page="lookups"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Lookup provider"
          icon={<Radar size={16} />}
        />
      )}
    </Section>
  );
}

function externalHealthTone(status: string | undefined): string {
  if (status === "ok") return "green";
  if (status === "repaired" || status === "stale") return "amber";
  return "red";
}

function apGuardTone(state: string | undefined): string {
  if (state === "deployed") return "green";
  return "red";
}

function ExternalHealthSection({ status }: Readonly<{ status: EdgeStatusView }>) {
  const entries = Array.isArray(status.external_health) ? status.external_health : [];
  if (entries.length === 0) return null;
  return (
    <Section title="Guard health">
      <FactList
        rows={entries.map((entry): FactRow => {
          const name = entry.name ? escapeControl(entry.name) : "unknown";
          const statusWord = entry.status ? escapeControl(entry.status) : "unknown";
          const version = entry.version ? ` v${escapeControl(entry.version)}` : "";
          const summary = entry.summary ? ` — ${escapeControl(entry.summary)}` : "";
          return {
            label: name,
            value: (
              <>
                <State tone={externalHealthTone(entry.status)}>{statusWord}</State>
                {version}
                {summary}
              </>
            ),
          };
        })}
      />
    </Section>
  );
}

function ApGuardRolloutSection({ status }: Readonly<{ status: EdgeStatusView }>) {
  const apGuards = Object.entries(typeof status.ap_guard === "object" ? status.ap_guard : {}).toSorted(([a], [b]) =>
    a.localeCompare(b),
  );
  if (apGuards.length === 0) return null;
  return (
    <Section title="AP guard rollout">
      <FactList
        rows={apGuards.map(([mac, result]): FactRow => {
          const stateWord = result.state ? escapeControl(result.state) : "unknown";
          const version = result.version ? ` v${escapeControl(result.version)}` : "";
          const error = result.error ? ` — ${escapeControl(result.error)}` : "";
          return {
            label: escapeControl(mac),
            value: (
              <>
                <State tone={apGuardTone(result.state)}>{stateWord}</State>
                {version}
                {error}
              </>
            ),
          };
        })}
      />
    </Section>
  );
}

function EdgeRefusedAllowsSection({ edgeId, go }: Readonly<{ edgeId: string; go: Go }>) {
  const openAlertsQuery = useOpenAlerts();
  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const grantsQuery = useQuery({
    queryKey: qk.allowGrants({ edge: edgeId, state: "refused" }),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/allow-grants", {
          params: { query: { edge: edgeId, state: "refused", limit: 50 } },
          signal,
        }),
      ),
    retry: false,
  });

  const hasData = grantsQuery.data !== undefined;
  const stale = Boolean(grantsQuery.error && hasData);
  const refused: AllowGrant[] = (grantsQuery.data?.items ?? []).filter(
    (g) => g.edge === edgeId && g.state === "refused",
  );
  const partial = Boolean(grantsQuery.data?.next_cursor);

  if (grantsQuery.error && !hasData) {
    return (
      <Section title="Refused temporary allows">
        <ReadErrorNote
          title="Could not load refused temporary allows"
          error={grantsQuery.error}
          retrying={grantsQuery.isFetching}
          onRetry={() => void grantsQuery.refetch()}
        />
      </Section>
    );
  }

  if (grantsQuery.isPending && !hasData) {
    return (
      <Section title="Refused temporary allows">
        <p>Loading refused temporary allows…</p>
      </Section>
    );
  }

  if (!stale && refused.length === 0) return null;

  const countSuffix = partial ? "+" : "";
  const sectionTitle =
    refused.length > 0
      ? `Refused temporary allows (${fmt(refused.length)}${countSuffix})`
      : "Refused temporary allows";

  return (
    <Section title={sectionTitle}>
      {stale && (
        <ReadErrorNote
          title="Showing last loaded refused temporary allows"
          prefix="Could not refresh refused temporary allows: "
          error={grantsQuery.error}
          retrying={grantsQuery.isFetching}
          onRetry={() => void grantsQuery.refetch()}
        />
      )}
      {stale && refused.length === 0 && (
        <p>No refused temporary allows were listed in the last loaded results.</p>
      )}
      {refused.map((g) => {
        const displayTarget = displayText(g.target, flagged);
        return (
          <div key={g.id}>
            <FactList
              rows={[
                { label: "Request", value: escapeControl(g.id) },
                { label: "Target", value: displayTarget },
                { label: "Device", value: escapeControl(g.device || g.source_addr) },
                ...(g.device_id ? [{ label: "Controller device ID", value: escapeControl(g.device_id) }] : []),
                ...(g.refusal ? [{ label: "Refusal", value: escapeControl(g.refusal) }] : []),
                { label: "Reported", value: g.reported_at ? timestamp(g.reported_at) : timestamp(g.requested_at) },
              ]}
            />
            {g.alert_id != null && (
              <LinkRow
                go={go}
                page="alerts"
                id={String(g.alert_id)}
                label={`Refusal alert #${g.alert_id}`}
                meta="Alert"
                icon={<AlertTriangle size={16} />}
              />
            )}
            <LinkRow
              go={go}
              page="queries"
              id={g.record}
              label={`Blocked query · ${displayTarget}`}
              meta="Query record"
              icon={<Globe size={16} />}
            />
          </div>
        );
      })}
    </Section>
  );
}

function DeviceProtectionSection({
  device,
  profiles,
  isGateway = false,
}: Readonly<{
  device: UnifiDeviceView;
  profiles: readonly ProfileDef[];
  isGateway?: boolean;
}>) {
  const eff = device.effective.find((e) => e.edge === device.edge) ?? device.effective[0];
  let ordinaryLabel = "Unassigned";
  if (eff?.ordinary.profile) {
    const profile = profiles.find((p) => p.id === eff.ordinary.profile);
    ordinaryLabel = escapeControl(profile?.name || eff.ordinary.profile);
  } else if (eff?.ordinary.refusal) {
    ordinaryLabel = assignmentReason(eff.ordinary.refusal);
  }
  const namedProfiles = eff?.named.profiles ?? [];
  const rows: FactRow[] = [
    { label: "Default profile", value: ordinaryLabel },
    {
      label: "Named DoH / DoT profiles",
      value: namedProfiles.length > 0 ? namedProfiles.map(escapeControl).join(", ") : "None",
    },
    ...(isGateway ? [{ label: "Scope", value: GATEWAY_OWN_TRAFFIC_SCOPE }] : []),
  ];

  return (
    <Section title="Effective protection">
      <FactList rows={rows} />
      {isGateway && <p>{GATEWAY_OWN_TRAFFIC_NOTE}</p>}
    </Section>
  );
}

function EdgeOverviewBody({
  edgeId,
  online,
  edgeOnline,
  hasReported,
  status,
  unifiStatus,
  controller,
  controllersQuery,
  unifiStatusQuery,
  gatewayDevice,
  gatewayWrites,
  allEdgeWrites,
  profiles,
  go,
}: Readonly<{
  edgeId: string;
  online: boolean;
  edgeOnline: boolean | undefined;
  hasReported: boolean;
  status: EdgeStatusView;
  unifiStatus: UnifiEdgeStatus | undefined;
  controller: ControllerView | undefined;
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
  gatewayDevice: UnifiDeviceView | undefined;
  gatewayWrites: readonly WriteView[];
  allEdgeWrites: readonly WriteView[];
  profiles: readonly ProfileDef[];
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const flushCache = useFlushEdgeCache();
  const updateRelease = useUpdateEdgeRelease();
  const [actionError, setActionError] = useState("");
  const rel = releaseOf(status);
  const nextWords = releaseNextWords(rel);
  const conditions = conditionsOf(status.conditions);
  let offeredReleaseLabel = "—";
  if (rel.offered) {
    offeredReleaseLabel = escapeControl(rel.offered);
    if (nextWords) offeredReleaseLabel += ` (${nextWords})`;
  }

  return (
    <>
      {actionError && (
        <Note severity="warning" title="Action failed">
          <p>{actionError}</p>
        </Note>
      )}

      <Section
        title="Status"
        action={
          <a className="text-link" {...go.link("diagnostics", online ? edgeId : "core", online ? "" : edgeId)}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        <FactList
          rows={[
            { label: "Gateway ID", value: escapeControl(edgeId) },
            { label: "Running release", value: rel.running ? escapeControl(rel.running) : "—" },
            {
              label: "Offered release",
              value: offeredReleaseLabel,
            },
            { label: "Config", value: status.config ? escapeControl(status.config.slice(0, 16)) : "—" },
            { label: "Activation", value: status.activation?.state ? escapeControl(status.activation.state) : "—" },
          ]}
        />
      </Section>

      {status.activation?.failure && (
        <EdgeActivationFailureSection failure={status.activation.failure} go={go} />
      )}

      <GuardOverviewSection edgeId={edgeId} online={online} guard={status.guard} go={go} />
      <ExternalHealthSection status={status} />
      <ApGuardRolloutSection status={status} />
      <DnsEndpointsSection endpoints={status.dns_endpoints} />
      {!hasReported && <CoreEnrolmentSection awaitingFirstReport />}
      <EdgeControllerSummarySection
        unifiStatus={unifiStatus}
        controller={controller}
        controllersQuery={controllersQuery}
        unifiStatusQuery={unifiStatusQuery}
      />
      {gatewayDevice && <DeviceProtectionSection device={gatewayDevice} profiles={profiles} isGateway />}
      <UnifiWriteHistorySection
        writes={gatewayWrites}
        allWrites={allEdgeWrites}
        edgeUnifi={unifiStatus}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />
      <LiveReferences kind="edge" id={edgeId} go={go} />

      {conditions.length > 0 && (
        <Section title="Open conditions">
          {conditions.map((c) => {
            const words = conditionWords(c);
            return (
              <Note key={`${c.kind}:${c.key ?? ""}`} severity="warning" title={escapeControl(words.title)}>
                <p>{escapeControl(words.effect)}</p>
              </Note>
            );
          })}
        </Section>
      )}

      <EdgeRefusedAllowsSection edgeId={edgeId} go={go} />

      <Section title="Diagnostics">
        <LinkRow
          go={go}
          page="diagnostics"
          id={online ? edgeId : "core"}
          search={online ? "" : edgeId}
          label={online ? "Open gateway logs" : "Search Core logs for this gateway"}
          meta="Diagnostics"
          icon={<ScrollText size={16} />}
        />
      </Section>

      <QuickActions>
        {online && (
          <button
            type="button"
            className="action secondary"
            disabled={flushCache.isPending}
            onClick={() => {
              setActionError("");
              void flushCache
                .mutateAsync(edgeId)
                .then(() => notify("DNS cache flush requested"))
                .catch((e: unknown) => setActionError(mapWriteError(e).message));
            }}
          >
            <RefreshCw size={14} /> Flush cache
          </button>
        )}
        {online && rel.next === "update" && (
          <button
            type="button"
            className="action primary"
            disabled={updateRelease.isPending}
            onClick={() => {
              setActionError("");
              void updateRelease
                .mutateAsync(edgeId)
                .then(() => notify("Gateway update requested"))
                .catch((e: unknown) => setActionError(mapWriteError(e).message));
            }}
          >
            <Download size={14} /> Install update
          </button>
        )}
      </QuickActions>
    </>
  );
}

function LiveEdgeInspector({
  edgeId,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  edgeId: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const edgesQuery = useEdges();
  const statusQuery = useEdgeStatus(edgeId);
  const resolvedQuery = useEdgeResolved(edgeId);
  const controllersQuery = useControllers();
  const unifiStatusQuery = useControllerStatus();
  const policiesQuery = useUnifiNetworkPolicies(edgeId);
  const devicesQuery = useUnifiDevices(edgeId);
  const profilesQuery = useEntities("profiles");
  const writesQuery = useUnifiWrites(edgeId);

  const edge = edgesQuery.data?.find((e) => e.id === edgeId);
  const status = statusQuery.data;
  const controller = controllersQuery.data?.find((c) => c.edge === edgeId);
  const unifiStatus = unifiStatusQuery.data?.edges.find((e) => e.edge === edgeId);
  const profiles = profilesQuery.data ?? [];
  const gatewayDevice = useMemo(
    () => findGatewayDevice(devicesQuery.data, edgeId, edge?.gateway_id),
    [devicesQuery.data, edgeId, edge?.gateway_id],
  );
  const allEdgeWrites = useMemo(
    () => (writesQuery.data ?? []).filter((w) => w.edge === edgeId),
    [writesQuery.data, edgeId],
  );
  const gatewayWrites = useMemo(
    () => filterEdgeDeviceWrites(allEdgeWrites, edgeId, gatewayDevice?.mac),
    [allEdgeWrites, edgeId, gatewayDevice?.mac],
  );
  const conn = connectionWords(status?.online ?? edge?.status?.online, status?.last_seen ?? edge?.status?.last_seen);
  const edgeOnline = status?.online ?? edge?.status?.online;
  const online = edgeOnline ?? false;
  const lastSeen = status?.last_seen ?? edge?.status?.last_seen ?? null;
  const hasReported = Boolean(lastSeen || online || status?.hello);
  const displayName = escapeControl(edge?.name || status?.name || edgeId);

  const confirmedMissing =
    isNotFoundError(statusQuery.error) ||
    isNotFoundError(resolvedQuery.error) ||
    (edgesQuery.isSuccess && !edge);

  if (confirmedMissing) {
    return (
      <>
        <div className="panel-head">
          <strong>Gateway not found</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Gateway not found">
              <p>
                Gateway <code>{escapeControl(edgeId)}</code> is not registered on Core. It may have been deleted in
                another session.
              </p>
              <div className="live-banner-actions">
                <a className="action secondary" {...go.link("unifi")}>
                  Back to UniFi Devices
                </a>
                <button
                  type="button"
                  className="action secondary"
                  onClick={() => {
                    void edgesQuery.refetch();
                    void statusQuery.refetch();
                    void resolvedQuery.refetch();
                  }}
                >
                  Retry
                </button>
              </div>
            </Note>
          </div>
        </div>
      </>
    );
  }

  async function reloadResolvedAndEdge() {
    const [resolvedResult] = await Promise.all([resolvedQuery.refetch(), edgesQuery.refetch()]);
    if (resolvedResult.error) throw resolvedResult.error;
  }

  async function reloadControllers() {
    const result = await controllersQuery.refetch();
    if (result.error) throw result.error;
  }

  const overview = (
    <>
      <Identity icon={<Router size={22} />} title={displayName}>
        <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
        {status?.last_seen && <> · {relativeTime(status.last_seen)}</>}
      </Identity>
      {edgesQuery.error && (
        <ReadErrorNote
          severity={edge ? "warning" : "critical"}
          title={edge ? "Showing last loaded gateway details" : "Could not load gateways"}
          prefix={edge ? "Could not refresh gateways: " : ""}
          error={edgesQuery.error}
          retrying={edgesQuery.isFetching}
          onRetry={() => void edgesQuery.refetch()}
        />
      )}
      {statusQuery.error && (
        <ReadErrorNote
          severity={status ? "warning" : "critical"}
          title={status ? "Showing last loaded gateway status" : "Could not load gateway status"}
          prefix={status ? "Could not refresh gateway status: " : ""}
          error={statusQuery.error}
          retrying={statusQuery.isFetching}
          onRetry={() => void statusQuery.refetch()}
        />
      )}
      {devicesQuery.error && (
        <ReadErrorNote
          title={
            devicesQuery.data !== undefined
              ? "Showing last loaded UniFi device inventory"
              : "Could not load UniFi device inventory"
          }
          prefix={devicesQuery.data !== undefined ? "Could not refresh UniFi devices: " : ""}
          error={devicesQuery.error}
          retrying={devicesQuery.isFetching}
          onRetry={() => void devicesQuery.refetch()}
        />
      )}
      {statusQuery.isPending && !status && <p>Loading gateway status…</p>}
      {status && (
        <EdgeOverviewBody
          edgeId={edgeId}
          online={online}
          edgeOnline={edgeOnline}
          hasReported={hasReported}
          status={status}
          unifiStatus={unifiStatus}
          controller={controller}
          controllersQuery={controllersQuery}
          unifiStatusQuery={unifiStatusQuery}
          gatewayDevice={gatewayDevice}
          gatewayWrites={gatewayWrites}
          allEdgeWrites={allEdgeWrites}
          profiles={profiles}
          go={go}
        />
      )}
    </>
  );

  let gatewaySettingsContent: ReactNode;
  if (!edge) {
    if (edgesQuery.isPending) {
      gatewaySettingsContent = <p data-settings-loading="true">Loading gateway settings…</p>;
    } else {
      gatewaySettingsContent = (
        <ReadErrorNote
          severity="critical"
          title="Could not load gateways"
          error={edgesQuery.error}
          retrying={edgesQuery.isFetching}
          onRetry={() => void edgesQuery.refetch()}
        />
      );
    }
  } else if (resolvedQuery.isPending) {
    gatewaySettingsContent = <p data-settings-loading="true">Loading gateway settings…</p>;
  } else if (resolvedQuery.error && resolvedQuery.data === undefined) {
    gatewaySettingsContent = (
      <ReadErrorNote
        severity="critical"
        title="Could not load gateway settings"
        error={resolvedQuery.error}
        retrying={resolvedQuery.isFetching}
        onRetry={() => void resolvedQuery.refetch()}
      />
    );
  } else {
    gatewaySettingsContent = (
      <EdgeSettingsForm
        key={`edge:${edgeId}`}
        edge={edge}
        resolved={resolvedQuery.data}
        staleError={resolvedQuery.error}
        retryingResolved={resolvedQuery.isFetching}
        onReloadResolved={reloadResolvedAndEdge}
        onSaved={() => notify("Gateway settings saved")}
      />
    );
  }

  let controllerSettingsContent: ReactNode = null;
  if (edge) {
    if (controllersQuery.isPending) {
      controllerSettingsContent = (
        <Section title="UniFi controller">
          <p data-settings-loading="true">Loading UniFi controller…</p>
        </Section>
      );
    } else if (controllersQuery.error && controllersQuery.data === undefined) {
      controllerSettingsContent = (
        <Section title="UniFi controller">
          <ReadErrorNote
            title="Could not load UniFi controller"
            error={controllersQuery.error}
            retrying={controllersQuery.isFetching}
            onRetry={() => void controllersQuery.refetch()}
          />
        </Section>
      );
    } else {
      controllerSettingsContent = (
        <ControllerSettingsForm
          key={`controller:${edgeId}`}
          edgeId={edgeId}
          controller={controller}
          staleError={controllersQuery.error}
          retryingControllers={controllersQuery.isFetching}
          onReloadControllers={reloadControllers}
          onSaved={() => notify("UniFi controller saved")}
        />
      );
    }
  }

  const gatewayScopeKey = gatewayDevice ? `${gatewayDevice.edge}:${gatewayDevice.mac ?? gatewayDevice.id ?? ""}` : "";
  const gatewayWritesLoading = unifiStatusQuery.isPending || writesQuery.isPending;
  const settings = (
    <div data-settings-loading={gatewayWritesLoading ? "true" : undefined}>
      {edge && edgesQuery.error && (
        <ReadErrorNote
          title="Showing last loaded gateway details"
          prefix="Could not refresh gateways: "
          error={edgesQuery.error}
          retrying={edgesQuery.isFetching}
          onRetry={() => void edgesQuery.refetch()}
        />
      )}
      {gatewaySettingsContent}
      {edge && devicesQuery.error && (
        <Section title="UniFi device settings">
          <ReadErrorNote
            title={
              devicesQuery.data !== undefined
                ? "Showing last loaded UniFi device inventory"
                : "Could not load UniFi device inventory"
            }
            prefix={devicesQuery.data !== undefined ? "Could not refresh UniFi devices: " : ""}
            error={devicesQuery.error}
            retrying={devicesQuery.isFetching}
            onRetry={() => void devicesQuery.refetch()}
          />
        </Section>
      )}
      {edge && gatewayDevice && (
        <>
          <UnifiProfileAssignmentSection
            key={`gw-profiles:${gatewayScopeKey}`}
            kind="device"
            isGateway
            edge={gatewayDevice.edge}
            generation={gatewayDevice.generation}
            mac={gatewayDevice.mac}
            savedProfiles={gatewayDevice.profiles}
            savedAllowed={gatewayDevice.allowed}
            profiles={profiles}
            writes={allEdgeWrites}
            edgeUnifi={unifiStatus}
            statusError={unifiStatusQuery.error}
            edgeOnline={edgeOnline}
          />
          <UnifiRenameSection
            key={`gw-rename:${gatewayScopeKey}`}
            kind="device"
            edge={gatewayDevice.edge}
            generation={gatewayDevice.generation}
            mac={gatewayDevice.mac}
            savedName={gatewayDevice.name ?? ""}
            writes={allEdgeWrites}
            edgeUnifi={unifiStatus}
            statusError={unifiStatusQuery.error}
            edgeOnline={edgeOnline}
          />
        </>
      )}
      {controllerSettingsContent}
      {edge && (
        <EdgeDeleteRow
          edgeId={edgeId}
          edgeOnline={edgeOnline}
          policiesQuery={policiesQuery}
          unifiStatusQuery={unifiStatusQuery}
          controllersQuery={controllersQuery}
          go={go}
        />
      )}
    </div>
  );

  return (
    <>
      <div className="panel-head">
        <strong>{displayName}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            {
              label: "Activity",
              content: (
                <LiveEdgeActivity
                  edgeId={edgeId}
                  edge={edge}
                  edgesLoading={edgesQuery.isPending}
                  edgesError={edgesQuery.error}
                  onRetryEdges={() => void edgesQuery.refetch()}
                  range={range}
                  onRangeChange={onRangeChange}
                  go={go}
                />
              ),
            },
            {
              label: "Performance",
              content: (
                <LiveEdgePerformance
                  edgeId={edgeId}
                  online={online}
                  lastSeen={lastSeen}
                  hasReported={hasReported}
                  range={range}
                  onRangeChange={onRangeChange}
                />
              ),
            },
            { label: "Settings", content: settings },
          ]}
        />
      </div>
    </>
  );
}

function LiveUnifiDeviceInspector({
  edgeId,
  deviceId,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  edgeId: string;
  deviceId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const devicesQuery = useUnifiDevices(edgeId);
  const edgesQuery = useEdges();
  const unifiStatusQuery = useControllerStatus();
  const profilesQuery = useEntities("profiles");
  const writesQuery = useUnifiWrites(edgeId);

  const device: UnifiDeviceView | undefined = findUnifiDevice(devicesQuery.data, edgeId, deviceId);
  const profiles: ProfileDef[] = profilesQuery.data ?? [];
  const edgeRecord = edgesQuery.data?.find((e) => e.id === edgeId);
  const edgeUnifi = unifiStatusQuery.data?.edges.find((e) => e.edge === edgeId);
  const edgeOnline = edgeRecord?.status?.online;
  const allEdgeWrites = useMemo(
    () => (writesQuery.data ?? []).filter((w) => w.edge === edgeId),
    [writesQuery.data, edgeId],
  );
  const deviceWrites = useMemo(
    () => filterEdgeDeviceWrites(allEdgeWrites, edgeId, device?.mac),
    [allEdgeWrites, edgeId, device?.mac],
  );

  const title = escapeControl(device?.name || device?.model || device?.mac || deviceId);

  if (devicesQuery.isPending) {
    return (
      <>
        <div className="panel-head">
          <strong>{title}</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <p data-settings-loading="true">Loading UniFi device…</p>
          </div>
        </div>
      </>
    );
  }

  if (!device && devicesQuery.error) {
    return (
      <>
        <div className="panel-head">
          <strong>Device unavailable</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <ReadErrorNote
              title="Could not load UniFi device"
              error={devicesQuery.error}
              retrying={devicesQuery.isFetching}
              onRetry={() => void devicesQuery.refetch()}
            />
          </div>
        </div>
      </>
    );
  }

  if (!device) {
    return (
      <>
        <div className="panel-head">
          <strong>Device not found</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="UniFi device not found">
              <p>This device is not present in the latest UniFi inventory.</p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  const isGateway = Boolean(edgeRecord?.gateway_id && device.id === edgeRecord.gateway_id);
  const overview = (
    <>
      <Identity
        icon={<DeviceArt device={{ name: title, model: device.model, is_gateway: Boolean(device.is_gateway) }} size={36} />}
        title={title}
      >
        <State tone={device.connected ? "green" : "gray"}>{device.connected ? "Online" : "Offline"}</State>
        {device.model && <> · {escapeControl(device.model)}</>}
      </Identity>
      {Boolean(devicesQuery.error) && (
        <ReadErrorNote
          title="Showing last loaded UniFi device details"
          prefix="Could not refresh UniFi devices: "
          error={devicesQuery.error}
          retrying={devicesQuery.isFetching}
          onRetry={() => void devicesQuery.refetch()}
        />
      )}
      <Section title="UniFi device details">
        <FactList
          rows={[
            { label: "MAC", value: <code>{escapeControl(device.mac ?? "—")}</code> },
            { label: "Addresses", value: (device.ips ?? []).length > 0 ? (device.ips ?? []).join(", ") : "—" },
            { label: "Adoption", value: escapeControl(device.adoption ?? "unknown") },
            { label: "Last seen", value: relativeTime(device.last_seen) },
          ]}
        />
      </Section>
      <DeviceProtectionSection device={device} profiles={profiles} isGateway={isGateway} />
      <UnifiWriteHistorySection
        writes={deviceWrites}
        allWrites={allEdgeWrites}
        edgeUnifi={edgeUnifi}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />
      <Section title="Gateway">
        <LinkRow
          go={go}
          page="unifi"
          id={device.edge}
          label={escapeControl(device.edge)}
          meta="Gateway"
          icon={<Router size={16} />}
        />
      </Section>
    </>
  );

  const deviceScopeKey = `${device.edge}:${device.mac ?? device.id ?? ""}`;
  const deviceSettingsLoading = edgesQuery.isPending || unifiStatusQuery.isPending || writesQuery.isPending;
  const settings = (
    <div data-settings-loading={deviceSettingsLoading ? "true" : undefined}>
      <UnifiProfileAssignmentSection
        key={`dev-profiles:${deviceScopeKey}`}
        kind="device"
        isGateway={isGateway}
        edge={device.edge}
        generation={device.generation}
        mac={device.mac}
        savedProfiles={device.profiles}
        savedAllowed={device.allowed}
        profiles={profiles}
        writes={allEdgeWrites}
        edgeUnifi={edgeUnifi}
        statusError={unifiStatusQuery.error}
        edgeOnline={edgeOnline}
      />
      <UnifiRenameSection
        key={`dev-rename:${deviceScopeKey}`}
        kind="device"
        edge={device.edge}
        generation={device.generation}
        mac={device.mac}
        savedName={device.name ?? ""}
        writes={allEdgeWrites}
        edgeUnifi={edgeUnifi}
        statusError={unifiStatusQuery.error}
        edgeOnline={edgeOnline}
      />
    </div>
  );

  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            { label: "Settings", content: settings },
          ]}
        />
      </div>
    </>
  );
}

export function LiveUnifiInspector({
  id,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  id: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
  go: Go;
  dismiss: () => void;
}>) {
  if (id === CREATE_ID) return <NewEdgeInspector go={go} dismiss={dismiss} />;
  const dev = decodeUnifiDeviceId(id);
  if (dev) {
    return (
      <LiveUnifiDeviceInspector
        edgeId={dev.edge}
        deviceId={dev.id}
        tab={tab}
        setTab={setTab}
        go={go}
        dismiss={dismiss}
      />
    );
  }
  return (
    <LiveEdgeInspector
      edgeId={id}
      tab={tab}
      setTab={setTab}
      range={range}
      onRangeChange={onRangeChange}
      go={go}
      dismiss={dismiss}
    />
  );
}

export { ShieldAlert, Trash2 } from "lucide-react";
