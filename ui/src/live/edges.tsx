import { useEffect, useMemo, useRef, useState, type ComponentProps, type ReactNode } from "react";
import type { UseQueryResult } from "@tanstack/react-query";
import { Dialog } from "@base-ui/react/dialog";
import {
  ChevronDown,
  MonitorSmartphone,
  Plus,
  Router,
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
  useEdgeDefaults,
  useEdgeMutation,
  useEdgeResolved,
  useEdges,
  useEdgeStatus,
  usePendingEdges,
  useRegisterEdge,
} from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useControllers,
  useControllerStatus,
  useDismissNatCleanup,
  useSaveController,
  useUnifiClients,
  useUnifiDevices,
  useUnifiNetworkPolicies,
  useUnifiWrites,
} from "@/api/queries/unifi";
import { session, type SessionMark } from "@/api/session";
import type {
  ControllerBody,
  ControllerView,
  DnsEndpoint,
  EdgeDef,
  EdgeStatusView,
  EdgeView,
  ExternalHealthEntry,
  GuardStatus,
  PendingEdge,
  PolicyRow,
  ProfileDef,
  ResolvedView,
  UnifiClientView,
  UnifiDeviceView,
  UnifiEdgeStatus,
  WriteView,
} from "@/api/types";
import {
  KEY_RE,
  connectionWords,
  deleteEdgePath,
  isControllerGenerationChange,
  isControllerTrustChange,
  isNatCleanupDismissible,
  normalizeEdgeKey,
  normalizeSha256Pin,
  profileDisplayName,
  readEdgePath,
  resolveControllerPin,
  summarizeAdoption,
  summarizeDeviceProtection,
  summarizeEdgePoliciesForDelete,
  type EdgePolicyDeleteSummary,
  unavailableCapabilities,
  validateEdgeIntField,
  verdictTotal,
} from "@/features/edges/facts";
import {
  GUARD_CHECK_NAME,
  formatMaxAge,
  guardDisplay,
  partitionExternalHealth,
  summarizeGatewayGuard,
  unixSecondsToIso,
  type ConsolidatedGuardSummary,
} from "@/features/edges/guard";
import { put } from "@/features/lists/inherit";
import { useReadAgainWhenSilent } from "@/features/network/freshness";
import { NEW_KEY, keyRefused } from "@/features/unifi/reasons";
import { filterEdgeDeviceWrites } from "@/features/unifi/writes";
import { wholeFailures } from "@/lib/guard-failures";
import { deepEqual, isPlainObject } from "@/lib/merge";
import { NEW_GATEWAY_NOTE, NO_CONTROLLER_NOTE } from "@/lib/terms";
import { holdsPrivateKey, PRIVATE_KEY_DISCARDED } from "@/lib/pem";
import { escapeControl } from "@/lib/text";
import { DeviceArt, deviceKind } from "../../console/art";
import { StateRow, StateRows } from "../../console/status-parts";
import { CopyValue } from "../../console/copy";
import { hasDraft } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import {
  Action,
  Choice,
  FactList,
  HeaderLink,
  Identity,
  InheritedField,
  InlineEdit,
  LinkRow,
  Note,
  Panels,
  Section,
  SavingFields,
  SettingInput,
  State,
  Toggle,
  type Dependency,
  type FactRow,
} from "../../console/primitives";
import {
  countLabel,
  CREATE_ID,
  diagEdgeRouteId,
  fmt,
  type Go,
  type LinkProps,
  type SelectTab,
} from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import type { TimeSpan } from "../../console/time-span";
import { Field } from "./field";
import { FieldError } from "./field-error";
import { checkRename, InspectorShell } from "./inspector-shell";
import { ListPage, ListRow } from "./list-page";
import { sortedList, stateValue, timeValue, type ListRoute, type SortableColumn } from "./sorting";
import { Loading, LoadingCards, loadingFacts, loadingPanels } from "./loading";
import { corePortDefaults } from "./defaults";
import { ConnectionNamesSection } from "./connection-names";
import { EffectiveProfiles, EncryptedDnsOffHint, useEncryptedDnsOff } from "./effective-profiles";
import { connectedClientsForDevice, describeClientEffective, type ClientEffectiveSummary } from "./client-model";
import {
  EdgeConditionsAndAlertsSection,
  EdgeDnsFlushControls,
  EdgeOperationalDetailsRow,
  EdgeSoftwareAndConfigurationRows,
} from "./edge-status-sections";
import { LiveEdgeActivity, LiveEdgePerformance } from "./edge-telemetry";
import { EquipmentTemporaryAccessSection } from "./equipment-temp-access";
import { NestedCreateDialog } from "./nested-create";
import { omitKey, protocolLabel } from "./helpers";
import { cleanupOwnershipKind, encodeNetworkKey } from "./network-model";
import { useLiveSession } from "./provider";
import { ClientsLeftOutNote } from "./clients-left-out";
import { NamesReadNote, NoteRetry, PageReadNote, ReadErrorNote } from "./read-note";
import { isSelectableSecret, LiveReferences, secretDisplayName } from "./references";
import {
  decodeUnifiDeviceId,
  findUnifiDevice,
  unifiClientRowId,
  unifiDeviceKey,
  unifiDeviceRowId,
} from "./unifi-identity";
import { ConnectedDevicesSection, connectedToFact, GatewayNetworksSection, UnifiDeviceActivity } from "./unifi-topology";
import {
  GATEWAY_OWN_TRAFFIC_NOTE,
  GATEWAY_OWN_TRAFFIC_SCOPE,
  UnifiMemberSettings,
  UnifiWriteHistorySection,
  useUnifiRename,
  type UnifiRename,
} from "./unifi-writes";
import { isResourceConflict, mapWriteError } from "./write-feedback";

function isNotFoundError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 404;
}

function resolvedKeyOf(view: unknown): string | null {
  if (!isPlainObject(view)) return null;
  if (isPlainObject(view.effective) && typeof view.effective.key === "string" && view.effective.key) {
    return view.effective.key;
  }
  return null;
}

/** A save started before the session ended: it writes nothing after sign-in, so its confirmation is asked again. */
class SessionEndedBeforeSave extends Error {
  constructor() {
    super("Your session ended before this was saved. Your changes are kept: save again to confirm them.");
  }
}

class KeyReplacementRequired extends Error {
  readonly currentKey: string;
  readonly newKey: string;
  constructor(currentKey: string, newKey: string) {
    super("Confirm replacing the gateway key fingerprint before saving.");
    this.currentKey = currentKey;
    this.newKey = newKey;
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
  go,
}: Readonly<{ title?: string; awaitingFirstReport?: boolean; go?: Go }>) {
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
          <code>https://&lt;core-ip&gt;:{edgePort}</code>). Configure{" "}
          {go ? (
            <>
              <a className="text-link" {...go.link("admin", undefined, undefined, undefined, "advertised-addresses")}>
                Advertised addresses
              </a>{" "}
              (<code>web.addresses</code>)
            </>
          ) : (
            <code>web.addresses</code>
          )}{" "}
          or open the console by IP address to show a copyable address.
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
        action={<HeaderLink label="Review keys" onClick={onOpenNew} />}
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

export function adoptionWords(adoption: UnifiDeviceView["adoption"]): string {
  if (adoption === "adopted") return "adopted";
  return adoption === "pending" ? "pending adoption" : "adoption unverified";
}

/** A UniFi picture as large as the lowest row allows. A drawing stays small, in the same place. */
function DevicePicture({
  device,
  thumbnail,
  drawing = <DeviceArt device={device} size={20} />,
}: Readonly<{ device: ComponentProps<typeof DeviceArt>["device"]; thumbnail?: string | null; drawing?: ReactNode }>) {
  return (
    <span className="device-picture">
      <DeviceArt device={device} thumbnail={thumbnail} size={28} fallback={drawing} />
    </span>
  );
}

function gatewayUrgency({ status }: EdgeView, noController: boolean) {
  const { tone, word } = connectionWords(status?.online, status?.last_seen);
  if (noController && tone === "ok") return stateValue({ tone: "amber", label: word });
  return stateValue({ tone: connectionBadgeTone(tone), label: word });
}

/** In step with the gateways' words. */
function deviceUrgency({ connected, adoption }: UnifiDeviceView) {
  if (!connected) return stateValue({ tone: "red", label: "Offline" });
  return stateValue({ tone: adoption === "pending" || adoption === "unknown" ? "amber" : "green", label: "Online" });
}

/** A gateway's device is the one it is itself in UniFi, which has the profiles of its own queries. */
type UnifiRow = { id: string; unifi?: UnifiDeviceView; effective?: ClientEffectiveSummary } & ({ edge: EdgeView; noController: boolean; device?: undefined } | { edge?: undefined; device: UnifiDeviceView });

const UNIFI_COLUMNS: readonly [SortableColumn<UnifiRow>, ...SortableColumn<UnifiRow>[]] = [
  {
    column: "name",
    name: "Device",
    value: ({ edge, device }) => (edge ? edge.name || edge.id : device.name || device.model || device.mac),
  },
  {
    column: "type",
    name: "Type",
    className: "col-secondary",
    // Gateways come first, as they run Picket.
    value: ({ device: d }) => (d ? `1 ${deviceKind({ name: d.name ?? "", model: d.model, is_gateway: Boolean(d.is_gateway) })}` : "0"),
  },
  {
    column: "status",
    name: "Status",
    className: "col-status",
    value: (row) => (row.edge ? gatewayUrgency(row.edge, row.noController) : deviceUrgency(row.device)),
  },
  { column: "guard", name: "Guard", className: "col-secondary", value: ({ edge }) => edge && stateValue(guardDisplay(edge.status?.guard)) },
  { column: "profiles", name: "Profiles", className: "col-secondary", value: ({ effective }) => effective?.tableText },
  {
    column: "seen",
    name: "Last seen",
    className: "col-time",
    value: ({ edge, device }) => timeValue(edge ? edge.status?.last_seen : device.last_seen),
    desc: true,
  },
];

function UnifiGatewayRow({
  edge: e,
  noController,
  thumbnail,
  profiles,
  selected,
  link,
}: Readonly<{ edge: EdgeView; noController: boolean; thumbnail?: string | null; profiles: ReactNode; selected: boolean; link: LinkProps }>) {
  const id = e.id ?? "";
  const conn = connectionWords(e.status?.online, e.status?.last_seen);
  const guard = guardDisplay(e.status?.guard);
  return (
    <ListRow
      selected={selected}
      link={link}
      icon={
        <DevicePicture
          device={{ name: e.name || id, is_gateway: true }}
          thumbnail={thumbnail}
          drawing={<Router size={16} />}
        />
      }
      name={escapeControl(e.name || id)}
    >
      <td className="col-secondary">Gateway</td>
      <td className="wrap">
        <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
        {noController && (
          <>
            {" "}
            <State tone="amber">No controller</State>
          </>
        )}
      </td>
      <td className="col-secondary">
        <State tone={guard.tone} attention={guard.attention}>
          {guard.label}
        </State>
      </td>
      <td className="col-secondary">{profiles}</td>
      <td>{relativeTime(e.status?.last_seen, undefined, { inline: true })}</td>
    </ListRow>
  );
}

function UnifiDeviceRow({
  device: d,
  profiles,
  selected,
  link,
}: Readonly<{ device: UnifiDeviceView; profiles: ReactNode; selected: boolean; link: LinkProps }>) {
  const label = escapeControl(d.name || d.model || d.mac || unifiDeviceKey(d));
  return (
    <ListRow
      selected={selected}
      link={link}
      icon={
        <DevicePicture
          device={{ name: label, model: d.model, type: d.type, is_gateway: Boolean(d.is_gateway) }}
          thumbnail={d.icon}
        />
      }
      name={label}
    >
      <td className="col-secondary">
        {escapeControl(deviceKind({ name: label, model: d.model, is_gateway: Boolean(d.is_gateway) }))}
      </td>
      <td className="wrap">
        <State tone={d.connected ? "green" : "gray"}>{d.connected ? "Online" : "Offline"}</State>
        {d.adoption === "pending" && (
          <>
            {" "}
            <State tone="amber">Pending adoption</State>
          </>
        )}
        {d.adoption === "unknown" && (
          <>
            {" "}
            <State tone="amber">Adoption unverified</State>
          </>
        )}
      </td>
      <td className="col-secondary">—</td>
      <td className="col-secondary">{profiles}</td>
      <td>{relativeTime(d.last_seen, undefined, { inline: true })}</td>
    </ListRow>
  );
}

export function LiveUnifiPage({
  selectedId,
  rowLink,
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const edgesQuery = useEdges();
  const pendingQuery = usePendingEdges(30_000);
  const devicesQuery = useUnifiDevices();
  const controllers = useControllers().data;
  const profilesQuery = useEntities("profiles");

  const edges = useMemo(() => edgesQuery.data ?? [], [edgesQuery.data]);
  const onlineEdgeFreshness = useMemo(
    () =>
      edges.flatMap((e) =>
        e.id && e.status?.online && e.status.last_seen
          ? [{ edge: e.id, online: true, last_seen: e.status.last_seen }]
          : [],
      ),
    [edges],
  );
  useReadAgainWhenSilent(onlineEdgeFreshness, { refreshList: true });
  const pending = pendingQuery.data ?? [];
  const allDevices = useMemo(() => devicesQuery.data ?? [], [devicesQuery.data]);
  const nonGatewayDevices = useMemo(
    () => allDevices.filter((d) => !isPrimaryGatewayDevice(d, edges)),
    [allDevices, edges],
  );

  const deviceNoun = nonGatewayDevices.length === 1 ? "device" : "devices";
  const deviceSummary = nonGatewayDevices.length > 0 ? ` and ${fmt(nonGatewayDevices.length)} UniFi ${deviceNoun}` : "";
  const listLoading =
    edgesQuery.isPending || (devicesQuery.isPending && edges.length === 0 && nonGatewayDevices.length === 0);
  // Without a complete read of both, an empty list proves nothing.
  const readsComplete =
    !edgesQuery.isPending && !devicesQuery.isPending && !edgesQuery.error && !devicesQuery.error;
  const emptyText =
    readsComplete && edges.length + nonGatewayDevices.length === 0 ? "No gateways or UniFi devices registered." : undefined;

  const profiles = profilesQuery.data ?? [];
  const withProfiles = (unifi: UnifiDeviceView | undefined) => ({
    unifi,
    effective: unifi && describeClientEffective(unifi, profiles, profilesQuery.data !== undefined),
  });
  const rows: UnifiRow[] = [
    ...edges.map((edge) => {
      const id = edge.id ?? "";
      // It refuses every query until it has one.
      const noController = controllers !== undefined && !controllers.some((c) => c.edge === id);
      return { id, edge, noController, ...withProfiles(findGatewayDevice(allDevices, id, edge.gateway_id)) };
    }),
    ...(edgesQuery.isPending ? [] : nonGatewayDevices).map((device) => ({
      id: unifiDeviceRowId(device),
      device,
      // It gets none until it is adopted, which its status says.
      ...(device.adoption === "adopted" && withProfiles(device)),
    })),
  ];
  const list = sortedList(rows, UNIFI_COLUMNS, route, { column: "type", desc: false });

  return (
    <ListPage
      label="UniFi Devices"
      className="unifi"
      actions={
        <a className="action secondary" {...go.link("unifi", CREATE_ID)}>
          <Plus size={15} /> New gateway
        </a>
      }
      notes={
        <>
          <PageReadNote
            query={pendingQuery}
            title={
              pendingQuery.data !== undefined
                ? "Showing last loaded pending gateway keys"
                : "Could not load pending gateway keys"
            }
            prefix={pendingQuery.data !== undefined ? "Could not refresh pending gateway keys: " : ""}
          />
          <PendingKeysBanner pending={pending} onOpenNew={() => go("unifi", CREATE_ID)} />
          <PageReadNote
            query={edgesQuery}
            severity={edgesQuery.data !== undefined ? "warning" : "critical"}
            title={edgesQuery.data !== undefined ? "Showing last loaded gateways" : "Could not load gateways"}
            prefix={edgesQuery.data !== undefined ? "Could not refresh gateways: " : ""}
          />
          <PageReadNote
            query={devicesQuery}
            title={
              devicesQuery.data !== undefined ? "Showing last loaded UniFi devices" : "Could not load UniFi devices"
            }
            prefix={devicesQuery.data !== undefined ? "Could not refresh UniFi devices: " : ""}
          />
          <NamesReadNote query={profilesQuery} noun="profile" />
        </>
      }
      columns={list.columns}
      query={{ isPending: listLoading, error: emptyText ? null : (edgesQuery.error ?? devicesQuery.error) }}
      loading="Loading UniFi devices…"
      countPending={edgesQuery.isPending || devicesQuery.isPending}
      empty={emptyText}
      count={`Showing ${countLabel(edges.length, "gateway")}${deviceSummary}`}
    >
      {list.rows.map((row) => {
        const { id, unifi, effective } = row;
        const shared = {
          selected: selectedId === id,
          link: rowLink(id),
          profiles:
            unifi && effective ? (
              <EffectiveProfiles effective={effective} groupProfiles={unifi.profiles} profiles={profiles} kind="device" />
            ) : (
              // Before the devices are read, nobody knows.
              devicesQuery.data && "—"
            ),
        };
        return row.edge ? (
          <UnifiGatewayRow key={id} {...shared} edge={row.edge} noController={row.noController} thumbnail={unifi?.icon} />
        ) : (
          <UnifiDeviceRow key={id} {...shared} device={row.device} />
        );
      })}
    </ListPage>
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
    busyRef.current = true;
    try {
      const outcome = await approve.mutateAsync({ fp: item.key_path, key: item.key, name: trimmed });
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
          { label: "Fingerprint", value: <CopyValue label="Copy fingerprint" value={item.key} /> },
          { label: "Address", value: escapeControl(item.addr ?? "—") },
          { label: "First seen", value: timestamp(item.first_seen) },
          { label: "Last seen", value: relativeTime(item.last_seen) },
        ]}
      />
      <SavingFields saving={busy}>
        <Field label="Gateway name">
          <SettingInput
            aria-label={`Name for ${item.key}`}
            value={name}
            placeholder="e.g. Home gateway"
            onChange={(e) => {
              setErr("");
              setName(e.target.value);
            }}
          />
        </Field>
      </SavingFields>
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
  const defaultsQuery = useEdgeDefaults();
  const register = useRegisterEdge();
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const [ackWaitOverride, setAckWaitOverride] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [expiredNotice, setExpiredNotice] = useState<string | null>(null);

  const inheritedAckWaitRaw = readEdgePath(defaultsQuery.data?.inherited, "firewall.ack_wait_ms").value;
  const inheritedAckWaitText = typeof inheritedAckWaitRaw === "number" ? String(inheritedAckWaitRaw) : "";
  const ackWaitDisplayValue = ackWaitOverride ?? inheritedAckWaitText;

  async function handleCreate() {
    setFieldErrors({});
    const trimmedName = name.trim();
    const trimmedKey = key.trim();
    const errs: Record<string, string> = {};
    if (!trimmedName) errs.name = "Enter a gateway name.";
    if (!KEY_RE.test(trimmedKey)) {
      errs.key = "Enter a SHA256 key fingerprint as printed by picket-edge key.";
    }
    let validatedAckWait: number | undefined;
    if (ackWaitOverride !== null) {
      const parsed = validateEdgeIntField(ackWaitOverride, {
        label: "Firewall acknowledgement wait (ms)",
        min: 0,
        max: 2000,
        resetHint: true,
      });
      if (!parsed.ok) {
        errs["firewall.ack_wait_ms"] = parsed.error;
      } else if (parsed.value !== null) {
        validatedAckWait = parsed.value;
      }
    }
    if (Object.keys(errs).length > 0) {
      setFieldErrors(errs);
      throw new Error("Fix the highlighted fields before registering the gateway.");
    }
    try {
      const body: EdgeDef = {
        name: trimmedName,
        key: trimmedKey,
        ...(validatedAckWait !== undefined ? { firewall: { ack_wait_ms: validatedAckWait } } : {}),
      };
      const created = await register.mutateAsync(body);
      notify("Gateway registered");
      if (created.id) go("unifi", created.id);
      else go.list();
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
    <InspectorShell title="New gateway" dismiss={dismiss}>
      <div className="tab-body">
        <CoreEnrolmentSection title="Connect gateways to Core" go={go} />
        <Note title="Before you add a gateway">
          <p>{NEW_GATEWAY_NOTE}</p>
        </Note>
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
              <Loading layout="text">Checking for pending gateway keys…</Loading>
            )}
            {pending.length > 0 && (
              <>
                <p>
                  Verify each key fingerprint against <code>/data/picket/bin/current/picket-edge key</code> on the gateway
                  before approving.
                </p>
                {pending.map((item) => (
                  <PendingKeyRow
                    key={item.key_path}
                    item={item}
                    onApproved={(id) => {
                      setExpiredNotice(null);
                      notify("Gateway approved");
                      if (id) go("unifi", id);
                      else go.list();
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
          <p>
            Check the fingerprint against <code>/data/picket/bin/current/picket-edge key</code> on the gateway. Untouched
            settings inherit Picket defaults.
          </p>
          <InlineEdit
            dirty={Boolean(name || key || ackWaitOverride !== null)}
            cancel={() => {
              setName("");
              setKey("");
              setAckWaitOverride(null);
              setFieldErrors({});
              dismiss();
            }}
            apply={handleCreate}
            submit="Register gateway"
          >
            <Field label="Name" error={fieldErrors.name}>
              <SettingInput
                aria-label="Gateway name"
                value={name}
                placeholder="Home gateway"
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <Field label="Key fingerprint" error={fieldErrors.key} help="The SHA256 fingerprint of the key the gateway made when it was installed. It must match, so that no other machine can pose as this gateway.">
              <SettingInput
                aria-label="Key fingerprint"
                value={key}
                placeholder="SHA256:…"
                onChange={(e) => setKey(e.target.value)}
              />
            </Field>
            <InheritedField
              inline
              label="Firewall acknowledgement wait (ms)"
              help="How long an answer waits for the firewall to confirm access to its addresses. After that it is sent anyway, unless its network is set to confirm before answering: then the device gets an error."
              source="Picket default"
              baseline={inheritedAckWaitText || "Core default"}
              reset={
                ackWaitOverride !== null
                  ? () => {
                      setAckWaitOverride(null);
                      setFieldErrors((prev) => {
                        const { "firewall.ack_wait_ms": _removed, ...rest } = prev;
                        return rest;
                      });
                    }
                  : undefined
              }
            >
              <SettingInput
                aria-label="Firewall acknowledgement wait (ms)"
                type="text"
                inputMode="numeric"
                placeholder={inheritedAckWaitText || "Inherited default"}
                value={ackWaitDisplayValue}
                onChange={(e) => {
                  setAckWaitOverride(e.target.value);
                  setFieldErrors((prev) => {
                    const { "firewall.ack_wait_ms": _removed, ...rest } = prev;
                    return rest;
                  });
                }}
              />
              <FieldError message={fieldErrors["firewall.ack_wait_ms"]} />
            </InheritedField>
          </InlineEdit>
        </Section>
      </div>
    </InspectorShell>
  );
}

function buildConsolidatedGuardRows(summary: ConsolidatedGuardSummary): FactRow[] {
  const rows: FactRow[] = [
    { label: "Installation check", value: summary.installationEvidence },
  ];
  if (summary.reportName) {
    const extWord = summary.externalStatus ? ` (${escapeControl(summary.externalStatus)})` : "";
    rows.push({ label: "Health report", value: <><code>{escapeControl(summary.reportName)}</code>{extWord}</> });
  }
  if (summary.mode) rows.push({ label: "Mode", value: escapeControl(summary.mode) });
  if (summary.version) {
    rows.push({
      label: "Version",
      value: summary.externalVersionDiff
        ? `${escapeControl(summary.version)} (report: ${escapeControl(summary.externalVersionDiff)})`
        : escapeControl(summary.version),
    });
  }
  if (summary.checkedAtIso) {
    rows.push({
      label: "Last self-test",
      value: (
        <>
          {relativeTime(summary.checkedAtIso)} ({timestamp(summary.checkedAtIso)})
          {summary.maxAgeLabel ? ` · max age ${summary.maxAgeLabel}` : ""}
        </>
      ),
    });
  }
  if (summary.repairCount != null) rows.push({ label: "Repairs", value: fmt(summary.repairCount) });
  if (summary.lastRepairAt) {
    rows.push({
      label: "Last repair",
      value: (
        <>
          {relativeTime(summary.lastRepairAt)} ({timestamp(summary.lastRepairAt)})
        </>
      ),
    });
  }
  if (summary.summary) rows.push({ label: "Summary", value: escapeControl(summary.summary) });
  if (summary.externalSummaryDiff) {
    rows.push({ label: "Drop-in report summary", value: escapeControl(summary.externalSummaryDiff) });
  }
  return rows;
}

function findRelatedGuardAlert(
  edgeId: string,
  alerts: ReturnType<typeof useOpenAlerts>["data"],
) {
  if (!alerts) return undefined;
  const missing = alerts.find((a) => a.edge === edgeId && a.kind === "guard_missing" && a.state === "open");
  if (missing) return missing;
  return alerts.find(
    (a) =>
      a.edge === edgeId &&
      a.state === "open" &&
      (a.kind === "edge_external_health_failed" || a.kind === "edge_external_health_repaired") &&
      typeof a.details === "object" &&
      a.details !== null &&
      (a.details as Record<string, unknown>).key === GUARD_CHECK_NAME,
  );
}

function GuardOverviewSection({
  edgeId,
  online,
  guard,
  guardExternal,
  go,
}: Readonly<{
  edgeId: string;
  online: boolean;
  guard: GuardStatus | null | undefined;
  guardExternal: ExternalHealthEntry | null;
  go: Go;
}>) {
  const alertsQuery = useOpenAlerts();
  const guardAlert = findRelatedGuardAlert(edgeId, alertsQuery.data);
  const summary = summarizeGatewayGuard(guard, guardExternal, online);

  if (summary.confirmedNotInstalled) {
    return (
      <StateRow
        title="Picket Guard"
        state={
          <State tone={summary.badge.tone} attention={summary.badge.attention}>
            {summary.badge.label}
          </State>
        }
        open={summary.badge.attention || Boolean(guardAlert)}
      >
        <Note
          severity="warning"
          title="Picket Guard · Not installed"
          action={
            guardAlert ? (
              <HeaderLink label="Open alert" link={go.link("alerts", String(guardAlert.id))} />
            ) : undefined
          }
        >
          <p>Picket Guard installation was confirmed absent on this gateway by an independent local host probe.</p>
          {summary.discrepancyNote && <p>{summary.discrepancyNote}</p>}
        </Note>
      </StateRow>
    );
  }

  const rows = summary.emptyMessage ? [] : buildConsolidatedGuardRows(summary);

  return (
    <StateRow
      title="Picket Guard"
      state={
        <State tone={summary.badge.tone} attention={summary.badge.attention}>
          {summary.badge.label}
        </State>
      }
      open={summary.badge.attention || Boolean(guardAlert)}
    >
      {summary.discrepancyNote && (
        <Note severity="warning" title="Installation probe and report differ">
          <p>{summary.discrepancyNote}</p>
        </Note>
      )}
      {summary.emptyMessage ? (
        <p>{summary.emptyMessage}</p>
      ) : (
        <>
          <FactList rows={rows} />
          {summary.failures.length > 0 && (
            <Note severity="warning" title="Guard self-test failures">
              <ul>
                {wholeFailures(summary.failures).map((f, i) => (
                  <li key={`${i}:${f}`}>{escapeControl(f)}</li>
                ))}
              </ul>
            </Note>
          )}
          {summary.repairedIssues.length > 0 && (
            <p>Repaired: {summary.repairedIssues.map(escapeControl).join(", ")}</p>
          )}
        </>
      )}
      {guardAlert && (
        <LinkRow
          go={go}
          page="alerts"
          id={String(guardAlert.id)}
          label={escapeControl(guardAlert.title || "Open Guard alert")}
          meta="Alert"
        />
      )}
    </StateRow>
  );
}

function DnsEndpointsSection({ endpoints }: Readonly<{ endpoints: DnsEndpoint[] | undefined }>) {
  if (!endpoints || endpoints.length === 0) return null;
  return (
    <StateRow
      title="DNS endpoints"
      state={
        <State tone={endpoints.every((ep) => ep.bound) ? "green" : "amber"}>
          {endpoints.filter((ep) => ep.bound).length} of {endpoints.length} bound
        </State>
      }
      open={endpoints.some((ep) => !ep.bound)}
    >
      <FactList
        rows={endpoints.map((ep) => ({
          label: `${protocolLabel(ep.proto)} · ${escapeControl(ep.id)}`,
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
    </StateRow>
  );
}

function ControllerReadFeedbackNotes({
  unifiStatus,
  controller,
  go,
}: Readonly<{
  unifiStatus: UnifiEdgeStatus | undefined;
  controller: ControllerView | undefined;
  go: Go;
}>) {
  if (!unifiStatus) return null;
  const lastRead = unifiStatus.last_read;
  const lastComplete = unifiStatus.last_complete_read;
  const missingCaps = unavailableCapabilities(lastComplete?.capabilities);
  const secretName = controller?.api_key_secret ?? unifiStatus.controller.api_key_secret;

  return (
    <>
      {lastRead?.error && (
        <Note severity="warning" title="Latest controller read failed">
          <p>
            {escapeControl(lastRead.error.code ?? "error")}: {escapeControl(lastRead.error.detail ?? "")}
          </p>
          {keyRefused(lastRead.error) && (
            <p>
              {NEW_KEY}{" "}
              {secretName && (
                <>
                  Update secret <code>{escapeControl(secretName)}</code>{" "}
                  <HeaderLink label="in Secrets" link={go.link("secrets", secretName, "", "Settings")} />
                  .
                </>
              )}
            </p>
          )}
          {lastComplete?.observed_at && unifiStatus.state !== "expired" && (
            <p>
              Continuing from the last complete read ({relativeTime(lastComplete.observed_at)}) until a fresh read
              succeeds.
            </p>
          )}
          {unifiStatus.state === "expired" && <p>This gateway&apos;s assignment has ended, so it refuses DNS.</p>}
          {unifiStatus.state === "active" && unifiStatus.lease_expires_at && (
            <p>
              Without one, this gateway refuses DNS from {timestamp(unifiStatus.lease_expires_at)} (
              {relativeTime(unifiStatus.lease_expires_at)}).
            </p>
          )}
          {lastRead.error.code === "truncated" && /^(clients|group members): /.test(lastRead.error.detail ?? "") && (
            <p>
              Picket lists every connected client and every member of a client group, and won&apos;t leave one out. In UniFi,
              take clients that are no longer used out of their client groups until there are at most as many as the limit.
              If the connected clients alone are more, the site is too large for Picket.
            </p>
          )}
        </Note>
      )}
      {lastRead && !lastRead.error && !lastRead.complete && (
        <Note severity="warning" title="Latest controller read incomplete">
          <p>
            The latest read did not finish completely; Picket keeps the last complete inventory until a complete read
            succeeds.
          </p>
        </Note>
      )}
      {missingCaps.length > 0 && (
        <Note severity="warning" title="Unavailable controller capabilities">
          <p>
            The last complete read did not report: {missingCaps.join(", ")}. Features that depend on unavailable
            capabilities stay off until the controller reports them.
          </p>
        </Note>
      )}
      <ClientsLeftOutNote count={unifiStatus.site.clients_left_out} />
    </>
  );
}

function controllerFreshnessTone(freshness: string): "green" | "amber" | "red" {
  if (freshness === "expired") return "red";
  if (freshness === "stale" || freshness === "missing") return "amber";
  return "green";
}

function buildAssignmentRows(unifiStatus: UnifiEdgeStatus): FactRow[] {
  const appliedMatches = Boolean(unifiStatus.assignment && unifiStatus.applied === unifiStatus.assignment);
  const rows: FactRow[] = [
    { label: "Assignment state", value: escapeControl(unifiStatus.state) },
    {
      label: "Issued assignment",
      value: unifiStatus.assignment ? <code>{escapeControl(unifiStatus.assignment)}</code> : "None",
    },
    {
      label: "Applied assignment",
      value: unifiStatus.applied ? (
        <>
          <code>{escapeControl(unifiStatus.applied)}</code>
          {unifiStatus.assignment && !appliedMatches && <> (awaiting activation)</>}
        </>
      ) : (
        "None"
      ),
    },
  ];
  if (unifiStatus.applied_at) {
    rows.push({
      label: "Applied at",
      value: (
        <>
          {timestamp(unifiStatus.applied_at)} ({relativeTime(unifiStatus.applied_at)})
        </>
      ),
    });
  }
  if (unifiStatus.lease_expires_at) {
    rows.push({
      label: "Assignment lease",
      value: (
        <>
          {timestamp(unifiStatus.lease_expires_at)} ({relativeTime(unifiStatus.lease_expires_at)})
        </>
      ),
    });
  } else if (unifiStatus.state === "expired") {
    rows.push({ label: "Assignment lease", value: "Expired (gateway refuses DNS)" });
  }
  return rows;
}

const CONTROLLER_FACTS = [
  "Site",
  "Site data freshness",
  "Last complete read",
  "Assignment state",
  "Issued assignment",
  "Applied assignment",
];

function buildControllerSummaryRows(
  controller: ControllerView | undefined,
  unifiStatus: UnifiEdgeStatus | undefined,
  statusPending: boolean,
): FactRow[] {
  const rows: FactRow[] = [];
  const consoleUrl = controller?.url ?? unifiStatus?.controller.url;
  if (consoleUrl) rows.push({ label: "Console URL", value: <code>{escapeControl(consoleUrl)}</code> });
  if (unifiStatus?.site.name) {
    const desc =
      unifiStatus.site.desc && unifiStatus.site.desc !== unifiStatus.site.name
        ? ` (${escapeControl(unifiStatus.site.desc)})`
        : "";
    rows.push({ label: "Site", value: `${escapeControl(unifiStatus.site.name)}${desc}` });
  }
  if (!unifiStatus) return statusPending ? [...rows, ...loadingFacts(CONTROLLER_FACTS)] : rows;

  const freshness = unifiStatus.site.freshness;
  rows.push(
    {
      label: "Site data freshness",
      value: (
        <>
          <State tone={controllerFreshnessTone(freshness)}>{escapeControl(freshness)}</State>
          {unifiStatus.site.observed_at && <> · observed {relativeTime(unifiStatus.site.observed_at)}</>}
        </>
      ),
    },
    {
      label: "Last complete read",
      value: unifiStatus.last_complete_read?.observed_at ? (
        <>
          {timestamp(unifiStatus.last_complete_read.observed_at)} (
          {relativeTime(unifiStatus.last_complete_read.observed_at)})
          {unifiStatus.last_complete_read.version && <> · UniFi {escapeControl(unifiStatus.last_complete_read.version)}</>}
        </>
      ) : (
        "None yet"
      ),
    },
  );
  if (unifiStatus.last_read && !unifiStatus.last_read.error && unifiStatus.last_read.complete) {
    rows.push({
      label: "Latest read",
      value: (
        <>
          <State tone="green">Complete</State> · {relativeTime(unifiStatus.last_read.observed_at)}
        </>
      ),
    });
  }
  rows.push(...buildAssignmentRows(unifiStatus));
  return rows;
}

function ControllerSummaryUnavailable({
  controllersQuery,
  unifiStatusQuery,
}: Readonly<{
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
}>) {
  const ctlError = controllersQuery.error;
  const statusError = unifiStatusQuery.error;
  if (controllersQuery.isPending || unifiStatusQuery.isPending) {
    return (
      <StateRow title="UniFi controller" state={<Loading layout="text">Loading UniFi controller status…</Loading>} open={false}>
        <Loading rows={6}>Loading UniFi controller status…</Loading>
      </StateRow>
    );
  }
  if (ctlError || statusError) {
    return (
      <StateRow title="UniFi controller" state={<State tone="amber">Unknown</State>} open>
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
      </StateRow>
    );
  }
  return (
    <StateRow title="UniFi controller" state={<State tone="amber">Not configured</State>} open>
      <p>No UniFi controller configured. Configure one in Settings to sync networks and devices.</p>
      <Note severity="warning">
        <p>{NO_CONTROLLER_NOTE}</p>
      </Note>
    </StateRow>
  );
}

function controllerState(attention: boolean, status: UnifiEdgeStatus | undefined, pending: boolean): ReactNode {
  if (attention) return <State tone="amber">Attention</State>;
  if (pending) return <Loading layout="text">Loading UniFi controller status…</Loading>;
  return status ? <State tone="green">Connected</State> : <State>Not reported yet</State>;
}

function EdgeControllerSummarySection({
  unifiStatus,
  controller,
  controllersQuery,
  unifiStatusQuery,
  profiles,
  go,
}: Readonly<{
  unifiStatus: UnifiEdgeStatus | undefined;
  controller: ControllerView | undefined;
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
  profiles: readonly ProfileDef[];
  go: Go;
}>) {
  if (!controller && !unifiStatus?.controller) {
    return (
      <ControllerSummaryUnavailable
        controllersQuery={controllersQuery}
        unifiStatusQuery={unifiStatusQuery}
      />
    );
  }
  const ctlError = controllersQuery.error;
  const statusError = unifiStatusQuery.error;
  const rows = buildControllerSummaryRows(controller, unifiStatus, unifiStatusQuery.isPending);
  const waiting = unifiStatus?.waiting ?? null;
  const hasStatusData = unifiStatusQuery.data !== undefined;
  const attention = Boolean(
    ctlError || statusError || waiting || unifiStatus?.last_read?.error || (unifiStatus && unifiStatus.state !== "active") ||
      unavailableCapabilities(unifiStatus?.last_complete_read?.capabilities).length > 0,
  );
  return (
    <StateRow
      title="UniFi controller"
      state={controllerState(attention, unifiStatus, unifiStatusQuery.isPending)}
      open={attention}
    >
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
          title={hasStatusData ? "Showing last loaded UniFi controller status" : "Could not load UniFi controller status"}
          prefix={hasStatusData ? "Could not refresh UniFi controller status: " : ""}
          error={statusError}
          retrying={unifiStatusQuery.isFetching}
          onRetry={() => void unifiStatusQuery.refetch()}
        />
      )}
      <FactList rows={rows} />
      {waiting && (
        <Note severity="warning" title="Assignment held back">
          <p>{escapeControl(waiting.reason)}</p>
          {waiting.profiles.length > 0 && (
            <p>
              Affected profiles:{" "}
              {waiting.profiles.map((id) => escapeControl(profileDisplayName(id, profiles))).join(", ")}.
            </p>
          )}
          <p>
            {waiting.previous_until ? (
              <>
                Previous assignment remains valid until {timestamp(waiting.previous_until)} (
                {relativeTime(waiting.previous_until)}).
              </>
            ) : (
              "Core is now serving the current assignment; DNS for the held profiles is refused until the gateway activates the new configuration."
            )}
          </p>
        </Note>
      )}
      <ControllerReadFeedbackNotes unifiStatus={unifiStatus} controller={controller} go={go} />
    </StateRow>
  );
}

function ConflictBanner({
  title,
  message,
  busy,
  reloading,
  onReload,
  onOverwrite,
}: Readonly<{
  title: string;
  message: string;
  busy: boolean;
  reloading: boolean;
  onReload: () => void;
  onOverwrite: () => void;
}>) {
  return (
    <Note severity="warning" title={title}>
      <p>{message}</p>
      <div className="live-banner-actions">
        <button type="button" className="action secondary" disabled={busy} onClick={onReload}>
          {reloading ? "Reloading…" : "Reload"}
        </button>
        <button type="button" className="action primary" disabled={busy} onClick={onOverwrite}>
          Save mine over it
        </button>
      </div>
    </Note>
  );
}

interface EdgeSettingDef {
  path: string;
  label: string;
  help: string;
  kind: "bool" | "int";
  min?: number;
  max?: number;
  allowEmptyNull?: boolean;
  placeholder?: string;
}

interface EdgeSettingGroupDef {
  title: string;
  description: string;
  defaultOpen?: boolean;
  settings: readonly EdgeSettingDef[];
}

const EDGE_SETTING_GROUPS: readonly EdgeSettingGroupDef[] = [
  {
    title: "General",
    description: "Only Picket releases offered by Core are eligible for automatic installation.",
    defaultOpen: true,
    settings: [
      {
        path: "auto_update",
        label: "Install Picket edge updates automatically",
        help: "The gateway installs eligible Picket releases from Core. This setting does not update UniFi firmware.",
        kind: "bool",
      },
    ],
  },
  {
    title: "Names of connections",
    description:
      "An app can reach a blocked name without asking DNS, if it knows the address and an allowed name shares it.",
    settings: [
      {
        path: "name_reader",
        label: "Alert when a device reaches a blocked name",
        help: "The gateway reads the name in the first packets of each new web connection and compares it with the device's lists. It only alerts, it blocks nothing. Allowed names are neither stored nor sent. Needs Traffic Identification in UniFi, and up to 128 MB of the gateway's memory.",
        kind: "bool",
      },
    ],
  },
  {
    title: "Limits per device",
    description: "Limit the DNS traffic a single device can send to this gateway.",
    settings: [
      {
        path: "limits.client_qps",
        label: "Queries per second",
        help: "The sustained request rate for one device. Short bursts, such as opening a web page, can exceed it.",
        kind: "int",
        min: 1,
        max: 100_000,
      },
      {
        path: "limits.client_inflight",
        label: "Simultaneous queries",
        help: "How many queries from one device can be waiting for an answer at once.",
        kind: "int",
        min: 1,
        max: 4_096,
      },
      {
        path: "limits.max_rrset_records",
        label: "Records per answer set",
        help: "Limits records with the same name and type in one upstream answer. The gateway rejects larger sets. Use 0 to disable this limit.",
        kind: "int",
        min: 0,
        max: 1_024,
      },
    ],
  },
  {
    title: "Answer cache",
    description: "Control how long saved answers stay available and when to refresh them.",
    settings: [
      {
        path: "cache.size_mib",
        label: "Cache size (MiB)",
        help: "Memory reserved for DNS answers. A larger cache can reduce requests to upstream servers.",
        kind: "int",
        min: 1,
        max: 1_024,
      },
      {
        path: "cache.stale_max_s",
        label: "Keep expired answers (seconds)",
        help: "How long an expired answer remains available if upstreams fail or optimistic caching is on.",
        kind: "int",
        min: 0,
        max: 604_800,
      },
      {
        path: "cache.stale_ttl_s",
        label: "Expired answer TTL (seconds)",
        help: "How long the client may cache an already expired answer before asking again.",
        kind: "int",
        min: 1,
        max: 3_600,
      },
      {
        path: "cache.prefetch_min_hits",
        label: "Uses before prefetch",
        help: "When an answer gets this many requests near expiry, the gateway refreshes it in the background.",
        kind: "int",
        min: 1,
        max: 1_000_000,
      },
    ],
  },
  {
    title: "Destination firewall",
    description: "Set how long DNS waits for the firewall before returning an answer.",
    defaultOpen: true,
    settings: [
      {
        path: "firewall.ack_wait_ms",
        label: "Firewall acknowledgement wait (ms)",
        help: "How long an answer waits for the firewall to confirm access to its addresses. After that it is sent anyway, unless its network is set to confirm before answering: then the device gets an error.",
        kind: "int",
        min: 0,
        max: 2_000,
      },
    ],
  },
  {
    title: "Query log delivery",
    description: "Choose how this gateway batches records and buffers them when Core is unavailable.",
    settings: [
      {
        path: "logging.batch_max",
        label: "Records per batch",
        help: "The most query records the gateway sends to Core in one request.",
        kind: "int",
        min: 1,
        max: 1_000,
      },
      {
        path: "logging.spool_after_s",
        label: "Write to disk after (seconds)",
        help: "If Core stops accepting records for this long, the gateway writes pending records to disk.",
        kind: "int",
        min: 1,
        max: 3_600,
      },
      {
        path: "logging.spool_max_mib",
        label: "Spool limit (MiB)",
        help: "Disk space for undelivered records in the gateway's own storage, used while its SSD is missing, failing or full. When it fills, the oldest records are dropped, leaving a gap in the query log.",
        kind: "int",
        min: 1,
        max: 1_048_576,
      },
      {
        path: "logging.ssd_spool_max_mib",
        label: "SSD limit (MiB)",
        help: "Disk space for undelivered records on the gateway's SSD. The spool limit doesn't apply there. Leave blank for no limit (some free space is always left), or use Reset to inherit the default.",
        kind: "int",
        min: 1,
        max: 1_048_576,
        allowEmptyNull: true,
        placeholder: "No cap",
      },
      {
        path: "logging.query_waterfall",
        label: "Keep query timing details",
        help: "Save the time spent on each step of a logged query for its Timeline. This increases log size.",
        kind: "bool",
      },
    ],
  },
  {
    title: "Memory",
    description: "Set the memory budget for filtering data on this gateway.",
    settings: [
      {
        path: "bundle_budget_mib",
        label: "Bundles (MiB)",
        help: "Total memory available for bundles on this gateway. If a new build would exceed it, the gateway keeps its previous version.",
        kind: "int",
        min: 16,
        max: 65_536,
      },
      {
        path: "overlay_budget_mib",
        label: "Changes since build (MiB)",
        help: "Memory for changes to bundles and lookup verdicts since their last full build.",
        kind: "int",
        min: 1,
        max: 4_096,
      },
      {
        path: "verdict_budget_mib",
        label: "Lookup verdicts (MiB)",
        help: "Memory budget for cached verdicts from providers that check names before the gateway answers.",
        kind: "int",
        min: 1,
        max: 4_096,
      },
    ],
  },
];

const ALL_EDGE_SETTINGS: readonly EdgeSettingDef[] = EDGE_SETTING_GROUPS.flatMap((g) => g.settings);

type EdgeOverrideDraftValue = string | boolean;
type EdgeOverrideMap = Record<string, EdgeOverrideDraftValue | undefined>;
type EdgeValidatedValues = Record<string, number | boolean | null>;

function extractStoredOverrides(stored: Record<string, unknown>): EdgeOverrideMap {
  const out: EdgeOverrideMap = {};
  for (const def of ALL_EDGE_SETTINGS) {
    const found = readEdgePath(stored, def.path);
    if (!found.present) continue;
    if (def.kind === "bool") {
      out[def.path] = Boolean(found.value);
    } else if (def.allowEmptyNull && found.value === null) {
      out[def.path] = "";
    } else if (typeof found.value === "number" || typeof found.value === "string") {
      out[def.path] = String(found.value);
    }
  }
  return out;
}

function overridesDiffer(a: EdgeOverrideMap, b: EdgeOverrideMap): boolean {
  for (const def of ALL_EDGE_SETTINGS) {
    if (a[def.path] !== b[def.path]) return true;
  }
  return false;
}

function formatEdgeSettingBaseline(def: EdgeSettingDef, value: unknown): string {
  if (def.kind === "bool") {
    if (typeof value === "boolean") return value ? "On" : "Off";
    return "Core default";
  }
  if (value === null) return "No cap";
  if (typeof value === "number" || typeof value === "string") return String(value);
  return def.allowEmptyNull ? "No cap" : "Core default";
}

function buildEdgeStoredBody(
  currentStored: Record<string, unknown>,
  edgeId: string,
  editedName: string | null,
  editedKey: string | null,
  baseOverrides: EdgeOverrideMap,
  draftOverrides: EdgeOverrideMap,
  validatedValues: EdgeValidatedValues,
): EdgeDef {
  let out: Record<string, unknown> = structuredClone(currentStored);
  out.id = edgeId;
  if (editedName !== null) out.name = editedName;
  if (editedKey !== null) out.key = editedKey;
  // Core always manages logging.retention_h from retention.short_term.
  deleteEdgePath(out, "logging.retention_h");

  for (const def of ALL_EDGE_SETTINGS) {
    const before = baseOverrides[def.path];
    const after = draftOverrides[def.path];
    if (before === after) continue;
    if (after === undefined) {
      deleteEdgePath(out, def.path);
    } else {
      out = put(out, def.path, validatedValues[def.path]);
    }
  }
  return out;
}

interface EdgeDraft {
  baseRevision: string | null;
  baseStored: Record<string, unknown>;
  baseOverrides: EdgeOverrideMap;
  name: string;
  key: string;
  overrides: EdgeOverrideMap;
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
  const profilesQuery = useEntities("profiles");
  const lookupProvidersQuery = useEntities("lookup-providers");
  const edgeId = edge.id ?? "";
  const loadedStored = useMemo(() => (isPlainObject(resolved.stored) ? resolved.stored : {}), [resolved.stored]);
  const loadedInherited = useMemo(
    () => (isPlainObject(resolved.inherited) ? resolved.inherited : {}),
    [resolved.inherited],
  );
  const loadedRevision = resolved.revision ?? null;
  const effective = useMemo<EdgeView>(
    () => (isPlainObject(resolved.effective) ? resolved.effective : edge),
    [resolved.effective, edge],
  );
  const initName = effective.name || "";
  const initKey = effective.key || "";
  const initOverrides = useMemo(() => extractStoredOverrides(loadedStored), [loadedStored]);

  const [draft, setDraft] = useState<EdgeDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string | null>(null);
  const [conflictLatestKey, setConflictLatestKey] = useState<string | null>(null);
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [keyConfirm, setKeyConfirm] = useState<KeyReplaceConfirmState | null>(null);
  // While the sign-in screen shows, drop the confirmation, including one a save still in flight asks for.
  const active = useShellOverlay();
  if (!active && keyConfirm !== null) setKeyConfirm(null);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    for (const group of EDGE_SETTING_GROUPS) {
      initial[group.title] =
        Boolean(group.defaultOpen) || group.settings.some((s) => initOverrides[s.path] !== undefined);
    }
    return initial;
  });
  const savingRef = useRef(false);

  const dirty =
    draft !== null &&
    (draft.name !== initName || draft.key !== initKey || overridesDiffer(initOverrides, draft.overrides));
  // Without a difference from what is loaded there is no draft: the next edit starts from there, not from an
  // older base.
  if (draft !== null && !dirty) setDraft(null);

  function ensureDraft(prev: EdgeDraft | null): EdgeDraft {
    return (
      prev ?? {
        baseRevision: loadedRevision,
        baseStored: loadedStored,
        baseOverrides: { ...initOverrides },
        name: initName,
        key: initKey,
        overrides: { ...initOverrides },
      }
    );
  }

  function patchIdentity(patch: Partial<Pick<EdgeDraft, "name" | "key">>) {
    setSaveError("");
    setDraft((prev) => ({ ...ensureDraft(prev), ...patch }));
  }

  function setSettingOverride(path: string, value: EdgeOverrideDraftValue | undefined) {
    setSaveError("");
    setFieldErrors((prev) => {
      if (!Object.hasOwn(prev, path)) return prev;
      const next = { ...prev };
      Reflect.deleteProperty(next, path);
      return next;
    });
    setDraft((prev) => {
      const base = ensureDraft(prev);
      const nextOverrides: EdgeOverrideMap = { ...base.overrides };
      if (value === undefined) {
        Reflect.deleteProperty(nextOverrides, path);
      } else {
        nextOverrides[path] = value;
      }
      return { ...base, overrides: nextOverrides };
    });
  }

  const name = draft?.name ?? initName;
  const key = draft?.key ?? initKey;
  const currentOverrides = draft?.overrides ?? initOverrides;
  const { name: baseName, key: storedKey } = draft?.baseStored ?? loadedStored;
  const baseKey = typeof storedKey === "string" ? storedKey : "";

  const saveMutation = useEdgeMutation(
    edgeId,
    ({
      editedName,
      editedKey,
      validatedValues,
      baseRevision,
      baseStored,
      baseOverrides,
      draftOverrides,
      forceOverwrite,
      confirmedFromKey,
      mark,
    }: {
      editedName: string | null;
      editedKey: string | null;
      validatedValues: EdgeValidatedValues;
      baseRevision: string | null;
      baseStored: Record<string, unknown>;
      baseOverrides: EdgeOverrideMap;
      draftOverrides: EdgeOverrideMap;
      forceOverwrite: boolean;
      confirmedFromKey: string | null;
      mark: SessionMark;
    }) =>
      saveEdgeComposed(edgeId, async () => {
        const current = await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id: edgeId } } }));
        if (!session.stillSignedIn(mark)) throw new SessionEndedBeforeSave();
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
            editedKey !== null &&
            normalizeEdgeKey(editedKey) !== normalizeEdgeKey(currentKey) &&
            (!confirmedFromKey || normalizeEdgeKey(confirmedFromKey) !== normalizeEdgeKey(currentKey))
          ) {
            throw new KeyReplacementRequired(currentKey, editedKey);
          }
        }
        const body = buildEdgeStoredBody(
          current.stored,
          edgeId,
          editedName,
          editedKey,
          baseOverrides,
          draftOverrides,
          validatedValues,
        );
        return {
          body,
          revision: forceOverwrite ? (currentRevision ?? undefined) : (baseRevision ?? undefined),
        };
      }),
    () => {
      setConflict(null);
      setConflictLatestKey(null);
      setKeyConfirm(null);
      onSaved();
    },
  );

  function resetDraft() {
    setDraft(null);
    setFieldErrors({});
    setConflict(null);
    setConflictLatestKey(null);
    setSaveError("");
    setKeyConfirm(null);
  }

  function validateEdgeFields():
    | { ok: true; editedName: string | null; editedKey: string | null; values: EdgeValidatedValues }
    | { ok: false; errs: Record<string, string> } {
    const trimmedName = name.trim();
    const trimmedKey = key.trim();
    const errs: Record<string, string> = {};
    const values: EdgeValidatedValues = {};
    if (!trimmedName) errs.name = "Gateway name is required.";
    if (!KEY_RE.test(trimmedKey)) errs.key = "Enter a valid SHA256 fingerprint.";

    for (const def of ALL_EDGE_SETTINGS) {
      const ov = currentOverrides[def.path];
      if (ov === undefined) continue;
      if (def.kind === "bool") {
        values[def.path] = Boolean(ov);
        continue;
      }
      const parsed = validateEdgeIntField(String(ov), {
        label: def.label,
        min: def.min ?? 0,
        max: def.max ?? Number.MAX_SAFE_INTEGER,
        allowEmptyNull: def.allowEmptyNull,
        resetHint: !def.allowEmptyNull,
      });
      if (!parsed.ok) {
        errs[def.path] = parsed.error;
      } else {
        values[def.path] = parsed.value;
      }
    }

    if (Object.keys(errs).length > 0) return { ok: false, errs };
    return {
      ok: true,
      editedName: name === baseName || trimmedName === baseName ? null : trimmedName,
      editedKey: normalizeEdgeKey(trimmedKey) === normalizeEdgeKey(baseKey) ? null : trimmedKey,
      values,
    };
  }

  function handleSaveError(e: unknown, forceOverwrite: boolean) {
    if (e instanceof KeyReplacementRequired) {
      setConflictLatestKey(e.currentKey);
      setKeyConfirm({
        forceOverwrite,
        oldKey: e.currentKey,
        newKey: e.newKey,
        gatewayLabel: escapeControl(initName || edgeId),
      });
      return;
    }
    setKeyConfirm(null);
    if (e instanceof StaleEntity || isResourceConflict(e)) {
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
    if (fb.datasetReplaced) setConflict(null);
    if (Object.keys(fb.fields).length > 0) setFieldErrors(fb.fields);
    setSaveError(fb.message);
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
    if (!forceOverwrite && !baseRevision) {
      setSaveError("Gateway revision is unavailable; reload before saving.");
      setKeyConfirm(null);
      return;
    }
    savingRef.current = true;
    setSaving(true);
    const mark = session.mark();
    try {
      await saveMutation.mutateAsync({
        editedName: validated.editedName,
        editedKey: validated.editedKey,
        validatedValues: validated.values,
        baseRevision,
        baseStored: draft?.baseStored ?? loadedStored,
        baseOverrides: draft?.baseOverrides ?? initOverrides,
        draftOverrides: draft?.overrides ?? initOverrides,
        forceOverwrite,
        confirmedFromKey,
        mark,
      });
      setDraft(null);
    } catch (e) {
      // A save begun before the session ended asks nothing after it: a confirmation would reopen over sign-in.
      handleSaveError(session.stillSignedIn(mark) ? e : new SessionEndedBeforeSave(), forceOverwrite);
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
    // Core takes an ordinary save only while the gateway is as the draft found it.
    const baselineKey = forceOverwrite ? (conflictLatestKey ?? initKey) : baseKey;
    const newKey = validated.editedKey;
    if (baselineKey && newKey !== null && normalizeEdgeKey(newKey) !== normalizeEdgeKey(baselineKey)) {
      setKeyConfirm({
        forceOverwrite,
        oldKey: baselineKey,
        newKey,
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

  const syncVerdictMib = useMemo(
    () => verdictTotal(profilesQuery.data, lookupProvidersQuery.data),
    [profilesQuery.data, lookupProvidersQuery.data],
  );
  const verdictBudgetOverride = currentOverrides.verdict_budget_mib;
  const effectiveVerdictBudget = (() => {
    if (typeof verdictBudgetOverride === "string") {
      const parsed = validateEdgeIntField(verdictBudgetOverride, {
        label: "Lookup verdicts (MiB)",
        min: 1,
        max: 4_096,
      });
      if (parsed.ok && parsed.value !== null) return parsed.value;
    }
    const effVal = readEdgePath(effective, "verdict_budget_mib").value;
    return typeof effVal === "number" ? effVal : null;
  })();

  function renderEdgeSetting(def: EdgeSettingDef) {
    const inheritedEntry = readEdgePath(loadedInherited, def.path);
    const effectiveEntry = readEdgePath(effective, def.path);
    const baselineRaw = inheritedEntry.present ? inheritedEntry.value : effectiveEntry.value;
    const override = currentOverrides[def.path];
    const isOverridden = override !== undefined;
    const err = fieldErrors[def.path];

    let displayInput = "";
    if (isOverridden) {
      displayInput = String(override);
    } else if (typeof baselineRaw === "number" || typeof baselineRaw === "string") {
      displayInput = String(baselineRaw);
    }

    return (
      <InheritedField
        key={def.path}
        inline
        label={def.label}
        help={def.help}
        source="Picket default"
        baseline={formatEdgeSettingBaseline(def, baselineRaw)}
        reset={isOverridden ? () => setSettingOverride(def.path, undefined) : undefined}
      >
        {def.kind === "bool" ? (
          <Toggle
            inline
            label={def.label}
            value={isOverridden ? Boolean(override) : Boolean(baselineRaw)}
            onChange={(v) => setSettingOverride(def.path, v)}
          />
        ) : (
          <SettingInput
            aria-label={def.label}
            type="text"
            inputMode="numeric"
            placeholder={def.placeholder}
            value={displayInput}
            onChange={(e) => setSettingOverride(def.path, e.target.value)}
          />
        )}
        <FieldError message={err} />
      </InheritedField>
    );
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
        <ConflictBanner
          title="Gateway changed elsewhere"
          message={conflict}
          busy={busy}
          reloading={reloading}
          onReload={() => void handleReload()}
          onOverwrite={() => void requestSave(true)}
        />
      )}
      <InlineEdit
        dirty={dirty}
        unsaved={dirty && !saving}
        saving={busy}
        error={saveError}
        cancel={resetDraft}
        apply={() => requestSave(false)}
        submit="Apply Changes"
      >
        <Field label="Name" error={fieldErrors.name}>
          <SettingInput aria-label="Gateway name" value={name} onChange={(e) => patchIdentity({ name: e.target.value })} />
        </Field>
        <Field
          label="Key fingerprint"
          help="Change this only when the gateway gets a new key. Verify the fingerprint on the gateway with /data/picket/bin/current/picket-edge key. Once you confirm, Core disconnects the old session and rejects the old key."
          error={fieldErrors.key}
        >
          <SettingInput
            aria-label="Key fingerprint"
            value={key}
            onChange={(e) => patchIdentity({ key: e.target.value })}
          />
        </Field>
        {EDGE_SETTING_GROUPS.map((group) => {
          const groupHasError = group.settings.some((s) => Boolean(fieldErrors[s.path]));
          const isOpen = Boolean(openGroups[group.title]) || groupHasError;
          return (
            <details
              key={group.title}
              className="section edge-group"
              open={isOpen}
              onToggle={(e) => {
                const nextOpen = e.currentTarget.open;
                setOpenGroups((prev) =>
                  prev[group.title] === nextOpen ? prev : { ...prev, [group.title]: nextOpen },
                );
              }}
            >
              <summary>
                {group.title}
                <ChevronDown size={15} aria-hidden />
              </summary>
              <p>{group.description}</p>
              <div className="edge-fields">
                {group.settings.map(renderEdgeSetting)}
                {group.title === "Query log delivery" && (
                  <div className="meta-row">
                    <span>Retention set by Core</span>
                    <span>
                      {effective.logging?.retention_h != null
                        ? `${fmt(effective.logging.retention_h)} hours`
                        : "Managed by Core"}
                    </span>
                  </div>
                )}
                {group.title === "Memory" && syncVerdictMib !== null && (
                  <>
                    <div className="meta-row">
                      <span>Sync lookup providers RAM tier</span>
                      <span>{fmt(syncVerdictMib)} MiB</span>
                    </div>
                    {effectiveVerdictBudget !== null && syncVerdictMib > effectiveVerdictBudget && (
                      <Note severity="warning" title="Lookup verdict memory budget exceeded">
                        <p>
                          Profiles check sync lookup providers taking {fmt(syncVerdictMib)} MiB of RAM tier, above this
                          gateway’s Lookup verdicts budget of {fmt(effectiveVerdictBudget)} MiB.
                        </p>
                      </Note>
                    )}
                  </>
                )}
              </div>
            </details>
          );
        })}
      </InlineEdit>
      <Dialog.Root
        open={active && keyConfirm !== null}
        onOpenChange={(open) => {
          if (!open && !saving) setKeyConfirm(null);
        }}
      >
        <Dialog.Portal>
          <Dialog.Backdrop className="scrim" />
          <Dialog.Popup className="popup editor" finalFocus={active ? undefined : false}>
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

/**
 * How a gateway recognises its console: by the console's own certificate (pasted, or its fingerprint), or by the
 * trust store that holds its authority. "ca" without a store means the public authorities: nobody chooses that here
 * any more, but a controller saved so keeps it.
 */
interface ControllerTrust {
  by: "pem" | "ca";
  value: string;
}

/** Only the fields edited here; the others follow the saved controller. */
interface ControllerDraft {
  baseRevision: string;
  url?: string;
  secretName?: string;
  trust?: ControllerTrust;
}

interface ControllerWrite {
  body: ControllerBody;
  /** The fields of `body` edited here: an overwrite puts them on top of the current controller. */
  edits: Partial<ControllerBody>;
  baseRevision: string;
}

interface ControllerReplaceConfirmState extends ControllerWrite {
  forceOverwrite: boolean;
  baseline: ControllerView;
}

class ControllerReplacementRequired extends Error {
  readonly currentController: ControllerView;
  readonly body: ControllerBody;
  constructor(currentController: ControllerView, body: ControllerBody) {
    super("Confirm replacing the UniFi controller before saving.");
    this.currentController = currentController;
    this.body = body;
  }
}

function applyControllerEdits(current: ControllerView, edits: Partial<ControllerBody>): ControllerBody {
  return {
    url: current.url,
    api_key_secret: current.api_key_secret,
    trust_store: current.trust_store ?? null,
    pin_sha256: current.pin_sha256 ?? null,
    refresh_s: current.refresh_s,
    max_age_s: current.max_age_s,
    ...edits,
  };
}

const PUBLIC_AUTHORITIES = "Public certificate authorities";

const sameTrust = (a: ControllerTrust, b: ControllerTrust) => a.by === b.by && a.value === b.value;

/** Core takes a trust store or a pin, never both. */
const controllerTrustBody = (by: ControllerTrust["by"], value: string | null) => ({
  trust_store: by === "ca" ? value || null : null,
  pin_sha256: by === "pem" ? value : null,
});

/** Core names the field it refuses at the start of its message. */
function refusedControllerField(e: unknown): Record<string, string> {
  const named =
    e instanceof ApiError && e.status === 422
      ? /^(url|api_key_secret|trust_store|pin_sha256): (.+)$/s.exec(e.message)
      : null;
  return named?.[1] && named[2] ? { [named[1]]: named[2] } : {};
}

function formatControllerTrustLabel(
  trustStore: string | null | undefined,
  pinSha256: string | null | undefined,
): string {
  if (trustStore) return trustStore;
  if (pinSha256) return `Certificate ${pinSha256.slice(0, 12)}…`;
  return PUBLIC_AUTHORITIES;
}

function parseControllerOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    if (parsed.pathname !== "" && parsed.pathname !== "/") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

async function prepareControllerOverwrite(
  edgeId: string,
  write: ControllerWrite,
  confirmedBaseline: ControllerView | null,
): Promise<{ submitBody: ControllerBody; revision: string }> {
  const latestList = await unwrap(client.GET("/api/ui/v1/unifi/controllers"));
  const latest = latestList.find((c) => c.edge === edgeId);
  if (!latest) return { submitBody: write.body, revision: "new" };
  const body = applyControllerEdits(latest, write.edits);
  const changesGen = isControllerGenerationChange(
    {
      url: body.url,
      api_key_secret: body.api_key_secret,
      trust_store: body.trust_store ?? null,
      pin_sha256: body.pin_sha256 ?? null,
    },
    latest,
  );
  const alreadyConfirmed =
    confirmedBaseline?.generation === latest.generation &&
    confirmedBaseline.updated_at === latest.updated_at;
  if (changesGen && !alreadyConfirmed) {
    throw new ControllerReplacementRequired(latest, body);
  }
  return {
    submitBody: body,
    revision: `${latest.generation}@${latest.updated_at}`,
  };
}

function buildControllerTrustOptions(
  stores: ReadonlyArray<{ id: string; name?: string | null }> | undefined,
  storesLoaded: boolean,
  trustStore: string,
  savedWithPublic: boolean,
): { options: Array<{ value: string; label: string }>; savedStoreMissing: boolean } {
  const loaded = (stores ?? []).map((s) => ({
    value: s.id,
    label: escapeControl(s.name || s.id),
  }));
  const isCustomOrMissing = Boolean(trustStore && !loaded.some((o) => o.value === trustStore));
  const savedStoreMissing = storesLoaded && isCustomOrMissing;
  const options = [{ value: "", label: savedWithPublic ? PUBLIC_AUTHORITIES : "Select a trust store" }];
  if (isCustomOrMissing) {
    options.push({
      value: trustStore,
      label: savedStoreMissing ? `${escapeControl(trustStore)} (unavailable)` : escapeControl(trustStore),
    });
  }
  options.push(...loaded);
  return { options, savedStoreMissing };
}

function buildControllerSecretOptions(
  secrets: ReadonlyArray<{
    name: string;
    display_name?: string | null;
    source?: string;
    source_unavailable?: boolean;
  }> | undefined,
  secretName: string,
): Array<{ value: string; label: string }> {
  const secretOptions = (secrets ?? [])
    .filter(isSelectableSecret)
    .map((s) => ({
      value: s.name,
      label: escapeControl(secretDisplayName(s)),
    }));
  if (secretName && !secretOptions.some((o) => o.value === secretName)) {
    const existing = secrets?.find((s) => s.name === secretName);
    const suffix = existing?.source_unavailable ? " (source unavailable)" : " (missing)";
    const label = secrets === undefined ? escapeControl(secretName) : `${escapeControl(secretName)}${suffix}`;
    return [{ value: secretName, label }, ...secretOptions];
  }
  return [{ value: "", label: "Select secret…" }, ...secretOptions];
}

function ControllerChangeEffect({ addressOnly }: Readonly<{ addressOnly: boolean }>) {
  return addressOnly ? (
    <>
      If the same console answers at the new address, network assignments and policies stay in force. If another one
      does, or Core never saw this console's gateway, Core clears prior controller reads and suspends them until you
      confirm them again in Networks.
    </>
  ) : (
    <>
      Changing the API key secret or certificate trust starts a new controller generation. Core clears prior controller
      reads and suspends existing network assignments and policies until you confirm them again in Networks after the
      first complete read.
    </>
  );
}

function ControllerReplaceDialog({
  replaceConfirm,
  saving,
  onClose,
  onConfirm,
}: Readonly<{
  replaceConfirm: ControllerReplaceConfirmState | null;
  saving: boolean;
  onClose: () => void;
  onConfirm: (state: ControllerReplaceConfirmState) => void;
}>) {
  const active = useShellOverlay();
  const addressOnly =
    replaceConfirm !== null && !isControllerTrustChange(replaceConfirm.body, replaceConfirm.baseline);
  return (
    <Dialog.Root
      open={active && replaceConfirm !== null}
      onOpenChange={(open) => {
        if (!open && !saving) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor" finalFocus={active ? undefined : false}>
          <div className="editor-head">
            <Dialog.Title>{addressOnly ? "Change the console's address?" : "Replace UniFi controller?"}</Dialog.Title>
            <Dialog.Close className="icon" aria-label="Close dialog" disabled={saving}>
              <X />
            </Dialog.Close>
          </div>
          {replaceConfirm && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                e.stopPropagation();
                onConfirm(replaceConfirm);
              }}
            >
              <p>
                <ControllerChangeEffect addressOnly={addressOnly} />
              </p>
              <FactList
                rows={[
                  { label: "Current console URL", value: <code>{escapeControl(replaceConfirm.baseline.url)}</code> },
                  { label: "Proposed console URL", value: <code>{escapeControl(replaceConfirm.body.url)}</code> },
                  {
                    label: "API key secret",
                    value: `${escapeControl(replaceConfirm.baseline.api_key_secret)} → ${escapeControl(replaceConfirm.body.api_key_secret)}`,
                  },
                  {
                    label: "Console certificate",
                    value: `${escapeControl(formatControllerTrustLabel(replaceConfirm.baseline.trust_store, replaceConfirm.baseline.pin_sha256))} → ${escapeControl(formatControllerTrustLabel(replaceConfirm.body.trust_store, replaceConfirm.body.pin_sha256))}`,
                  },
                ]}
              />
              <div className="editor-footer">
                <Dialog.Close className="secondary action" disabled={saving}>
                  Cancel
                </Dialog.Close>
                <button type="submit" className="primary action destructive" disabled={saving}>
                  {addressOnly ? "Change address" : "Replace controller"}
                </button>
              </div>
            </form>
          )}
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** What a gateway recognises the saved console by. Nothing saved counts as a certificate that is still to be entered. */
function savedControllerTrust(controller: ControllerView | undefined): ControllerTrust {
  const pin = controller?.pin_sha256 ?? "";
  return controller && !pin ? { by: "ca", value: controller.trust_store ?? "" } : { by: "pem", value: pin };
}

/** The pin that is entered: a certificate, which takes a moment to read, or its fingerprint. None where a CA is chosen. */
function useConsolePin(trust: ControllerTrust): {
  /** The text holds a certificate that isn't read yet. */
  pending: boolean;
  /** Of the certificate in the text. */
  fingerprint?: string | null;
  error?: string | null;
  pin: string | null;
} {
  const text = trust.by === "pem" ? trust.value : "";
  const [preview, setPreview] = useState<{ raw: string; pin: string | null; error: string | null } | null>(null);

  useEffect(() => {
    const trimmed = text.trim();
    if (!trimmed.includes("-----BEGIN")) return;
    let cancelled = false;
    void resolveControllerPin(trimmed).then((result) => {
      if (cancelled) return;
      if (result.ok) {
        setPreview({ raw: text, pin: result.pin, error: null });
      } else {
        setPreview({ raw: text, pin: null, error: result.error });
      }
    });
    return () => {
      cancelled = true;
    };
  }, [text]);

  const trimmed = text.trim();
  if (!trimmed.includes("-----BEGIN")) return { pending: false, pin: normalizeSha256Pin(trimmed) ?? (trimmed.toLowerCase() || null) };
  if (preview?.raw !== text) return { pending: true, pin: null };
  return { pending: false, fingerprint: preview.pin, error: preview.error, pin: preview.pin };
}

/** How the gateway recognises its console: by the certificate itself, or by an authority. */
function ConsoleCertificateField({
  trust,
  savedPin,
  savedWithPublic,
  fingerprint,
  error,
  onSwitch,
  onEditPem,
  onChooseStore,
  onCreateStore,
}: Readonly<{
  trust: ControllerTrust;
  savedPin: string;
  savedWithPublic: boolean;
  /** Of the certificate that is pasted. */
  fingerprint: string | null | undefined;
  error: string | null | undefined;
  onSwitch: (by: ControllerTrust["by"]) => void;
  onEditPem: (text: string) => void;
  onChooseStore: (id: string) => void;
  onCreateStore: (request: Dependency) => void;
}>) {
  const storesQuery = useEntities("trust-stores");
  const { options: storeOptions, savedStoreMissing } = buildControllerTrustOptions(
    storesQuery.data,
    storesQuery.isSuccess,
    trust.by === "ca" ? trust.value : "",
    savedWithPublic,
  );
  return (
    <Field
      label="Console certificate"
      help="How the gateway recognises the console. PEM accepts exactly this certificate, whatever its name and dates. CA accepts a valid certificate for the console URL from an authority in the trust store."
      error={error}
      action={
        <fieldset className="segments" aria-label="Certificate type">
          <button type="button" aria-pressed={trust.by === "pem"} onClick={() => onSwitch("pem")}>
            PEM
          </button>
          <button type="button" aria-pressed={trust.by === "ca"} onClick={() => onSwitch("ca")}>
            CA
          </button>
        </fieldset>
      }
    >
      {trust.by === "pem" ? (
        <>
          <textarea
            aria-label="Console certificate"
            rows={3}
            value={trust.value}
            placeholder="Paste the console’s certificate (PEM) or its SHA-256 fingerprint"
            onChange={(e) => onEditPem(e.target.value)}
          />
          {fingerprint && (
            <small style={{ overflowWrap: "anywhere" }}>
              Saved as its SHA-256 fingerprint: <code>{fingerprint}</code>
            </small>
          )}
          {savedPin && trust.value === savedPin && <small>The saved certificate, as its SHA-256 fingerprint.</small>}
        </>
      ) : (
        <>
          <Choice
            label="Console certificate"
            value={trust.value}
            options={storeOptions}
            create={{ page: "stores", open: onCreateStore }}
            onChange={onChooseStore}
          />
          {storesQuery.error && (
            <ReadErrorNote
              title="Could not load trust stores"
              error={storesQuery.error}
              retrying={storesQuery.isFetching}
              onRetry={() => void storesQuery.refetch()}
            />
          )}
          {savedStoreMissing && (
            <Note severity="warning" title="Saved trust store unavailable">
              <p>
                Trust store <code>{escapeControl(trust.value)}</code> is not in the current trust store list. It stays
                visible here; saving changes to this controller requires selecting an available trust store or the
                console’s own certificate.
              </p>
            </Note>
          )}
        </>
      )}
    </Field>
  );
}

function ControllerSettingsForm({
  edgeId,
  controller,
  unifiStatus,
  staleError,
  retryingControllers,
  onReloadControllers,
  onSaved,
  go,
}: Readonly<{
  edgeId: string;
  controller: ControllerView | undefined;
  unifiStatus: UnifiEdgeStatus | undefined;
  staleError?: unknown;
  retryingControllers?: boolean;
  onReloadControllers: () => Promise<void>;
  onSaved: () => void;
  go: Go;
}>) {
  const secretsQuery = useSecrets();
  const saveController = useSaveController();

  const savedUrl = controller?.url ?? "";
  const savedSecretName = controller?.api_key_secret ?? "";
  const savedPin = controller?.pin_sha256 ?? "";
  const savedTrust = savedControllerTrust(controller);
  const savedWithPublic = savedTrust.by === "ca" && !savedTrust.value;
  const currentRevision = controller ? `${controller.generation}@${controller.updated_at}` : "new";

  const [draft, setDraft] = useState<ControllerDraft | null>(null);
  // What was entered on the side that isn't chosen now. It is never saved, only shown again on switching back.
  const [otherTrust, setOtherTrust] = useState<ControllerTrust | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string | null>(null);
  const [conflictLatest, setConflictLatest] = useState<ControllerView | null>(null);
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [nestedReq, setNestedReq] = useState<Dependency | null>(null);
  const [replaceConfirm, setReplaceConfirm] = useState<ControllerReplaceConfirmState | null>(null);
  // While the sign-in screen shows, drop the confirmation, including one a save still in flight asks for.
  const active = useShellOverlay();
  if (!active && replaceConfirm !== null) setReplaceConfirm(null);
  const savingRef = useRef(false);

  function patchDraft(patch: Partial<Omit<ControllerDraft, "baseRevision">>) {
    setSaveError("");
    setFieldErrors((prev) => {
      const next = { ...prev };
      if (patch.url !== undefined) Reflect.deleteProperty(next, "url");
      if (patch.secretName !== undefined) Reflect.deleteProperty(next, "api_key_secret");
      if (patch.trust !== undefined) Reflect.deleteProperty(next, "trust_store");
      return next;
    });
    setDraft((prev) => {
      const next = { ...prev, ...patch };
      // A field typed back to what is saved is not an edit.
      return {
        baseRevision: prev?.baseRevision ?? currentRevision,
        url: next.url === savedUrl ? undefined : next.url,
        secretName: next.secretName === savedSecretName ? undefined : next.secretName,
        trust: next.trust && sameTrust(next.trust, savedTrust) ? undefined : next.trust,
      };
    });
  }

  function switchTrust(by: ControllerTrust["by"]) {
    if (by === trust.by) return;
    setOtherTrust(draft?.trust ?? null);
    const unedited = savedTrust.by === by ? savedTrust : { by, value: "" };
    patchDraft({ trust: otherTrust?.by === by ? otherTrust : unedited });
  }

  function editPem(value: string) {
    if (holdsPrivateKey(value)) {
      setFieldErrors((prev) => ({ ...prev, pin_sha256: PRIVATE_KEY_DISCARDED }));
      return;
    }
    clearPinError();
    patchDraft({ trust: { by: "pem", value } });
  }

  // Switching to CA and back keeps it: the form still has to say that a pasted certificate was discarded.
  const clearPinError = () => setFieldErrors((prev) => omitKey(prev, "pin_sha256"));

  const url = draft?.url ?? savedUrl;
  const secretName = draft?.secretName ?? savedSecretName;
  const trust = draft?.trust ?? savedTrust;

  const entered = useConsolePin(trust);

  const dirty =
    draft !== null && (url !== savedUrl || secretName !== savedSecretName || !sameTrust(trust, savedTrust));
  // Without a difference from what is loaded there is no draft: the next edit starts from there, not from an
  // older revision.
  if (draft !== null && !dirty) setDraft(null);

  const edited = {
    url: parseControllerOrigin(url) ?? url.trim(),
    api_key_secret: secretName.trim(),
    ...controllerTrustBody(trust.by, trust.by === "ca" ? trust.value : entered.pin),
  };
  const isGenerationEdit = Boolean(
    controller && !entered.pending && isControllerGenerationChange(edited, controller),
  );
  const isAddressEdit = Boolean(isGenerationEdit && controller && !isControllerTrustChange(edited, controller));

  function resetDraft() {
    setDraft(null);
    setOtherTrust(null);
    setFieldErrors({});
    setConflict(null);
    setConflictLatest(null);
    setSaveError("");
    setReplaceConfirm(null);
  }

  async function validateControllerDraft(): Promise<
    | { ok: true; write: ControllerWrite }
    | { ok: false; errs: Record<string, string> }
  > {
    const errs: Record<string, string> = {};
    const parsedUrl = parseControllerOrigin(url);
    if (!url.trim()) {
      errs.url = "Enter the UniFi console HTTPS URL.";
    } else if (!parsedUrl) {
      errs.url = "Console URL must be https://host[:port] with no path, query, or credentials.";
    }
    if (!secretName.trim()) errs.api_key_secret = "Select or create the stored API key secret.";
    let trustValue: string | null = trust.value || null;
    if (trust.by === "pem") {
      const pinResult = await resolveControllerPin(trust.value);
      if (!pinResult.ok) errs.pin_sha256 = pinResult.error;
      else if (!pinResult.pin) errs.pin_sha256 = "Paste the console's certificate or its SHA-256 fingerprint, or choose CA.";
      else trustValue = pinResult.pin;
    } else if (!trustValue && !savedWithPublic) {
      errs.trust_store = "Select a trust store.";
    }
    if (Object.keys(errs).length > 0 || !parsedUrl) return { ok: false, errs };
    const body: ControllerBody = {
      url: parsedUrl,
      api_key_secret: secretName.trim(),
      ...controllerTrustBody(trust.by, trustValue),
      // Follow Core's system timing defaults for new controllers while preserving saved timings on edits.
      ...(controller
        ? {
            refresh_s: controller.refresh_s,
            max_age_s: controller.max_age_s,
          }
        : {}),
    };
    const edits: Partial<ControllerBody> = {};
    if (draft?.url !== undefined) edits.url = body.url;
    if (draft?.secretName !== undefined) edits.api_key_secret = body.api_key_secret;
    if (draft?.trust !== undefined) {
      edits.trust_store = body.trust_store;
      edits.pin_sha256 = body.pin_sha256;
    }
    return { ok: true, write: { body, edits, baseRevision: draft?.baseRevision ?? currentRevision } };
  }

  function handleControllerSaveError(e: unknown, forceOverwrite: boolean, write: ControllerWrite) {
    if (e instanceof ControllerReplacementRequired) {
      setConflictLatest(e.currentController);
      setReplaceConfirm({ ...write, forceOverwrite, baseline: e.currentController, body: e.body });
      return;
    }
    setReplaceConfirm(null);
    if (isResourceConflict(e)) {
      const msg = errorMessage(e);
      setConflict(msg);
      setSaveError(msg);
      return;
    }
    const fb = mapWriteError(e);
    if (fb.datasetReplaced) setConflict(null);
    setFieldErrors({ ...refusedControllerField(e), ...fb.fields });
    setSaveError(fb.message);
  }

  async function executeSave(
    forceOverwrite: boolean,
    confirmedBaseline: ControllerView | null,
    write: ControllerWrite,
  ) {
    if (savingRef.current || reloading) return;
    const mark = session.mark();
    setFieldErrors({});
    setSaveError("");
    if (!forceOverwrite) setConflict(null);
    savingRef.current = true;
    setSaving(true);
    try {
      const prepared = forceOverwrite
        ? await prepareControllerOverwrite(edgeId, write, confirmedBaseline)
        : { submitBody: write.body, revision: write.baseRevision };
      if (!session.stillSignedIn(mark)) throw new SessionEndedBeforeSave();
      await saveController.mutateAsync({ edge: edgeId, body: prepared.submitBody, revision: prepared.revision });
      resetDraft();
      onSaved();
    } catch (e) {
      // A save begun before the session ended asks nothing after it: a confirmation would reopen over sign-in.
      handleControllerSaveError(session.stillSignedIn(mark) ? e : new SessionEndedBeforeSave(), forceOverwrite, write);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }

  async function requestSave(forceOverwrite: boolean) {
    if (savingRef.current || reloading) return;
    const mark = session.mark();
    // Said once more, so that nobody saves without the certificate that was pasted with the key.
    if (trust.by === "pem" && fieldErrors.pin_sha256 === PRIVATE_KEY_DISCARDED) {
      clearPinError();
      setSaveError(PRIVATE_KEY_DISCARDED);
      return;
    }
    setFieldErrors({});
    setSaveError("");
    const validated = await validateControllerDraft();
    // A request sent before the session ended asks nothing after it.
    if (!session.stillSignedIn(mark)) return;
    if (!validated.ok) {
      setFieldErrors(validated.errs);
      setSaveError("Fix the highlighted controller fields.");
      return;
    }
    const { write } = validated;
    const baseline = forceOverwrite ? (conflictLatest ?? controller) : controller;
    const body = forceOverwrite && baseline ? applyControllerEdits(baseline, write.edits) : write.body;
    if (
      baseline &&
      isControllerGenerationChange(
        {
          url: body.url,
          api_key_secret: body.api_key_secret,
          trust_store: body.trust_store ?? null,
          pin_sha256: body.pin_sha256 ?? null,
        },
        baseline,
      )
    ) {
      setReplaceConfirm({ ...write, forceOverwrite, baseline, body });
      return;
    }
    await executeSave(forceOverwrite, null, write);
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

  const choiceSecretOptions = buildControllerSecretOptions(secretsQuery.data, secretName);
  const busy = saving || reloading;
  const hasCustomTimings = Boolean(controller && (controller.refresh_s !== 300 || controller.max_age_s !== 86400));

  return (
    <Section title="UniFi controller">
      <p>
        Controller credentials stay in Secrets; enter only the secret reference, the console’s URL and its certificate
        here. Single-site controllers only.
      </p>
      <p>
        If Core runs on a host behind this gateway, add a UniFi ALLOW rule for Core’s DoT and DoH upstreams before you
        connect. Connecting arms the edge’s PicketEdge:DNS-Ext:* and PicketEdge:DNS-App:* policies, which otherwise
        block them (<code>docs/unifi-controller.md</code>, “First connection”).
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
      {!isGenerationEdit && <ControllerReadFeedbackNotes unifiStatus={unifiStatus} controller={controller} go={go} />}
      {dirty && isGenerationEdit && (
        <Note
          severity="warning"
          title={
            isAddressEdit ? "The same console must answer there" : "Controller replacement starts a new generation"
          }
        >
          <p>
            <ControllerChangeEffect addressOnly={isAddressEdit} />
          </p>
        </Note>
      )}
      {conflict && (
        <ConflictBanner
          title="Controller changed elsewhere"
          message={conflict}
          busy={busy}
          reloading={reloading}
          onReload={() => void handleReload()}
          onOverwrite={() => void requestSave(true)}
        />
      )}
      <InlineEdit
        dirty={dirty}
        saving={busy}
        error={saveError}
        cancel={resetDraft}
        apply={() => requestSave(false)}
        submit="Save controller"
      >
        <Field label="Console URL" error={fieldErrors.url} help="The address of the UniFi console as the gateway reaches it, with https and, if it is not 443, the port.">
          <SettingInput
            aria-label="Console URL"
            value={url}
            placeholder="https://192.168.1.1"
            onChange={(e) => patchDraft({ url: e.target.value })}
          />
        </Field>
        <Field label="API key secret name" error={fieldErrors.api_key_secret} help="The secret that holds an API key you made for Picket on the UniFi console.">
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
        </Field>
        <ConsoleCertificateField
          trust={trust}
          savedPin={savedPin}
          savedWithPublic={savedWithPublic}
          fingerprint={entered.fingerprint}
          error={trust.by === "pem" ? fieldErrors.pin_sha256 || entered.error : fieldErrors.trust_store}
          onSwitch={switchTrust}
          onEditPem={editPem}
          onChooseStore={(value) => patchDraft({ trust: { by: "ca", value } })}
          onCreateStore={setNestedReq}
        />
        <p className="muted">
          {hasCustomTimings && controller
            ? `Saved timings: refresh every ${fmt(controller.refresh_s)} s · assignment max age ${fmt(controller.max_age_s)} s (preserved on save).`
            : "Refresh interval and assignment expiry use Core system defaults."}
        </p>
      </InlineEdit>
      <ControllerReplaceDialog
        replaceConfirm={replaceConfirm}
        saving={saving}
        onClose={() => setReplaceConfirm(null)}
        onConfirm={(state) => void executeSave(state.forceOverwrite, state.baseline, state)}
      />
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
  const manualCleanup = ownership !== "automatic" || item.dismissible;
  const marker = item.marker || undefined;
  const canDismiss = Boolean(marker) && (ownership === "manual_dismissible" || item.dismissible);
  const networkLabel = escapeControl(item.network);
  const detailText = item.error?.detail ? escapeControl(item.error.detail) : null;
  let statusParagraph: string;
  if (manualCleanup) {
    statusParagraph = detailText ?? "Picket cannot verify or remove this rule automatically on the current controller.";
  } else {
    statusParagraph = detailText
      ? `Picket still owns this rule and will remove it automatically. ${detailText}`
      : "Picket still owns this rule and will remove it automatically.";
  }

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
      <p>{statusParagraph}</p>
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

function formatDeleteRedirects(
  policiesQuery: UseQueryResult<PolicyRow[]>,
  summary: EdgePolicyDeleteSummary | null,
): ReactNode {
  if (!summary) {
    return policiesQuery.error ? "Unknown (could not load network policies)" : <Loading layout="text">Loading redirect status…</Loading>;
  }
  const stale = Boolean(policiesQuery.error);
  if (summary.redirected.length === 0) {
    return stale ? "None in last loaded read (refresh failed)" : "None";
  }
  const items = summary.redirected
    .map((r) => `${escapeControl(r.label)} (${escapeControl(r.familySummary)})`)
    .join("; ");
  return stale ? `${items} (stale — last loaded)` : items;
}

function formatDeleteCleanup(
  policiesQuery: UseQueryResult<PolicyRow[]>,
  summary: EdgePolicyDeleteSummary | null,
): ReactNode {
  if (!summary) {
    return policiesQuery.error ? "Unknown (could not load cleanup status)" : <Loading layout="text">Loading cleanup status…</Loading>;
  }
  const stale = Boolean(policiesQuery.error);
  if (summary.cleanupEntries.length === 0 && summary.incompleteNat.length === 0) {
    return stale ? "No pending NAT cleanup in last loaded read (refresh failed)" : "No pending NAT cleanup";
  }
  const parts = [
    ...summary.cleanupEntries.map((c) => {
      const detail = c.code ? ` · ${escapeControl(c.code)}` : "";
      return `${escapeControl(c.networkLabel)} (${c.family} cleanup pending${detail})`;
    }),
    ...summary.incompleteNat.map((n) => `${escapeControl(n.networkLabel)} (${n.family} ${escapeControl(n.state)})`),
  ];
  const text = parts.join("; ");
  return stale ? `${text} (stale — last loaded)` : text;
}

function formatMissingLease(
  stale: boolean,
  controllersQuery: UseQueryResult<ControllerView[]>,
  controller: ControllerView | undefined,
): ReactNode {
  if (controllersQuery.data === undefined) {
    return controllersQuery.error ? "Unknown (could not load UniFi controller)" : <Loading layout="text">Loading controller status…</Loading>;
  }
  if (controller) {
    return stale ? "Unknown (refresh failed)" : "No active lease (awaiting complete controller read)";
  }
  return stale ? "No active lease in last loaded read (refresh failed)" : "No active lease";
}

function formatDeleteLease(
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>,
  controllersQuery: UseQueryResult<ControllerView[]>,
  unifiStatus: UnifiEdgeStatus | undefined,
  controller: ControllerView | undefined,
): ReactNode {
  if (unifiStatusQuery.data === undefined) {
    return unifiStatusQuery.error ? "Unknown (could not load UniFi status)" : <Loading layout="text">Loading lease status…</Loading>;
  }
  const stale = Boolean(unifiStatusQuery.error);
  const leaseDeadline = unifiStatus?.lease_expires_at ?? null;
  if (leaseDeadline) {
    return (
      <>
        {timestamp(leaseDeadline)} ({relativeTime(leaseDeadline)})
        {stale ? " · stale — last loaded" : ""}
      </>
    );
  }
  if (unifiStatus?.state === "expired") {
    return stale ? "Expired in last loaded read (refresh failed)" : "Expired (gateway refuses DNS)";
  }
  if (!unifiStatus) {
    return formatMissingLease(stale, controllersQuery, controller);
  }
  return stale ? "No active lease in last loaded read (refresh failed)" : "No active lease";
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
  const unifiStatus = unifiStatusQuery.data?.edges.find((e) => e.edge === edgeId);
  const controller = controllersQuery.data?.find((c) => c.edge === edgeId);

  const redirected = policiesSummary?.redirected ?? [];
  const redirectsValue = formatDeleteRedirects(policiesQuery, policiesSummary);
  const cleanupValue = formatDeleteCleanup(policiesQuery, policiesSummary);
  const leaseValue = formatDeleteLease(unifiStatusQuery, controllersQuery, unifiStatus, controller);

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
            inCard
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
              go.list();
              notify("Gateway deleted");
            } catch (e) {
              throw new Error(mapWriteError(e).message, { cause: e });
            }
          }}
        >
          <p>Core will forget the gateway and its controller inventory. Recorded queries remain in the log.</p>
          {hasUncertainDeleteStatus && (
            <Note
              severity="warning"
              title="Redirect, cleanup, or lease status could not be verified"
              action={
                <NoteRetry
                  label="Retry status reads"
                  onRetry={() => {
                    void policiesQuery.refetch();
                    void unifiStatusQuery.refetch();
                    void controllersQuery.refetch();
                  }}
                />
              }
            >
              <p>
                Some gateway policy or controller status reads are still loading, stale, or unavailable. Retry before
                deleting if you need to confirm there are no active redirects, pending NAT cleanups, or active leases.
              </p>
            </Note>
          )}
          <FactList
            rows={[
              { label: "Active DNS redirects & policies", value: redirectsValue },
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

function externalHealthTone(status: string | undefined): string {
  if (status === "ok") return "green";
  if (status === "repaired" || status === "stale") return "amber";
  return "red";
}

function apGuardTone(state: string | undefined): string {
  if (state === "deployed") return "green";
  return "red";
}

function ExternalHealthSection({ entries }: Readonly<{ entries: readonly ExternalHealthEntry[] }>) {
  if (entries.length === 0) return null;
  const failing = entries.filter((entry) => externalHealthTone(entry.status) !== "green").length;
  return (
    <StateRow
      title="External health checks"
      state={<State tone={failing ? "amber" : "green"}>{failing ? `${failing} not healthy` : "Healthy"}</State>}
      open={failing > 0}
    >
      <FactList
        rows={entries.map((entry): FactRow => {
          const name = entry.name ? escapeControl(entry.name) : "unknown";
          const statusWord = entry.status ? escapeControl(entry.status) : "unknown";
          const version = entry.version ? ` v${escapeControl(entry.version)}` : "";
          const summary = entry.summary ? ` — ${escapeControl(entry.summary)}` : "";
          const checkedAt = unixSecondsToIso(entry.checked_at_unix);
          const maxAge = formatMaxAge(entry.max_age_secs);
          return {
            label: name,
            value: (
              <>
                <State tone={externalHealthTone(entry.status)}>{statusWord}</State>
                {version}
                {summary}
                {checkedAt && (
                  <>
                    {" · "}checked {relativeTime(checkedAt)}
                    {maxAge ? ` (max age ${maxAge})` : ""}
                  </>
                )}
              </>
            ),
          };
        })}
      />
    </StateRow>
  );
}

function ApGuardRolloutSection({ status }: Readonly<{ status: EdgeStatusView }>) {
  const apGuards = Object.entries(typeof status.ap_guard === "object" ? status.ap_guard : {}).toSorted(([a], [b]) =>
    a.localeCompare(b),
  );
  if (apGuards.length === 0) return null;
  const failing = apGuards.filter(([, result]) => apGuardTone(result.state) !== "green").length;
  return (
    <StateRow
      title="AP guard"
      state={
        <State tone={failing ? "amber" : "green"}>
          {apGuards.length - failing} of {apGuards.length} deployed
        </State>
      }
      open={failing > 0}
    >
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
                {result.at ? <> · {relativeTime(result.at)}</> : null}
                {error}
              </>
            ),
          };
        })}
      />
    </StateRow>
  );
}

function formatConnectedClientDetail(client: UnifiClientView): string {
  if (!client.wired) return client.uplink?.essid || "Wireless";
  if (client.uplink?.port_name) return client.uplink.port_name;
  return client.uplink?.port == null ? "Wired" : `Port ${client.uplink.port}`;
}
function ConnectedClientsSection({
  device,
  go,
}: Readonly<{
  device: UnifiDeviceView;
  go: Go;
}>) {
  const clientsQuery = useUnifiClients(device.edge);
  const connected = useMemo(
    () => connectedClientsForDevice(device, clientsQuery.data),
    [device, clientsQuery.data],
  );
  const clientPage = useListPage(connected, "clients");
  if (clientsQuery.error && clientsQuery.data === undefined) {
    return (
      <Section title="Connected clients">
        <ReadErrorNote
          title="Could not load connected clients"
          error={clientsQuery.error}
          inCard
          retrying={clientsQuery.isFetching}
          onRetry={() => void clientsQuery.refetch()}
        />
      </Section>
    );
  }
  if (clientsQuery.isPending) {
    return (
      <Section title="Connected clients">
        <Loading>Loading connected clients…</Loading>
      </Section>
    );
  }
  if (connected.length === 0) return null;

  return (
    <Section title={`Connected clients (${fmt(connected.length)})`}>
      {clientPage.items.map((client) => {
        const label = escapeControl(client.name || client.hostname || client.ips?.[0] || client.mac || client.id || "Client");
        const connDetail = formatConnectedClientDetail(client);
        const meta = `${client.active ? "Online" : "Offline"} · ${escapeControl(connDetail)}`;
        return (
          <LinkRow
            key={unifiClientRowId(client)}
            go={go}
            page="clients"
            id={unifiClientRowId(client)}
            label={label}
            meta={meta}
            icon={<MonitorSmartphone size={16} />}
          />
        );
      })}
      {clientPage.pager}
    </Section>
  );
}
function DeviceProtectionSection({
  device,
  profiles,
  edgeUnifi,
  edgeOnline,
  statusLoading,
  statusError,
  statusRetrying,
  onRetryStatus,
  isGateway = false,
  go,
}: Readonly<{
  device: UnifiDeviceView;
  profiles: readonly ProfileDef[];
  edgeUnifi?: UnifiEdgeStatus;
  edgeOnline?: boolean;
  statusLoading?: boolean;
  statusError?: unknown;
  statusRetrying?: boolean;
  onRetryStatus?: () => void;
  isGateway?: boolean;
  go: Go;
}>) {
  const encryptedOff = useEncryptedDnsOff();
  const summary = summarizeDeviceProtection({
    device,
    edgeUnifi,
    edgeOnline,
    statusLoading,
    statusError,
    profiles,
  });
  const assignmentPending = Boolean(statusLoading) && !edgeUnifi;
  const named = summary.namedLabels.length > 0 ? summary.namedLabels.map(escapeControl).join(", ") : "None";
  const rows: FactRow[] = [
    {
      label: "Adoption",
      value: <State tone={summary.adoptionTone}>{summary.adoptionLabel}</State>,
    },
    {
      label: summary.isActiveOnGateway || assignmentPending ? "Default profile" : "Issued default profile",
      value: escapeControl(summary.ordinaryLabel),
    },
    ...(summary.ordinarySource ? [{ label: "Profile selection", value: escapeControl(summary.ordinarySource) }] : []),
    {
      label:
        summary.isActiveOnGateway || assignmentPending ? "Named DoH / DoT profiles" : "Issued named DoH / DoT profiles",
      value: encryptedOff ? <State tone="amber">Off</State> : named,
    },
    ...(summary.namedRefusal
      ? [{ label: "Named access refusal", value: escapeControl(summary.namedRefusal) }]
      : []),
    ...(isGateway ? [{ label: "Scope", value: GATEWAY_OWN_TRAFFIC_SCOPE }] : []),
  ];

  const state = assignmentPending ? (
    <Loading layout="text">Checking assignment…</Loading>
  ) : (
    <State tone={summary.statusTone}>{summary.statusLabel}</State>
  );
  const body = (
    <>
      {Boolean(statusError) && onRetryStatus && (
        <ReadErrorNote
          title={
            edgeUnifi
              ? "Showing last loaded gateway assignment status"
              : "Could not load gateway assignment status"
          }
          prefix={edgeUnifi ? "Could not refresh gateway assignment status: " : ""}
          error={statusError}
          retrying={Boolean(statusRetrying)}
          onRetry={onRetryStatus}
        />
      )}
      {summary.warnings.map((w) => (
        <Note key={`${w.title}:${w.detail}`} severity="warning" title={w.title}>
          <p>{escapeControl(w.detail)}</p>
        </Note>
      ))}
      <FactList rows={rows} />
      {encryptedOff && <EncryptedDnsOffHint go={go} />}
      {isGateway && <p>{GATEWAY_OWN_TRAFFIC_NOTE}</p>}
    </>
  );
  if (!isGateway) return <Section title="Protection" action={state}>{body}</Section>;
  return (
    <StateRow
      title="Protection of its own traffic"
      state={state}
      open={!assignmentPending && (summary.warnings.length > 0 || Boolean(statusError))}
    >
      {body}
    </StateRow>
  );
}

function EdgeOverviewBody({
  edgeId,
  displayName,
  online,
  edgeOnline,
  hasReported,
  status,
  unifiStatus,
  controller,
  controllersQuery,
  unifiStatusQuery,
  devicesPending,
  devices,
  gatewayDevice,
  gatewayWrites,
  allEdgeWrites,
  profiles,
  go,
}: Readonly<{
  devicesPending: boolean;
  devices: readonly UnifiDeviceView[] | undefined;
  edgeId: string;
  displayName: string;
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
  const openAlerts = useOpenAlerts().data;
  const { guardExternal, otherExternal } = partitionExternalHealth(status.external_health);

  return (
    <>
      <EdgeConditionsAndAlertsSection
        edgeId={edgeId}
        status={status}
        openAlerts={openAlerts}
        go={go}
      />
      {!hasReported && <CoreEnrolmentSection awaitingFirstReport go={go} />}
      <EdgeDnsFlushControls edgeId={edgeId} displayName={displayName} online={online} status={status} />
      <Section
        title="Status"
        action={
          <HeaderLink
            label="View logs"
            link={go.link("diagnostics", online ? diagEdgeRouteId(edgeId) : "core", online ? "" : edgeId)}
          />
        }
      >
        <FactList rows={[{ label: "Gateway ID", value: <CopyValue label="Copy gateway ID" value={edgeId} /> }]} />
        <EdgeSoftwareAndConfigurationRows
          edgeId={edgeId}
          online={online}
          hasReported={hasReported}
          status={status}
          openAlerts={openAlerts}
          go={go}
        />
        <GuardOverviewSection
          edgeId={edgeId}
          online={online}
          guard={status.guard}
          guardExternal={guardExternal}
          go={go}
        />
        <ExternalHealthSection entries={otherExternal} />
        <ApGuardRolloutSection status={status} />
        <DnsEndpointsSection endpoints={status.dns_endpoints} />
        <EdgeControllerSummarySection
          unifiStatus={unifiStatus}
          controller={controller}
          controllersQuery={controllersQuery}
          unifiStatusQuery={unifiStatusQuery}
          profiles={profiles}
          go={go}
        />
        {devicesPending && (
          <StateRow
            title="Protection of its own traffic"
            state={<Loading layout="text">Checking assignment…</Loading>}
            open={false}
          >
            {null}
          </StateRow>
        )}
        {gatewayDevice && (
          <DeviceProtectionSection
            device={gatewayDevice}
            profiles={profiles}
            edgeUnifi={unifiStatus}
            edgeOnline={edgeOnline}
            statusLoading={unifiStatusQuery.isPending}
            statusError={unifiStatusQuery.error}
            statusRetrying={unifiStatusQuery.isFetching}
            onRetryStatus={() => void unifiStatusQuery.refetch()}
            isGateway
            go={go}
          />
        )}
        <EdgeOperationalDetailsRow online={online} hasReported={hasReported} status={status} />
      </Section>
      {devicesPending && (
        <Section title="Connected clients">
          <Loading>Loading connected clients…</Loading>
        </Section>
      )}
      <GatewayNetworksSection edgeId={edgeId} go={go} />
      {gatewayDevice && <ConnectedDevicesSection device={gatewayDevice} devices={devices} go={go} />}
      {gatewayDevice && <ConnectedClientsSection device={gatewayDevice} go={go} />}
      <EquipmentTemporaryAccessSection
        edgeId={edgeId}
        gatewayLabel={displayName}
        edgeOnline={edgeOnline}
        hideWhenEmpty
        go={go}
      />
      <LiveReferences kind="edge" id={edgeId} go={go} showUsedBy={false} />
      <ConnectionNamesSection online={online} status={status} />
      <UnifiWriteHistorySection
        writes={gatewayWrites}
        allWrites={allEdgeWrites}
        edgeUnifi={unifiStatus}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />
    </>
  );
}

function GatewaySettingsLoading() {
  return <LoadingCards cards={[["Gateway settings", 12]]}>Loading gateway settings…</LoadingCards>;
}

function EdgeGatewaySettingsSlot({
  edgeId,
  edge,
  edgesQuery,
  resolvedQuery,
  onReloadResolved,
  onSaved,
}: Readonly<{
  edgeId: string;
  edge: EdgeView | undefined;
  edgesQuery: UseQueryResult<EdgeView[]>;
  resolvedQuery: UseQueryResult<ResolvedView>;
  onReloadResolved: () => Promise<void>;
  onSaved: () => void;
}>) {
  if (!edge) {
    if (edgesQuery.isPending || (!edgesQuery.error && !resolvedQuery.error)) {
      return <GatewaySettingsLoading />;
    }
    if (edgesQuery.error) {
      return (
        <ReadErrorNote
          severity="critical"
          title="Could not load gateways"
          error={edgesQuery.error}
          inCard
          retrying={edgesQuery.isFetching}
          onRetry={() => void edgesQuery.refetch()}
        />
      );
    }
    return (
      <ReadErrorNote
        severity="critical"
        title="Could not load gateway settings"
        error={resolvedQuery.error}
        inCard
        retrying={resolvedQuery.isFetching}
        onRetry={() => void resolvedQuery.refetch()}
      />
    );
  }
  if (resolvedQuery.isPending) return <GatewaySettingsLoading />;
  if (resolvedQuery.error && resolvedQuery.data === undefined) {
    return (
      <ReadErrorNote
        severity="critical"
        title="Could not load gateway settings"
        error={resolvedQuery.error}
        inCard
        retrying={resolvedQuery.isFetching}
        onRetry={() => void resolvedQuery.refetch()}
      />
    );
  }
  return (
    <EdgeSettingsForm
      key={`edge:${edgeId}`}
      edge={edge}
      resolved={resolvedQuery.data}
      staleError={resolvedQuery.error}
      retryingResolved={resolvedQuery.isFetching}
      onReloadResolved={onReloadResolved}
      onSaved={onSaved}
    />
  );
}

function EdgeControllerSettingsSlot({
  edgeId,
  controller,
  unifiStatus,
  controllersQuery,
  onReloadControllers,
  onSaved,
  go,
}: Readonly<{
  edgeId: string;
  controller: ControllerView | undefined;
  unifiStatus: UnifiEdgeStatus | undefined;
  controllersQuery: UseQueryResult<ControllerView[]>;
  onReloadControllers: () => Promise<void>;
  onSaved: () => void;
  go: Go;
}>) {
  if (controllersQuery.isPending) {
    return (
      <Section title="UniFi controller">
        <Loading layout="fields" rows={7} data-settings-loading="true">Loading UniFi controller…</Loading>
      </Section>
    );
  }
  if (controllersQuery.error && controllersQuery.data === undefined) {
    return (
      <Section title="UniFi controller">
        <ReadErrorNote
          title="Could not load UniFi controller"
          error={controllersQuery.error}
          inCard
          retrying={controllersQuery.isFetching}
          onRetry={() => void controllersQuery.refetch()}
        />
      </Section>
    );
  }
  return (
    <ControllerSettingsForm
      key={`controller:${edgeId}`}
      edgeId={edgeId}
      controller={controller}
      unifiStatus={unifiStatus}
      staleError={controllersQuery.error}
      retryingControllers={controllersQuery.isFetching}
      onReloadControllers={onReloadControllers}
      onSaved={onSaved}
      go={go}
    />
  );
}

function useSyncMissingEdge(
  edgeId: string,
  edge: EdgeView | undefined,
  confirmedMissing: boolean,
  edgesQuery: UseQueryResult<EdgeView[]>,
  statusQuery: UseQueryResult<EdgeStatusView>,
  resolvedQuery: UseQueryResult<ResolvedView>,
) {
  const missingSyncRef = useRef<string | null>(null);
  useEffect(() => {
    if (!edgesQuery.isSuccess || edge || confirmedMissing) {
      missingSyncRef.current = null;
      return;
    }
    // A read of the list under way can have the gateway: another one would cancel it, and so on without end.
    if (edgesQuery.isFetching) return;
    if (!statusQuery.isSuccess && !resolvedQuery.isSuccess) return;
    const syncKey = `${edgeId}:${edgesQuery.dataUpdatedAt}:${statusQuery.dataUpdatedAt}:${resolvedQuery.dataUpdatedAt}`;
    if (missingSyncRef.current === syncKey) return;
    missingSyncRef.current = syncKey;
    void edgesQuery.refetch();
    void statusQuery.refetch();
    void resolvedQuery.refetch();
  }, [edgeId, edge, confirmedMissing, edgesQuery, statusQuery, resolvedQuery]);
}

function EdgeInspectorOverviewTab({
  edgeId,
  displayName,
  conn,
  statusLoading,
  online,
  edgeOnline,
  hasReported,
  edge,
  status,
  unifiStatus,
  controller,
  edgesQuery,
  statusQuery,
  devicesQuery,
  controllersQuery,
  unifiStatusQuery,
  gatewayDevice,
  gatewayWrites,
  allEdgeWrites,
  profiles,
  go,
}: Readonly<{
  edgeId: string;
  displayName: string;
  conn: ReturnType<typeof connectionWords>;
  statusLoading: boolean;
  online: boolean;
  edgeOnline: boolean | undefined;
  hasReported: boolean;
  edge: EdgeView | undefined;
  status: EdgeStatusView | undefined;
  unifiStatus: UnifiEdgeStatus | undefined;
  controller: ControllerView | undefined;
  edgesQuery: UseQueryResult<EdgeView[]>;
  statusQuery: UseQueryResult<EdgeStatusView>;
  devicesQuery: UseQueryResult<UnifiDeviceView[]>;
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
  gatewayDevice: UnifiDeviceView | undefined;
  gatewayWrites: readonly WriteView[];
  allEdgeWrites: readonly WriteView[];
  profiles: readonly ProfileDef[];
  go: Go;
}>) {
  const hasDevices = devicesQuery.data !== undefined;
  return (
    <>
      <Identity
        icon={
          <DeviceArt
            device={{ name: displayName, is_gateway: true }}
            thumbnail={gatewayDevice?.icon}
            size={36}
            fallback={<Router size={22} />}
          />
        }
        title={displayName}
      >
        {statusLoading ? (
          <Loading layout="text">Loading gateway status…</Loading>
        ) : (
          <State tone={connectionBadgeTone(conn.tone)}>{conn.word}</State>
        )}
        {status?.last_seen && <> · {relativeTime(status.last_seen)}</>}
      </Identity>
      {edgesQuery.error && (
        <ReadErrorNote
          severity={edge ? "warning" : "critical"}
          title={edge ? "Showing last loaded gateway details" : "Could not load gateways"}
          prefix={edge ? "Could not refresh gateways: " : ""}
          error={edgesQuery.error}
          inCard={!edge}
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
          title={hasDevices ? "Showing last loaded UniFi device inventory" : "Could not load UniFi device inventory"}
          prefix={hasDevices ? "Could not refresh UniFi devices: " : ""}
          error={devicesQuery.error}
          retrying={devicesQuery.isFetching}
          onRetry={() => void devicesQuery.refetch()}
        />
      )}
      <StateRows key={edgeId}>
        {statusQuery.isPending && !status && (
          <Section title="Status">
            <FactList rows={[{ label: "Gateway ID", value: <CopyValue label="Copy gateway ID" value={edgeId} /> }]} />
            {["Software", "Configuration", "Picket Guard", "DNS endpoints", "UniFi controller"].map((title) => (
              <StateRow key={title} title={title} state={<Loading layout="text">Loading {title}…</Loading>} open={false}>
                {null}
              </StateRow>
            ))}
          </Section>
        )}
        {status && (
          <EdgeOverviewBody
            edgeId={edgeId}
            displayName={displayName}
            online={online}
            edgeOnline={edgeOnline}
            hasReported={hasReported}
            status={status}
            unifiStatus={unifiStatus}
            controller={controller}
            controllersQuery={controllersQuery}
            unifiStatusQuery={unifiStatusQuery}
            devicesPending={
              !gatewayDevice && (edgesQuery.isPending || (devicesQuery.isPending && Boolean(edge?.gateway_id)))
            }
            devices={devicesQuery.data}
            gatewayDevice={gatewayDevice}
            gatewayWrites={gatewayWrites}
            allEdgeWrites={allEdgeWrites}
            profiles={profiles}
            go={go}
          />
        )}
      </StateRows>
    </>
  );
}

function EdgeInspectorSettingsTab({
  edgeId,
  edge,
  edgeOnline,
  controller,
  unifiStatus,
  gatewayDevice,
  profiles,
  profilesPending,
  allEdgeWrites,
  edgesQuery,
  resolvedQuery,
  devicesQuery,
  controllersQuery,
  unifiStatusQuery,
  policiesQuery,
  writesQuery,
  onReloadResolved,
  onReloadControllers,
  notify,
  go,
}: Readonly<{
  edgeId: string;
  edge: EdgeView | undefined;
  edgeOnline: boolean | undefined;
  controller: ControllerView | undefined;
  unifiStatus: UnifiEdgeStatus | undefined;
  gatewayDevice: UnifiDeviceView | undefined;
  profiles: readonly ProfileDef[];
  profilesPending: boolean;
  allEdgeWrites: readonly WriteView[];
  edgesQuery: UseQueryResult<EdgeView[]>;
  resolvedQuery: UseQueryResult<ResolvedView>;
  devicesQuery: UseQueryResult<UnifiDeviceView[]>;
  controllersQuery: UseQueryResult<ControllerView[]>;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
  policiesQuery: UseQueryResult<PolicyRow[]>;
  writesQuery: UseQueryResult<WriteView[]>;
  onReloadResolved: () => Promise<void>;
  onReloadControllers: () => Promise<void>;
  notify: (msg: string) => void;
  go: Go;
}>) {
  const gatewayRename = useUnifiRename({
    kind: "device",
    target: gatewayDevice,
    writes: allEdgeWrites,
    edgeUnifi: unifiStatus,
    statusLoading: unifiStatusQuery.isPending,
    statusError: unifiStatusQuery.error,
    edgeOnline,
  });
  const gatewayWritesLoading = unifiStatusQuery.isPending || writesQuery.isPending;
  const hasDevices = devicesQuery.data !== undefined;
  return (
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
      <EdgeGatewaySettingsSlot
        edgeId={edgeId}
        edge={edge}
        edgesQuery={edgesQuery}
        resolvedQuery={resolvedQuery}
        onReloadResolved={onReloadResolved}
        onSaved={() => notify("Gateway settings saved")}
      />
      {edge && devicesQuery.error && (
        <Section title="UniFi device settings">
          <ReadErrorNote
            title={hasDevices ? "Showing last loaded UniFi device inventory" : "Could not load UniFi device inventory"}
            prefix={hasDevices ? "Could not refresh UniFi devices: " : ""}
            error={devicesQuery.error}
            retrying={devicesQuery.isFetching}
            onRetry={() => void devicesQuery.refetch()}
          />
        </Section>
      )}
      {edge?.gateway_id && devicesQuery.isPending && (
        <LoadingCards cards={[["UniFi device", 1], ["Gateway’s own profiles", 2]]}>
          Loading UniFi device settings…
        </LoadingCards>
      )}
      {edge && gatewayDevice && (
        <UnifiMemberSettings
          rename={gatewayRename}
          member={gatewayDevice}
          isGateway
          profiles={profiles}
          profilesLoading={profilesPending}
          writes={allEdgeWrites}
          edgeUnifi={unifiStatus}
          statusLoading={unifiStatusQuery.isPending}
          statusError={unifiStatusQuery.error}
          edgeOnline={edgeOnline}
        />
      )}
      {edge && (
        <EdgeControllerSettingsSlot
          edgeId={edgeId}
          controller={controller}
          unifiStatus={unifiStatus}
          controllersQuery={controllersQuery}
          onReloadControllers={onReloadControllers}
          onSaved={() => notify("UniFi controller saved")}
          go={go}
        />
      )}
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
  const edgeOnline = status?.online ?? edge?.status?.online;
  const online = edgeOnline ?? false;
  const lastSeen = status?.last_seen ?? edge?.status?.last_seen ?? null;
  const freshnessTarget = useMemo(
    () =>
      online && lastSeen
        ? [{ edge: edgeId, online: true, last_seen: lastSeen }]
        : [],
    [edgeId, online, lastSeen],
  );
  useReadAgainWhenSilent(freshnessTarget, { refreshList: true });
  const conn = connectionWords(edgeOnline, lastSeen);
  const hasReported = Boolean(lastSeen || online || status?.hello);
  const statusLoading = !hasReported && (statusQuery.isPending || edgesQuery.isPending);
  const displayName = escapeControl(edge?.name || status?.name || edgeId);

  const confirmedMissing = isNotFoundError(statusQuery.error) || isNotFoundError(resolvedQuery.error);
  useSyncMissingEdge(edgeId, edge, confirmedMissing, edgesQuery, statusQuery, resolvedQuery);

  if (confirmedMissing) {
    return (
      <InspectorShell title="Gateway not found" dismiss={dismiss}>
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
      </InspectorShell>
    );
  }

  async function reloadResolvedAndEdge() {
    const [resolvedResult] = await Promise.all([resolvedQuery.refetch(), edgesQuery.refetch()]);
    if (resolvedResult.error) throw resolvedResult.error;
  }

  async function renameGateway(name: string, from: string) {
    try {
      await saveEdgeComposed(edgeId, async () => {
        const current = await unwrap(client.GET("/api/ui/v1/edges/{id}/resolved", { params: { path: { id: edgeId } } }));
        if (!isPlainObject(current.stored)) {
          throw new Error("Core could not read what this gateway sets here, so it was not changed.");
        }
        checkRename(current.stored, name, from);
        return {
          body: buildEdgeStoredBody(current.stored, edgeId, name, null, {}, {}, {}),
          revision: current.revision ?? undefined,
        };
      });
    } finally {
      await Promise.all([edgesQuery.refetch(), resolvedQuery.refetch()]);
    }
  }

  async function reloadControllers() {
    const result = await controllersQuery.refetch();
    if (result.error) throw result.error;
  }

  return (
    <InspectorShell
      title={displayName}
      rename={edge && { id: edgeId, name: edge.name || edgeId, save: renameGateway }}
      dismiss={dismiss}
    >
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          {
            label: "Overview",
            content: (
              <EdgeInspectorOverviewTab
                edgeId={edgeId}
                displayName={displayName}
                conn={conn}
                statusLoading={statusLoading}
                online={online}
                edgeOnline={edgeOnline}
                hasReported={hasReported}
                edge={edge}
                status={status}
                unifiStatus={unifiStatus}
                controller={controller}
                edgesQuery={edgesQuery}
                statusQuery={statusQuery}
                devicesQuery={devicesQuery}
                controllersQuery={controllersQuery}
                unifiStatusQuery={unifiStatusQuery}
                gatewayDevice={gatewayDevice}
                gatewayWrites={gatewayWrites}
                allEdgeWrites={allEdgeWrites}
                profiles={profiles}
                go={go}
              />
            ),
          },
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
                enrolledAt={edge?.created_at}
                lastSeen={lastSeen}
                statusLoading={statusLoading}
                hasReported={hasReported}
                range={range}
                onRangeChange={onRangeChange}
              />
            ),
          },
          {
            label: "Settings",
            content: (
              <EdgeInspectorSettingsTab
                edgeId={edgeId}
                edge={edge}
                edgeOnline={edgeOnline}
                controller={controller}
                unifiStatus={unifiStatus}
                gatewayDevice={gatewayDevice}
                profiles={profiles}
                profilesPending={profilesQuery.isPending}
                allEdgeWrites={allEdgeWrites}
                edgesQuery={edgesQuery}
                resolvedQuery={resolvedQuery}
                devicesQuery={devicesQuery}
                controllersQuery={controllersQuery}
                unifiStatusQuery={unifiStatusQuery}
                policiesQuery={policiesQuery}
                writesQuery={writesQuery}
                onReloadResolved={reloadResolvedAndEdge}
                onReloadControllers={reloadControllers}
                notify={notify}
                go={go}
              />
            ),
          },
        ]}
      />
    </InspectorShell>
  );
}

function UnifiDeviceSettingsTab({
  device,
  rename,
  isGateway,
  profiles,
  profilesPending,
  allEdgeWrites,
  edgeUnifi,
  edgeOnline,
  loading,
  unifiStatusQuery,
}: Readonly<{
  device: UnifiDeviceView;
  rename: UnifiRename;
  isGateway: boolean;
  profiles: readonly ProfileDef[];
  profilesPending: boolean;
  allEdgeWrites: readonly WriteView[];
  edgeUnifi: UnifiEdgeStatus | undefined;
  edgeOnline: boolean | undefined;
  loading: boolean;
  unifiStatusQuery: UseQueryResult<{ edges: UnifiEdgeStatus[] }>;
}>) {
  return (
    <div data-settings-loading={loading ? "true" : undefined}>
      {Boolean(unifiStatusQuery.error) && (
        <ReadErrorNote
          title={
            unifiStatusQuery.data !== undefined
              ? "Showing last loaded gateway controller status"
              : "Could not load gateway controller status"
          }
          prefix={unifiStatusQuery.data !== undefined ? "Could not refresh controller status: " : ""}
          error={unifiStatusQuery.error}
          retrying={unifiStatusQuery.isFetching}
          onRetry={() => void unifiStatusQuery.refetch()}
        />
      )}
      {device.adoption !== "adopted" && (
        <Note
          severity="warning"
          title={device.adoption === "pending" ? "Pending adoption" : "Adoption unverified"}
        >
          <p>
            {device.adoption === "pending"
              ? "This equipment is pending adoption in UniFi. Picket refuses DNS for it until adoption completes."
              : "UniFi did not confirm this equipment’s adoption state. Picket refuses DNS until adoption is verified."}
          </p>
        </Note>
      )}
      <UnifiMemberSettings
        rename={rename}
        member={device}
        isGateway={isGateway}
        profiles={profiles}
        profilesLoading={profilesPending}
        writes={allEdgeWrites}
        edgeUnifi={edgeUnifi}
        statusLoading={unifiStatusQuery.isPending}
        statusError={unifiStatusQuery.error}
        edgeOnline={edgeOnline}
      />
    </div>
  );
}

function LiveUnifiDeviceInspector({
  edgeId,
  deviceId,
  tab,
  setTab,
  range,
  onRangeChange,
  go,
  dismiss,
}: Readonly<{
  edgeId: string;
  deviceId: string;
  tab: string;
  setTab: SelectTab;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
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

  const shownName = device?.name || device?.model || device?.mac || deviceId;
  const title = escapeControl(shownName);
  const rename = useUnifiRename({
    kind: "device",
    target: device,
    shownName,
    writes: allEdgeWrites,
    edgeUnifi,
    statusLoading: unifiStatusQuery.isPending,
    statusError: unifiStatusQuery.error,
    edgeOnline,
  });

  if (devicesQuery.isPending) {
    return (
      <InspectorShell title={title} dismiss={dismiss}>
        <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Activity", "Settings"], tab, "Loading UniFi device…")} />
      </InspectorShell>
    );
  }

  if (!device && devicesQuery.error) {
    return (
      <InspectorShell title="Device unavailable" dismiss={dismiss}>
        <div className="tab-body">
          <ReadErrorNote
            title="Could not load UniFi device"
            error={devicesQuery.error}
            inCard
            retrying={devicesQuery.isFetching}
            onRetry={() => void devicesQuery.refetch()}
          />
        </div>
      </InspectorShell>
    );
  }

  if (!device) {
    return (
      <InspectorShell title="Device not found" dismiss={dismiss}>
        <div className="tab-body">
          <Note severity="warning" title="UniFi device not found">
            <p>This device is not present in the latest UniFi inventory.</p>
          </Note>
        </div>
      </InspectorShell>
    );
  }

  const isGateway = Boolean(edgeRecord?.gateway_id && device.id === edgeRecord.gateway_id);
  const gatewayLabel = escapeControl(edgeRecord?.name || edgeUnifi?.name || device.edge);
  const { adoptionTone, adoptionLabel } = summarizeAdoption(device.adoption);
  const overview = (
    <>
      <Identity
        icon={
          <DeviceArt
            device={{ name: title, model: device.model, type: device.type, is_gateway: Boolean(device.is_gateway) }}
            thumbnail={device.icon}
            size={36}
          />
        }
        title={title}
      >
        <State tone={device.connected ? "green" : "gray"}>{device.connected ? "Online" : "Offline"}</State>{" "}
        <State tone={adoptionTone}>{adoptionLabel}</State>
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
            { label: "MAC", value: device.mac ? <CopyValue label="Copy MAC" value={device.mac} /> : "—" },
            { label: "Addresses", value: (device.ips ?? []).length > 0 ? (device.ips ?? []).join(", ") : "—" },
            { label: "Connection", value: device.connected ? "Online" : "Offline" },
            ...connectedToFact(device, devicesQuery.data, edgesQuery.data, go),
            { label: "Adoption", value: <State tone={adoptionTone}>{adoptionLabel}</State> },
            { label: "Last seen", value: relativeTime(device.last_seen) },
          ]}
        />
      </Section>
      <DeviceProtectionSection
        device={device}
        profiles={profiles}
        edgeUnifi={edgeUnifi}
        edgeOnline={edgeOnline}
        statusLoading={unifiStatusQuery.isPending}
        statusError={unifiStatusQuery.error}
        statusRetrying={unifiStatusQuery.isFetching}
        onRetryStatus={() => void unifiStatusQuery.refetch()}
        isGateway={isGateway}
        go={go}
      />
      <ConnectedDevicesSection device={device} devices={devicesQuery.data} go={go} />
      <ConnectedClientsSection device={device} go={go} />
      <UnifiWriteHistorySection
        writes={deviceWrites}
        allWrites={allEdgeWrites}
        edgeUnifi={edgeUnifi}
        edgeOnline={edgeOnline}
        profiles={profiles}
      />
      <EquipmentTemporaryAccessSection
        edgeId={device.edge}
        gatewayLabel={gatewayLabel}
        edgeOnline={edgeOnline}
        device={device}
        go={go}
      />
      <Section title="Gateway">
        <LinkRow
          go={go}
          page="unifi"
          id={device.edge}
          label={gatewayLabel}
          meta="Gateway"
          icon={<Router size={16} />}
        />
      </Section>
    </>
  );

  const deviceSettingsLoading = edgesQuery.isPending || unifiStatusQuery.isPending || writesQuery.isPending;
  const settings = (
    <UnifiDeviceSettingsTab
      device={device}
      rename={rename}
      isGateway={isGateway}
      profiles={profiles}
      profilesPending={profilesQuery.isPending}
      allEdgeWrites={allEdgeWrites}
      edgeUnifi={edgeUnifi}
      edgeOnline={edgeOnline}
      loading={deviceSettingsLoading}
      unifiStatusQuery={unifiStatusQuery}
    />
  );

  return (
    <InspectorShell title={title} rename={rename.title} dismiss={dismiss}>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          {
            label: "Activity",
            content: <UnifiDeviceActivity device={device} range={range} onRangeChange={onRangeChange} go={go} />,
          },
          { label: "Settings", content: settings },
        ]}
      />
    </InspectorShell>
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
        range={range}
        onRangeChange={onRangeChange}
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
