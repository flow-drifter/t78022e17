import { RelatedList } from "./table";
import { timestamp, relativeTime } from "./time";
import { groupBy } from "./group";
import { NO_DEFAULT } from "../demo/unifi";
import type { Duplicable } from "./layers";
import { icons } from "./icons";
import { EdgePerformance } from "./performance";
import { EdgeSettings, EdgeDetails } from "./edges";

import { Action, InlineEdit, MembershipChoices, NameCard } from "./actions";
import { TouchHint } from "./hint";
import { useState, type ReactNode } from "react";
import type { NetworkPolicy } from "../src/api/schema";
import { Settings, Info, ListPlus, BrickWallShield, ArrowRight, Network, Wifi, Cable, ArrowUpRight } from "lucide-react";
import { DeviceArt, deviceKind } from "./art";
import {
  AlertIcon,
  AlertLink,
  Choice,
  type Dependency,
  SettingsGroup,
  Toggle,
  InheritedField,
  SettingLabel,
  OverrideFilter,
  DeviceLabel,
  GatewayLabel,
  Section,
  Identity,
  FactList,
  Note,
  OfflineNotice,
  Panels,
  LinkRow,
  Activity,
  QueryList,
  State,
  ProfileLabel,
  ProfileList,
  profileOptions,
} from "./shared";
import {
  asClient,
  mainBinding,
  online,
  isPolicyRefusal,
  policy,
  reason,
  recent,
  servedForClients,
  rangeLabel,
  type Data,
  type Log,
  type TimeSpan,
  type Go,
  type LinkProps,
  type SelectTab,
  type Net,
  type Session,
  type Station,
} from "./model";

export interface DetailProps {
  openTrial: (profile: string) => void;
  createDependency: (request: Dependency) => void;
  copyFrom?: Data[Duplicable][number];
  duplicate: (from: string) => LinkProps;
  healthSource: [string, (value: string) => void];
  nameDraft: [string, (value: string) => void];
  data: Data;
  go: Go;

  range: TimeSpan;
  resetZoom?: () => void;
  tab: string;
  setTab: SelectTab;
  overridesOnly: boolean;
  toggleOverrides: () => void;
  demo: Session;
  changed: (label: string) => void;
}
export function Connection({ d }: Readonly<{ d: Station }>) {
  if (d.uplink?.essid) {
    return (
      <span className="connection">
        <Wifi />
        {d.uplink.essid}
      </span>
    );
  }
  if (d.uplink?.port) {
    return (
      <span className="connection">
        <Cable />
        Port {d.uplink.port}
      </span>
    );
  }
  return <span className="muted">—</span>;
}
const missingAssignment = "Core hasn’t issued a DNS assignment for the gateway. Picket can’t confirm which profiles apply to this device.";
export function accessLabel(refusal?: string | null, missing = false) {
  if (missing) return "No assignment";
  if (refusal === "default_none") return "None";
  if (refusal === "network_unassigned") return "Blocked";
  return refusal ? reason(refusal) : "—";
}
function accessHint(refusal: string | null | undefined, missing: boolean, label: string) {
  if (missing) return missingAssignment;
  if (refusal === "group_conflict") {
    return "Profile conflict. Multiple UniFi groups assign different profiles, so DNS requests without a profile name are refused.";
  }
  return label + ". DNS requests without a profile name are refused.";
}
export function AccessStatus({
  refusal,
  missing = false,
  inTable = false,
  hasProfiles = false,
}: Readonly<{
  refusal?: string | null;
  missing?: boolean;
  inTable?: boolean;
  hasProfiles?: boolean;
}>) {
  if (!refusal && !missing) return hasProfiles ? null : <span className="muted">—</span>;
  const label = accessLabel(refusal, missing);
  if (isPolicyRefusal(refusal)) return <State>{hasProfiles ? "Named only" : label}</State>;
  if (!inTable) return <State tone="amber">{label}</State>;
  const hint = accessHint(refusal, missing, label);
  return (
    <TouchHint hint={hint}>
      <button type="button" title="" aria-label={label} className="state amber">
        <AlertIcon severity="warning" size={16} />
        {!hasProfiles && label}
      </button>
    </TouchHint>
  );
}
function DeviceProfile({ d, data, go }: { d: Station; data: Data; go?: Go }) {
  const p = policy(d);
  return p?.profile ? <ProfileLabel id={p.profile} data={data} go={go} /> : <AccessStatus refusal={p?.refusal} />;
}
function NamedProfiles({ d, data, go }: Readonly<{ d: Station; data: Data; go?: Go }>) {
  const named = d.effective[0]?.named;
  if (!named?.profiles.length) return <AccessStatus refusal={named?.refusal} />;
  return <ProfileList data={data} ids={named.profiles} label="Named DoH / DoT profiles" go={go} />;
}
function PendingAdoption() {
  return (
    <Note severity="warning" title={reason("pending_adoption")}>
      Adopt this device in UniFi before assigning a profile.
    </Note>
  );
}

const defaultHelp = "Used for DNS, DoH and DoT. This profile can also be requested by name.";
const noDefault = "Only named DoH or DoT requests for additional profiles are allowed.";
const additionalHelp = "Other profiles this device can request by name over DoH or DoT.";

function defaultOptions(data: Data): ReturnType<typeof profileOptions> {
  return [{ value: NO_DEFAULT, label: "None" }, ...profileOptions(data)];
}

function networkProfiles(network?: Net) {
  return network?.bindings.filter((b) => b.state === "active" && b.profile !== NO_DEFAULT) ?? [];
}

function sameProfiles(a: string[], b: string[]) {
  return a.length === b.length && a.every((id) => b.includes(id));
}

function AdditionalProfiles({ data, profile, saved, selected, select }: Readonly<{
  data: Data;
  profile: string;
  saved: string[];
  selected: string[];
  select: (ids: string[]) => void;
}>) {
  return (
    <MembershipChoices
      title="Additional profiles"
      edited={!sameProfiles(selected, saved)}
      options={data.profiles
        .filter((p) => p.id !== profile)
        .map((p) => ({ id: p.id, name: p.name, label: <ProfileLabel data={data} id={p.id} /> }))}
      selected={selected}
      select={select}
    />
  );
}

function networkBaselineLabel(inherited?: string) {
  if (inherited === NO_DEFAULT) return "None";
  if (!inherited) return "Unmanaged";
  return undefined;
}

function defaultChoiceInherited(params: {
  profile: string;
  network?: Net;
  baseline?: string;
  inherited?: string;
  data: Data;
}) {
  const { profile, network, baseline, inherited, data } = params;
  if (profile === "?") return "Choose one profile";
  if (!network) return "Unassigned";
  return baseline ?? <ProfileLabel data={data} id={inherited} />;
}

function pendingProfileMessage(edgeName: string, requestedName: string, unchanged: boolean, refusesDefault: boolean) {
  if (unchanged) return `Waiting for ${edgeName} to confirm ${requestedName}.`;
  if (refusesDefault) return `Saving cancels the request for ${requestedName} and blocks DNS without a profile name.`;
  return `Saving will cancel the pending request for ${requestedName}.`;
}

function buildDeviceProfileNotice(params: {
  profile: string;
  initial: string;
  requested?: { id: string; name: string };
  edgeName: string;
  refusesDefault: boolean;
}) {
  const { profile, initial, requested, edgeName, refusesDefault } = params;
  if (profile === "?") {
    return (
      <Note severity="warning" title={reason("group_conflict")}>
        Choose a single default to resolve the conflict.
      </Note>
    );
  }
  if (!requested) return null;
  return (
    <output className="status-text field-info">
      <Info size={14} aria-hidden />
      <span>{pendingProfileMessage(edgeName, requested.name, profile === initial, refusesDefault)}</span>
    </output>
  );
}

function deviceDefaultHelp(inherited: string | undefined, refusesDefault: boolean) {
  if (!inherited) {
    return "This network has no default profile. Clients relying on it may lose DNS resolution where gateway zone firewall policies block non-Picket DNS unless a direct profile or an explicit UniFi exception applies; client settings apply only to requests reaching Picket.";
  }
  return refusesDefault ? noDefault : defaultHelp;
}

function DeviceDefaultProfileSection({
  network,
  filtered,
  profile,
  initial,
  baseline,
  inherited,
  data,
  setProfile,
  dns,
  profileNotice,
  refusesDefault,
}: Readonly<{
  network?: Net;
  filtered: boolean;
  profile: string;
  initial: string;
  baseline?: string;
  inherited?: string;
  data: Data;
  setProfile: (value: string) => void;
  dns: ReactNode;
  profileNotice: ReactNode;
  refusesDefault: boolean;
}>) {
  if (!network) {
    return (
      <Section title="Default profile" icon={icons.profiles}>
        {dns}
        {profileNotice ?? <p>{refusesDefault ? noDefault : defaultHelp}</p>}
      </Section>
    );
  }
  if (filtered && !profile && profile === initial) return null;
  return (
    <section className="section">
      <InheritedField
        headingIcon={icons.profiles}
        label="Default profile"
        help="DNS, DoH and DoT use this profile unless the device requests another permitted profile by name. Choosing a profile or None replaces the network’s default and additional profiles. Choose Network default to inherit both."
        source="Network default"
        resetLabel="Use network default"
        baseline={baseline ?? data.profiles.find((p) => p.id === inherited)?.name ?? "Unassigned"}
        reset={profile ? () => setProfile("") : undefined}
      >
        {dns}
      </InheritedField>
      {profileNotice ?? <p>{deviceDefaultHelp(inherited, refusesDefault)}</p>}
    </section>
  );
}

function DeviceAccessBody({
  d,
  ctx,
  network,
  filtered,
  name,
  setName,
  pending,
  profile,
  initial,
  baseline,
  inherited,
  inheritedProfiles,
  setProfile,
  dns,
  profileNotice,
  refusesDefault,
  hasExtras,
  extrasChanged,
  additional,
}: Readonly<{
  d: Station;
  ctx: DetailProps;
  network?: Net;
  filtered: boolean;
  name: string;
  setName: (value: string) => void;
  pending: boolean;
  profile: string;
  initial: string;
  baseline?: string;
  inherited?: string;
  inheritedProfiles: ReturnType<typeof networkProfiles>;
  setProfile: (value: string) => void;
  dns: ReactNode;
  profileNotice: ReactNode;
  refusesDefault: boolean;
  hasExtras: boolean;
  extrasChanged: boolean;
  additional: ReactNode;
}>) {
  const { data } = ctx;
  const overrideCount = Number(Boolean(profile)) + Number(hasExtras);
  const showExtras = hasExtras || extrasChanged;
  const hasPending = profile !== initial || (profile !== "?" && extrasChanged) || name !== d.name;
  return (
    <>
      {network && <OverrideFilter title="Client settings" count={overrideCount} pending={hasPending} ctx={ctx} />}
      {(!filtered || name !== d.name) && <NameCard saved={d.name} name={name} set={setName} />}
      {pending ? <PendingAdoption /> : (
        <>
          <DeviceDefaultProfileSection
            network={network}
            filtered={filtered}
            profile={profile}
            initial={initial}
            baseline={baseline}
            inherited={inherited}
            data={data}
            setProfile={setProfile}
            dns={dns}
            profileNotice={profileNotice}
            refusesDefault={refusesDefault}
          />
          {profile !== "?" && (!filtered || showExtras) && (
            <Section title="Additional profiles" icon={ListPlus}>
              {additional}
              <p>{additionalHelp}</p>
              {!profile && inherited && (
                <div className="chips">
                  <small>From network</small>
                  <ProfileList
                    data={data}
                    ids={inheritedProfiles.map((b) => b.profile)}
                    label="Profiles from network"
                  />
                </div>
              )}
            </Section>
          )}
        </>
      )}
    </>
  );
}

function DeviceAccess({ d, ctx, edge }: Readonly<{ d: Station; ctx: DetailProps; edge?: Data["edges"][number] }>) {
  const { data, changed, demo } = ctx;
  const [name, setName] = ctx.nameDraft;
  const conflict = d.profiles.length > 1;
  const requested = data.pendingProfile(d);
  const initial = conflict ? "?" : requested?.id ?? d.profiles[0] ?? "";
  const [profile, setProfile] = useState(initial);
  const [allowed, setAllowed] = useState(d.allowed);
  const network = data.networkOf(d);
  const inherited = network && mainBinding(network)?.profile;
  const inheritedProfiles = networkProfiles(network).filter((b) => b.additional);
  const baseline = networkBaselineLabel(inherited);
  const options = defaultOptions(data);
  if (network) options.unshift({ value: "", label: "Network default" });
  const filtered = !!network && ctx.overridesOnly;
  const dns = (
    <Choice
      label="Default profile"
      value={profile}
      inherited={defaultChoiceInherited({ profile, network, baseline, inherited, data })}
      edited={profile !== initial}
      onChange={setProfile}
      options={options}
    />
  );
  const extras = allowed.filter((id) => id !== profile);
  const extrasChanged = !sameProfiles(extras, d.allowed);
  const edited = profile !== "?" && (profile !== initial || extrasChanged);
  if (!data.active(d.edge)) {
    return edge ? (
      <EdgeSettings edge={edge} ctx={ctx} />
    ) : (
      <OfflineNotice edge={d.edge} ctx={ctx}>
        Settings are unavailable until the gateway reconnects.
      </OfflineNotice>
    );
  }
  const dirty = edited || name !== d.name;
  function cancel() {
    setName(d.name);
    setProfile(initial);
    setAllowed(d.allowed);
  }
  function apply() {
    if (name.trim() !== d.name) demo.rename(d, name.trim());
    if (edited) {
      demo.assign(d, profile, extras);
      setAllowed(extras);
    }
    setName(name.trim());
  }
  const additional = (
    <AdditionalProfiles data={data} profile={profile} saved={d.allowed} selected={extras} select={setAllowed} />
  );
  const pending = policy(d)?.refusal === "pending_adoption";
  const refusesDefault = (profile || inherited) === NO_DEFAULT;
  const profileNotice = buildDeviceProfileNotice({
    profile,
    initial,
    requested,
    edgeName: data.edge(d.edge),
    refusesDefault,
  });
  if (edge) {
    return (
      <EdgeSettings edge={edge} ctx={ctx} device={{ dirty, apply, cancel }}>
        <NameCard saved={d.name} name={name} set={setName}>
          {pending ? <PendingAdoption /> : (
            <div className="field">
              <SettingLabel label="Default profile" help={defaultHelp} />
              {dns}
              {profileNotice ?? (refusesDefault && <p>{noDefault}</p>)}
              <p>Applies only to DNS queries the gateway verifies as originating from the gateway itself (not client traffic or shared resolvers).</p>
            </div>
          )}
          {!pending && profile !== "?" && (
            <div className="field">
              <SettingLabel label="Additional profiles" help={additionalHelp} />
              {additional}
            </div>
          )}
        </NameCard>
      </EdgeSettings>
    );
  }
  return (
    <InlineEdit
      dirty={dirty}
      cancel={cancel}
      apply={() => {
        apply();
        changed("Changes saved");
      }}
    >
      <DeviceAccessBody
        d={d}
        ctx={ctx}
        network={network}
        filtered={filtered}
        name={name}
        setName={setName}
        pending={pending}
        profile={profile}
        initial={initial}
        baseline={baseline}
        inherited={inherited}
        inheritedProfiles={inheritedProfiles}
        setProfile={setProfile}
        dns={dns}
        profileNotice={profileNotice}
        refusesDefault={refusesDefault}
        hasExtras={profile !== "?" && extras.length > 0}
        extrasChanged={extrasChanged}
        additional={additional}
      />
    </InlineEdit>
  );
}
export function TopDomains({ logs, data }: Readonly<{ logs: Log[]; data: Data }>) {
  const [blocked, setBlocked] = useState(false);
  const matching = blocked ? logs.filter((l) => l.decision === "block") : logs;
  const top = [...groupBy(matching, (l) => l.qname)]
    .sort(([, a], [, b]) => b.length - a.length).slice(0, 5);
  const emptyLabel = blocked ? "No blocked queries" : "No queries";
  return (
    <Section title="Top domains" action={
      <fieldset className="segments domain-scope" aria-label="Top domains">
        <button aria-pressed={!blocked} onClick={() => setBlocked(false)}>Requested</button>
        <button aria-pressed={blocked} onClick={() => setBlocked(true)}>Blocked</button>
      </fieldset>
    }>
      {top.length ? <FactList rows={top.map(([name, hits]) => ({ label: data.display(name), value: hits.length }))} />
        : <p>{emptyLabel} in this time range.</p>}
    </Section>
  );
}

function InventoryNotice({ ctx, edge }: Readonly<{ ctx: DetailProps; edge: string }>) {
  const gateway = ctx.data.edges.find((e) => e.id === edge);
  const site = gateway?.connection?.site;
  if (!gateway?.online || !site || site.freshness === "fresh") return null;
  return (
    <Note severity="warning" title="UniFi inventory out of date">
      {site.observed_at && <>Last updated {relativeTime(site.observed_at)}. </>}
      Check the controller connection on {gateway.name}.
    </Note>
  );
}

function assignedByLabel(refusal: string | null | undefined, selected: string | null | undefined) {
  if (refusal === "group_conflict") return "Conflicting client groups";
  if (selected === "network_profile") return "Network default";
  if (selected === "device_tag") return "Device tag";
  if (selected === "group_profile") return "Client group";
  return "—";
}

function DeviceAssignmentNotice({ d, p, ctx }: Readonly<{ d: Station; p: ReturnType<typeof policy>; ctx: DetailProps }>) {
  const { data, go, setTab } = ctx;
  const refusal = p?.refusal;
  if (!p) {
    return (
      <Note
        severity="warning"
        title="No assignment"
        action={<a className="text-link" {...go.link("diagnostics", "core", d.edge)}>View logs <ArrowUpRight size={14} /></a>}
      >
        {missingAssignment}
      </Note>
    );
  }
  if (refusal === "pending_adoption") return <PendingAdoption />;
  if (!refusal || isPolicyRefusal(refusal)) return null;
  return (
    <Note severity="warning" title={reason(refusal)}>
      {refusal === "group_conflict" ? (
        <>
          <ProfileList data={data} ids={d.profiles} label={"Profiles for " + d.name} go={go} />{" "}
          are assigned by UniFi client groups. DNS requests without a profile name are refused until you{" "}
          <a className="text-link" {...setTab.link("Settings")}>
            choose a default
          </a>{" "}
          for this device.
        </>
      ) : (
        "Picket refuses DNS requests from this device when no profile is named."
      )}
    </Note>
  );
}

function DeviceAllowsSection({ d, allows, ctx }: Readonly<{ d: Station; allows: ReturnType<Data["allowsFor"]>; ctx: DetailProps }>) {
  const { data, go } = ctx;
  if (!allows.length) return null;
  return (
    <Section title="Temporary allows">
      {allows.map((a) => (
        <div className="client-allow" key={a.allow_id}>
          <div>
            {a.kind === "dns" ? (
              <a
                className="text-link"
                title="Find in Queries"
                {...go.link("queries", undefined, a.target)}
              >
                {data.display(a.target)} <ArrowUpRight />
              </a>
            ) : (
              <strong>{data.display(a.target)}</strong>
            )}
            <small>
              {a.kind.toUpperCase()} {a.profile && <ProfileLabel id={a.profile} data={data} go={go} />}
            </small>
            <small>Expires {timestamp(a.expires_at)}</small>
          </div>
          {a.revoke_pending ? (
            <small>Revocation pending</small>
          ) : (
            <Action
              danger
              label="Revoke"
              title="Revoke temporary access?"
              submit="Revoke access"
              apply={() => {
                ctx.demo.revoke(a.edge, a.allow_id);
                ctx.changed("Revocation requested");
              }}
            >
              <p>
                Access to {data.display(a.target)} for {d.name} ends when the gateway receives the request.
              </p>
            </Action>
          )}
        </div>
      ))}
    </Section>
  );
}

function DeviceProtectionSection({
  d,
  p,
  net,
  inheritedProfiles,
  gatewayEdge,
  ctx,
}: Readonly<{
  d: Station;
  p: NonNullable<ReturnType<typeof policy>>;
  net?: Net;
  inheritedProfiles: ReturnType<typeof networkProfiles>;
  gatewayEdge?: Data["edges"][number];
  ctx: DetailProps;
}>) {
  const { data, go } = ctx;
  const refusal = p.refusal;
  const assignmentRow = refusal === "network_unassigned"
    ? { label: "Reason", value: reason(refusal) }
    : { label: "Assigned by", value: assignedByLabel(refusal, p.selected) };
  return (
    <Section title="Effective protection">
      <FactList
        rows={[
          { label: "Default profile", value: <DeviceProfile d={d} data={data} go={go} /> },
          assignmentRow,
          { label: "Named DoH / DoT", value: <NamedProfiles d={d} data={data} go={go} /> },
          ...(gatewayEdge ? [{ label: "Scope", value: "Edge-verified gateway-originated queries only" }] : []),
        ]}
      />
      {gatewayEdge && (
        <p>The gateway’s tag profile applies only to DNS queries the edge verifies as originating from the gateway itself.</p>
      )}
      {(!!d.effective[0]?.named.profiles.length || refusal === "default_none") && (
        <details className="access-source">
          <summary>How profiles are assigned</summary>
          {net && p.selected === "network_profile" && !!inheritedProfiles.length && (
            <p>
              {net.name} supplies{" "}
              <ProfileList
                data={data}
                ids={inheritedProfiles.map((b) => b.profile)}
                label="Profiles from network"
              />{" "}
              for named requests.
            </p>
          )}
          {(d.profiles.length > 0 || d.allowed.length > 0) && (
            <>
              <strong>{"adoption" in d ? "UniFi device tags" : "UniFi client groups"}</strong>
              {d.profiles.map((id) => (
                <code key={id}>Picket:Default:{id}</code>
              ))}
              {d.allowed.map((id) => (
                <code key={id}>Picket:Allow:{id}</code>
              ))}
            </>
          )}
          {refusal === "default_none" ? (
            <p>{noDefault}</p>
          ) : d.profiles.length > 0 && (
            <p>Each default profile can be requested by name. DNS requests without a profile name require a single default.</p>
          )}
          {d.allowed.length > 0 && <p>Allow permits requests for a profile by name over DoH or DoT. It leaves the default profile unchanged.</p>}
        </details>
      )}
    </Section>
  );
}

function DeviceConnectionSection({
  d,
  net,
  parent,
  gatewayEdge,
  ctx,
}: Readonly<{
  d: Station;
  net?: Net;
  parent?: Station;
  gatewayEdge?: Data["edges"][number];
  ctx: DetailProps;
}>) {
  const { data, go } = ctx;
  const rows = [
    { label: "IP address", value: d.ips?.join(", ") },
    { label: "MAC address", value: <code>{d.mac.toUpperCase()}</code> },
    ...(net
      ? [{
        label: "Network",
        value: (
          <a className="text-link" {...go.link("networks", net.id)}>
            {net.name}
            <ArrowUpRight />
          </a>
        ),
      }]
      : []),
    ...(!gatewayEdge ? [{ label: "Gateway", value: <GatewayLabel data={data} edge={d.edge} go={go} /> }] : []),
    ...(parent
      ? [
        { label: "Connected via", value: <DeviceLabel device={parent} go={go} /> },
        { label: "Uplink", value: <Connection d={d} /> },
      ]
      : []),
    { label: "Last seen", value: relativeTime(d.last_seen) },
  ];
  return (
    <Section title="Connection">
      <FactList rows={rows} />
    </Section>
  );
}

export function DeviceDetails({ d, ctx }: Readonly<{ d: Station; ctx: DetailProps }>) {
  const { go, tab, setTab, range, data } = ctx;
  const net = data.networkOf(d),
    parent = data.parent(d);
  const inheritedProfiles = networkProfiles(net);
  const allows = data.allowsFor(d);
  const pending = data.pendingProfile(d);
  const request = data.grantRequest(d);
  const gatewayEdge = "is_gateway" in d && d.is_gateway ? data.edges.find((e) => e.id === d.edge) : undefined;
  const [clients, setClients] = useState(false);
  const served = gatewayEdge && clients;
  const peers = data.stations.filter((s) => s.edge === d.edge && data.parent(s)?.id === d.id);
  const p = policy(d);
  const logs = recent(
    data.queries.filter((l) => served ? servedForClients(l, d) : l.device === d.mac && l.edge === d.edge),
    range,
  );
  const used = [...groupBy(logs, (l) => l.profile ?? "")].filter(([id]) => id);

  const activity = (
    <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
      <Activity logs={logs} range={range} />
    </Section>
  );
  return (
    <Panels
      tab={tab}
      setTab={setTab}
      items={[
        {
          label: "Overview",
          content: <>
            <Identity icon={<DeviceArt device={d} size={66} />} title={deviceKind(d)}>
              <State tone={online(d) ? "green" : "gray"}>{online(d) ? "Online" : "Offline"}</State>
            </Identity>
            <InventoryNotice ctx={ctx} edge={d.edge} />
            {!gatewayEdge && !data.active(d.edge) && (
              <OfflineNotice edge={d.edge} ctx={ctx}>
                {p ? "The gateway hasn't confirmed this assignment." : "The gateway hasn’t reported its current status."} UniFi inventory may be out of date.
              </OfflineNotice>
            )}
            {gatewayEdge && <EdgeDetails edge={gatewayEdge} ctx={ctx} />}
            <DeviceAssignmentNotice d={d} p={p} ctx={ctx} />
            {pending && (
              <Note title="Assignment pending">
                Waiting for {data.edge(d.edge)} to confirm <ProfileLabel data={data} id={pending.id} />. Effective protection shows the last confirmed profile.
              </Note>
            )}
            {request && (
              <Note title={request.refusal ? "Temporary allow refused" : "Temporary allow pending"} severity={request.refusal ? "warning" : undefined}
                action={<AlertLink alert={data.alerts.find((a) => a.id === request.alertId)} go={go} />}>
                {data.display(request.name)} · {request.refusal ?? "Waiting for gateway confirmation. Access hasn’t been granted yet."}
              </Note>
            )}
            <DeviceAllowsSection d={d} allows={allows} ctx={ctx} />
            {p && <DeviceProtectionSection d={d} p={p} net={net} inheritedProfiles={inheritedProfiles} gatewayEdge={gatewayEdge} ctx={ctx} />}
            <DeviceConnectionSection d={d} net={net} parent={parent} gatewayEdge={gatewayEdge} ctx={ctx} />
            {peers.length > 0 && (
              <Section title="Connected devices">
                <StationList list={peers} go={go} />
              </Section>
            )}
          </>,
        },
        {
          label: "Activity",
          content: <>
            {gatewayEdge && (
              <fieldset className="segments traffic-scope" aria-label="DNS traffic">
                <button aria-pressed={!clients} onClick={() => setClients(false)}>Gateway’s own</button>
                <button aria-pressed={clients} onClick={() => setClients(true)}>Client requests</button>
              </fieldset>
            )}
            {activity}
            <Section title="Recent queries">
              <QueryList data={data} go={go} logs={logs} scope={(served ? "served:" : "device:") + d.id} />
            </Section>
            <TopDomains logs={logs} data={data} />
            {used.length > 0 && (
              <Section title="Profiles used" action={<small>Queries</small>}>
                <dl className="facts">
                  {used.map(([id, requests]) => (
                    <div key={id}>
                      <dt><ProfileLabel id={id} data={data} go={go} /></dt>
                      <dd>{requests.length}</dd>
                    </div>
                  ))}
                </dl>
              </Section>
            )}
          </>,
        },
        ...(gatewayEdge ? [{ label: "Performance" as const, content: <EdgePerformance edge={gatewayEdge} demo={ctx.demo} range={range} /> }] : []),
        { label: "Settings", content: <DeviceAccess key={`${d.edge}:${d.mac}:${d.generation}`} d={d} ctx={ctx} edge={gatewayEdge} /> },
      ]}
    />
  );
}
export function StationList({ list, go }: { list: Station[]; go: Go }) {
  return list.length ? (
    <RelatedList noun="devices">
      {list.map((d) => (
        <LinkRow key={d.id} go={go} page={"adoption" in d ? "unifi" : "clients"} id={d.id} label={<DeviceLabel device={d} />} />
      ))}
    </RelatedList>
  ) : (
    <p>No devices in this group.</p>
  );
}
type NetworkFirewallFields = Pick<NetworkPolicy, "add_entries" | "granularity" | "on_full" | "confirm_before_answer">;
const firewallDefaults: Required<NetworkFirewallFields> = {
  add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false,
};
export type DemoPolicy = NetworkPolicy;

function policyFirewall(p?: NetworkPolicy): Required<NetworkFirewallFields> {
  return {
    add_entries: p?.add_entries ?? firewallDefaults.add_entries,
    granularity: p?.granularity ?? firewallDefaults.granularity,
    on_full: p?.on_full ?? firewallDefaults.on_full,
    confirm_before_answer: p?.confirm_before_answer ?? firewallDefaults.confirm_before_answer,
  };
}

function networkProfileHelp(value: string) {
  if (!value) {
    return "No network profile is assigned. Clients relying on this network may lose DNS resolution where gateway zone firewall policies block non-Picket DNS, until a profile or an explicit UniFi exception is in place.";
  }
  if (value === NO_DEFAULT) return noDefault;
  return "Clients that inherit this profile use it for DNS, DoH and DoT. They can also request it by name.";
}

function destinationHelp(destination?: DemoPolicy["destination"]) {
  if (destination === "enforce") return "Block connections to destinations outside the allowed set.";
  if (destination === "monitor") return "Record what would be blocked without stopping connections.";
  return "Picket does not restrict destinations on this network.";
}

function previewProfileDisplay(profile: string | null | undefined, managed: boolean, data: Data) {
  if (profile) return <ProfileLabel data={data} id={profile} />;
  return managed ? "None" : "Unmanaged";
}

function previewChangeLabel(c: ReturnType<Session["preview"]>["changes"][number], device?: Station) {
  if (c.kind === "network") {
    return (
      <span>
        <strong>{c.name}</strong> <small>Network</small>
      </span>
    );
  }
  return device ? <DeviceLabel device={device} /> : <strong>{c.name}</strong>;
}

function NetworkPreviewSection({
  n,
  preview,
  current,
  value,
  data,
}: Readonly<{
  n: Net;
  preview: ReturnType<Session["preview"]>;
  current: string;
  value: string;
  data: Data;
}>) {
  return (
    <Section title={`Affected items · ${preview.changes.length}`} icon={icons.clients}>
      {preview.changes.map((c) => {
        const device = c.kind === "network" ? undefined : data.stations.find((d) => d.edge === n.edge && d.mac === c.id);
        const ordinaryChanged = c.before.ordinary.profile !== c.after.ordinary.profile || c.before.ordinary.refusal !== c.after.ordinary.refusal;
        return (
          <div className="change" key={`${c.kind}:${c.id}`}>
            {previewChangeLabel(c, device)}
            {ordinaryChanged && (
              <div>
                {previewProfileDisplay(c.before.ordinary.profile, !!current, data)}
                <ArrowRight size={14} />
                {previewProfileDisplay(c.after.ordinary.profile, !!value, data)}
              </div>
            )}
            {!sameProfiles(c.before.named.profiles, c.after.named.profiles) && (
              <div>
                <small>Named DoH / DoT after saving</small>
                <ProfileList
                  data={data}
                  ids={c.after.named.profiles}
                  label="Named DoH / DoT after saving"
                />
              </div>
            )}
          </div>
        );
      })}
      {!preview.changes.length && <p>No listed device would change profiles.</p>}
    </Section>
  );
}

function NetworkPolicySection({
  draft,
  savedPolicy,
  setDraft,
}: Readonly<{
  draft: DemoPolicy;
  savedPolicy: NetworkPolicy;
  setDraft: (next: DemoPolicy) => void;
}>) {
  return (
    <Section title="Network policy" icon={BrickWallShield}>
      <div className="field">
        <SettingLabel label="IPv6 DNS" help="Redirect sends DNS requests made over IPv6 to Picket. Reject refuses them. Devices can still look up IPv6 addresses over IPv4." />
        <Choice
          label="IPv6 DNS"
          edited={(draft.ipv6 ?? "reject") !== (savedPolicy.ipv6 ?? "reject")}
          options={[
            { value: "reject", label: "Reject" },
            { value: "redirect", label: "Redirect" },
          ]}
          value={draft.ipv6 ?? "reject"}
          onChange={(ipv6) => setDraft({ ...draft, ipv6: ipv6 === "redirect" ? "redirect" : "reject" })}
        />
      </div>
      <div className="field">
        <SettingLabel label="Destination firewall" help="Controls which IP addresses devices can connect to. Monitor records connections that Enforce would block. Off leaves DNS filtering in place." />
        <fieldset className="segments traffic-scope" aria-label="Destination firewall">
          {(["off", "monitor", "enforce"] as const).map((destination) => (
            <button type="button" key={destination} aria-pressed={(draft.destination ?? "off") === destination}
              onClick={() => setDraft({ ...draft, destination })}>
              {destination.charAt(0).toUpperCase() + destination.slice(1)}
            </button>
          ))}
        </fieldset>
      </div>
      <p>{destinationHelp(draft.destination)}</p>
    </Section>
  );
}

function FirewallAdvancedSection({
  destination,
  firewall,
  configure,
}: Readonly<{
  destination: DemoPolicy["destination"];
  firewall: Required<NetworkFirewallFields>;
  configure: (changes: NetworkFirewallFields) => void;
}>) {
  const enforceSection = destination === "enforce" && (
    <>
      <Toggle label="Confirm access before answering"
        help="Wait for the firewall to allow the returned addresses before sending the DNS reply. This can delay the reply while the gateway confirms access."
        value={firewall.confirm_before_answer}
        onChange={(confirm_before_answer) => configure({ confirm_before_answer })} />
      {firewall.confirm_before_answer ? <p>Return SERVFAIL if any address cannot be confirmed, including when the set is full.</p> : (
        <div className="field">
          <SettingLabel label="When the set is full" help="If the firewall has no room for another allowed IP address, Picket can send the DNS answer even though the connection may fail, or return a DNS error (SERVFAIL)." />
          <Choice label="When the set is full" value={firewall.on_full}
            options={[{ value: "reply_anyway", label: "Send the answer" }, { value: "servfail", label: "Return SERVFAIL" }]}
            onChange={(v) => configure({ on_full: v === "servfail" ? v : "reply_anyway" })} />
        </div>
      )}
    </>
  );
  return (
    <SettingsGroup title="Advanced" icon={Settings} summary="Destination firewall">
      <Toggle label="Allow addresses from DNS answers"
        help="Add IP addresses returned by Picket to the firewall’s allowed destinations for the lifetime of the DNS answer plus the global grace period set in Settings → Destination firewall."
        value={firewall.add_entries}
        onChange={(add_entries) => configure({ add_entries, confirm_before_answer: false })} />
      {firewall.add_entries ? (
        <>
          <div className="field">
            <SettingLabel label="Allow access for" help="Requesting device limits access to the device that looked up the address. All devices lets one lookup open access for everyone on the gateway." />
            <Choice label="Allow access for" value={firewall.granularity}
              options={[{ value: "per_device", label: "Requesting device" }, { value: "global", label: "All devices on this gateway" }]}
              onChange={(value) => configure({ granularity: value === "global" ? "global" : "per_device" })} />
          </div>
          {enforceSection}
        </>
      ) : <p>DNS answers will not open firewall access for devices on this network.</p>}
    </SettingsGroup>
  );
}

function NetworkAccess({ n, ctx, rule }: Readonly<{ n: Net; ctx: DetailProps; rule?: Data["policies"][number] }>) {
  const { data, demo, changed } = ctx;
  const [draft, setDraft] = useState<DemoPolicy | undefined>(rule?.policy);
  const firewall = policyFirewall(draft);
  const savedFirewall = policyFirewall(rule?.policy);
  const configure = (changes: NetworkFirewallFields) => draft && setDraft({ ...draft, ...firewall, ...changes });
  const policyChanged =
    rule?.editable &&
    draft &&
    (JSON.stringify(firewall) !== JSON.stringify(savedFirewall) ||
      (draft.ipv6 ?? "reject") !== (rule.policy.ipv6 ?? "reject") ||
      (draft.destination ?? "off") !== (rule.policy.destination ?? "off"));
  const paused = !!rule?.suspended || n.bindings.some((b) => b.state === "controller_changed");
  const current =
    n.bindings.find((b) => !b.additional && (b.state === "active" || b.state === "controller_changed"))?.profile || "";
  const saved = n.bindings.filter((b) => b.additional && (b.state === "active" || b.state === "controller_changed"))
    .map((b) => b.profile);
  const [value, setValue] = useState(current);
  const [allowed, setAllowed] = useState(saved);
  const extras = allowed.filter((id) => id !== value);
  const [preview, setPreview] = useState<ReturnType<Session["preview"]>>();
  const [stalePreview, setStalePreview] = useState(false);
  const [error, setError] = useState("");
  function change(profile: string, selected: string[]) {
    const next = profile ? selected.filter((id) => id !== profile) : [];
    try {
      const unchanged = profile === current && sameProfiles(next, saved);
      setPreview(unchanged ? undefined : demo.preview(n, profile, next));
      setStalePreview(false);
      setValue(profile);
      setAllowed(selected);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  function refreshPreview() {
    try {
      setPreview(demo.preview(n, value, value ? extras : []));
      setStalePreview(false);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  if (!data.active(n.edge)) {
    return (
      <OfflineNotice edge={n.edge} ctx={ctx}>
        The last reported configuration is shown.
      </OfflineNotice>
    );
  }
  return (
    <InlineEdit
      dirty={paused || !!preview || stalePreview || !!policyChanged}
      unsaved={!!preview || stalePreview || !!policyChanged}
      submit={paused ? "Confirm settings" : "Apply Changes"}
      cancel={() => {
        setValue(current);
        setAllowed(saved);
        setPreview(undefined);
        setStalePreview(false);
        setDraft(rule?.policy);
        if (paused) ctx.setTab("Overview");
        setError("");
      }}
      apply={() => {
        if (stalePreview) {
          refreshPreview();
          throw new Error("Inventory changed since this preview. Review the refreshed preview before applying.");
        }
        try {
          if (paused && current && !preview) demo.preview(n, current, saved).save();
          else preview?.save();
        } catch (e) {
          // Keep the operator's draft intact on stale preview and require a fresh review (#807/#749).
          setPreview(undefined);
          setStalePreview(true);
          setError((e as Error).message || "Inventory changed since this preview. Review again before applying.");
          throw e;
        }
        if ((policyChanged || rule?.suspended) && draft) demo.savePolicy(n, draft);
        setPreview(undefined);
        setStalePreview(false);
        setAllowed(value ? extras : []);
        setError("");
        changed("Changes saved");
      }}
    >
      {paused && (
        <Note severity="warning" title="Controller changed">
          Check this network before restoring its assignments and policy.
          {n.bindings.some((b) => b.additional) && (
            <p>
              Additional profiles{" "}
              <ProfileList
                data={data}
                ids={n.bindings.filter((b) => b.additional).map((b) => b.profile)}
                label="Additional profiles"
              />
            </p>
          )}
        </Note>
      )}
      <Section title="Default profile" icon={Network}>
        <Choice
          value={value}
          label="Default profile"
          edited={value !== current}
          options={[{ value: "", label: "Unmanaged" }, ...defaultOptions(data)]}
          onChange={(v) => change(v, allowed)}
        />
        {!value && current ? (
          <Note severity="warning">
            Removes this network’s default profile{saved.length > 0 ? " and additional profiles" : ""} along with
            managed DNS redirection. Clients relying on this network may lose DNS resolution where gateway zone firewall
            policies block non-Picket DNS, until a profile or an explicit UniFi exception is in place.
          </Note>
        ) : (
          <p>{networkProfileHelp(value)}</p>
        )}
      </Section>
      {value && (
        <Section title="Additional profiles" icon={ListPlus}>
          <AdditionalProfiles data={data} profile={value} saved={saved} selected={extras} select={(ids) => change(value, ids)} />
          <p>Clients that inherit this network can request these profiles by name over DoH or DoT.</p>
        </Section>
      )}
      {preview && <NetworkPreviewSection n={n} preview={preview} current={current} value={value} data={data} />}
      {stalePreview && (
        <Note severity="warning" title="Preview out of date" action={
          <button type="button" className="text-link" onClick={refreshPreview}>Review again</button>
        }>
          Your draft was kept. Generate a fresh preview before applying changes.
        </Note>
      )}
      {error && <Note severity="warning">{error}</Note>}
      {draft && rule?.editable && <NetworkPolicySection draft={draft} savedPolicy={rule.policy} setDraft={setDraft} />}
      {rule?.editable && draft?.destination && draft.destination !== "off" && (
        <FirewallAdvancedSection destination={draft.destination} firewall={firewall} configure={configure} />
      )}
    </InlineEdit>
  );
}

function networkDefaultProfileValue(primary: string | undefined, paused: boolean, data: Data, go: Go) {
  if (primary === NO_DEFAULT) return "None";
  if (primary) return <ProfileLabel data={data} go={go} id={primary} />;
  return paused ? "Paused" : "Unmanaged";
}

export function NetworkDetails({ n, ctx }: Readonly<{ n: Net; ctx: DetailProps }>) {
  const { data, go, tab, setTab } = ctx;
  const rule = data.policies.find((p) => p.network === n.id && p.edge === n.edge);
  const primary = mainBinding(n)?.profile;
  const additional = networkProfiles(n).filter((b) => b.additional);
  const paused = Boolean(rule?.suspended || n.bindings.some((b) => b.state === "controller_changed"));
  const gateway = data.edges.find((e) => e.id === n.edge);
  const pending = !paused && gateway?.connection?.state === "pending";
  const alerts = data.alerts.filter((a) =>
    a.state === "open" && a.area === "health" && a.edge === n.edge &&
    (a.details as { network?: string } | null)?.network === n.id);
  const devices = data.clients.filter((d) => d.edge === n.edge && asClient(d).network_id === n.id);
  return (
    <Panels
      tab={tab}
      setTab={setTab}
      items={[
        {
          label: "Overview",
          content: <>
            <Identity icon={<div className="emblem"><Network /></div>} title={`VLAN ${n.vlan}`}>
              {data.edge(n.edge)}
            </Identity>
            <InventoryNotice ctx={ctx} edge={n.edge} />
            {!gateway?.online && (
              <OfflineNotice edge={n.edge} ctx={ctx}>
                {pending ? "Assignment pending. Showing the last reported settings until the gateway reconnects."
                  : "Network status was last reported before disconnection."}
              </OfflineNotice>
            )}
            {paused && (
              <Note
                severity="warning"
                title="Controller changed"
                action={
                  <a className="text-link" {...setTab.link("Settings")}>
                    Review settings
                  </a>
                }
              >
                Network assignments or policies are paused.
              </Note>
            )}
            {pending && gateway.online && (
              <Note title="Assignment pending" severity="warning">The gateway has yet to confirm the latest assignments.</Note>
            )}
            {alerts.map((alert) => (
              <Note key={alert.id} title="Network alert" severity={alert.severity === "info" ? undefined : alert.severity}
                action={<AlertLink alert={alert} go={go} />}>
                {alert.name}
              </Note>
            ))}
            <Section title="Network status">
              <FactList
                rows={[
                  { label: "Default profile", value: networkDefaultProfileValue(primary, paused, data, go) },
                  {
                    label: "Additional profiles",
                    value: (
                      <ProfileList
                        data={data}
                        go={go}
                        ids={additional.map((b) => b.profile)}
                        label="Additional profiles"
                      />
                    ),
                  },
                  { label: "Subnet", value: n.subnets?.join(", ") },
                ]}
              />
            </Section>
            <Section title={`Client devices · ${devices.length}`}>
              <StationList go={go} list={devices} />
            </Section>
          </>,
        },
        { label: "Settings", content: <NetworkAccess key={`${n.edge}:${n.id}:${n.generation}`} n={n} ctx={ctx} rule={rule} /> },
      ]}
    />
  );
}
