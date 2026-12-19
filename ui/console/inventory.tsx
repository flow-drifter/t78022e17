import { timestamp, relativeTime } from "./time";
import { groupBy } from "./group";
import { NO_DEFAULT } from "../demo/unifi";
import type { Duplicable } from "./layers";
import { icons } from "./icons";
import { EdgePerformance } from "./performance";
import { EdgeSettings, EdgeDetails } from "./edges";

import { Action, ActionHint, InlineEdit, MembershipChoices, NameCard } from "./actions";
import { useState } from "react";
import type { NetworkPolicy, ProfileFirewall } from "../src/api/schema";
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
  FactList,
  Note,
  OfflineNotice,
  Panels,
  LinkRow,
  Activity,
  QueryList,
  State,
  ProfileLabel,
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
export function Connection({ d }: { d: Station }) {
  return d.uplink?.essid ? (
    <span className="connection">
      <Wifi />
      {d.uplink.essid}
    </span>
  ) : d.uplink?.port ? (
    <span className="connection">
      <Cable />
      Port {d.uplink.port}
    </span>
  ) : (
    <span className="muted">—</span>
  );
}
const missingAssignment = "Core hasn’t issued a DNS assignment for the gateway. Picket can’t confirm which profiles apply to this device.";
export function accessLabel(refusal?: string | null, missing = false) {
  if (missing) return "No assignment";
  if (refusal === "default_none") return "None";
  if (refusal === "network_unassigned") return "Blocked";
  return refusal ? reason(refusal) : "—";
}
export function AccessStatus({
  refusal,
  missing = false,
  inTable = false,
  hasProfiles = false,
}: {
  refusal?: string | null;
  missing?: boolean;
  inTable?: boolean;
  hasProfiles?: boolean;
}) {
  if (!refusal && !missing) return hasProfiles ? null : <span className="muted">—</span>;
  const label = accessLabel(refusal, missing);
  if (isPolicyRefusal(refusal)) return <State>{hasProfiles ? "Named only" : label}</State>;
  if (!inTable) return <State tone="amber">{label}</State>;
  const hint = missing
    ? missingAssignment
    : refusal === "group_conflict"
      ? "Profile conflict. Multiple UniFi groups assign different profiles, so DNS requests without a profile name are refused."
      : label + ". DNS requests without a profile name are refused.";
  return (
    <ActionHint hint={hint}>
      <button type="button" title="" aria-label={label} className="state amber">
        <AlertIcon severity="warning" size={16} />
        {!hasProfiles && label}
      </button>
    </ActionHint>
  );
}
function DeviceProfile({ d, data, go }: { d: Station; data: Data; go?: Go }) {
  const p = policy(d);
  return p?.profile ? <ProfileLabel id={p.profile} data={data} go={go} /> : <AccessStatus refusal={p?.refusal} />;
}
function NamedProfiles({ d, data, go }: { d: Station; data: Data; go?: Go }) {
  const named = d.effective[0]?.named;
  if (!named?.profiles.length) return <AccessStatus refusal={named?.refusal} />;
  return (
    <div className="chips">
      {named.profiles.map((id) => (
        <ProfileLabel key={id} data={data} id={id} go={go} />
      ))}
    </div>
  );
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
  return [[NO_DEFAULT, "None"], ...profileOptions(data)];
}

function networkProfiles(network?: Net) {
  return network?.bindings.filter((b) => b.state === "active" && b.profile !== NO_DEFAULT) ?? [];
}

function sameProfiles(a: string[], b: string[]) {
  return a.length === b.length && a.every((id) => b.includes(id));
}

function AdditionalProfiles({ data, profile, saved, selected, select }: {
  data: Data;
  profile: string;
  saved: string[];
  selected: string[];
  select: (ids: string[]) => void;
}) {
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

function DeviceAccess({ d, ctx, edge }: { d: Station; ctx: DetailProps; edge?: Data["edges"][number] }) {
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
  const baseline = inherited === NO_DEFAULT ? "None" : !inherited ? "Unmanaged" : undefined;
  const options = defaultOptions(data);
  if (network) options.unshift(["", "Network default"]);
  const filtered = !!network && ctx.overridesOnly;
  const dns = (
    <Choice
      label="Default profile"
      value={profile}
      inherited={profile === "?" ? "Choose one profile" : network ? baseline ?? <ProfileLabel data={data} id={inherited} /> : "Unassigned"}
      edited={profile !== initial}
      onChange={setProfile}
      options={options}
    />
  );
  const extras = allowed.filter((id) => id !== profile);
  const extrasChanged = !sameProfiles(extras, d.allowed);
  const edited = profile !== "?" && (profile !== initial || extrasChanged);
  if (!data.active(d.edge))
    return edge ? (
      <EdgeSettings edge={edge} ctx={ctx} />
    ) : (
      <OfflineNotice edge={d.edge} ctx={ctx}>
        Settings are unavailable until the gateway reconnects.
      </OfflineNotice>
    );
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
  const profileNotice = profile === "?" ? (
    <Note severity="warning" title={reason("group_conflict")}>
      Choose a single default to resolve the conflict.
    </Note>
  ) : requested ? (
    <p className="field-info" role="status">
      <Info size={14} aria-hidden />
      <span>{profile === initial
        ? `Waiting for ${data.edge(d.edge)} to confirm ${requested.name}.`
        : refusesDefault
          ? `Saving cancels the request for ${requested.name} and blocks DNS without a profile name.`
          : `Saving will cancel the pending request for ${requested.name}.`}</span>
    </p>
  ) : null;
  if (edge) {
    return (
      <EdgeSettings edge={edge} ctx={ctx} device={{ dirty, apply, cancel }}>
        <NameCard saved={d.name} name={name} set={setName}>
          {pending ? <PendingAdoption /> : (
            <div className="field">
              <SettingLabel label="Default profile" help={defaultHelp} />
              {dns}
              {profileNotice ?? (refusesDefault && <p>{noDefault}</p>)}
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
      {network && <OverrideFilter title="Client settings" count={profile ? 1 : 0} pending={profile !== initial} ctx={ctx} />}
      {(!filtered || name !== d.name) && <NameCard saved={d.name} name={name} set={setName} />}
      {pending ? <PendingAdoption /> : (
        <>
          {network ? (
            (!filtered || profile || profile !== initial) && (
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
                {profileNotice ?? (
                  <p>
                    {!inherited
                      ? "UniFi handles this network’s DNS. These permissions apply only to requests reaching Picket."
                      : refusesDefault ? noDefault : defaultHelp}
                  </p>
                )}
              </section>
            )
          ) : (
            <Section title="Default profile" icon={icons.profiles}>
              {dns}
              {profileNotice ?? <p>{refusesDefault ? noDefault : defaultHelp}</p>}
            </Section>
          )}
          {profile !== "?" && (!filtered || extrasChanged) && (
            <Section title="Additional profiles" icon={ListPlus}>
              {additional}
              <p>{additionalHelp}</p>
              {!profile && inherited && (
                <div className="chips">
                  <small>From network</small>
                  {inheritedProfiles.map((b) => (
                    <ProfileLabel key={b.id} id={b.profile} data={data} />
                  ))}
                  {!inheritedProfiles.length && "None"}
                </div>
              )}
            </Section>
          )}
        </>
      )}
    </InlineEdit>
  );
}
export function TopDomains({ logs, data }: { logs: Log[]; data: Data }) {
  const [blocked, setBlocked] = useState(false);
  const matching = blocked ? logs.filter((l) => l.decision === "block") : logs;
  const top = [...groupBy(matching, (l) => l.qname)]
    .sort(([, a], [, b]) => b.length - a.length).slice(0, 5);
  return (
    <Section title="Top domains" action={
      <div className="segments domain-scope" role="group" aria-label="Top domains">
        <button aria-pressed={!blocked} onClick={() => setBlocked(false)}>Requested</button>
        <button aria-pressed={blocked} onClick={() => setBlocked(true)}>Blocked</button>
      </div>
    }>
      {top.length ? <FactList rows={top.map(([name, hits]) => [data.display(name), hits.length])} />
        : <p>{blocked ? "No blocked queries" : "No queries"} in this time range.</p>}
    </Section>
  );
}

function InventoryNotice({ ctx, edge }: { ctx: DetailProps; edge: string }) {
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

export function DeviceDetails({ d, ctx }: { d: Station; ctx: DetailProps }) {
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
  const peers = data.stations.filter((s) => data.parent(s)?.id === d.id);
  const p = policy(d);
  const logs = recent(
    data.queries.filter((l) => served ? servedForClients(l, d) : l.device === d.mac && l.edge === d.edge),
    range,
  );
  const refusal = p?.refusal;
  const used = [...groupBy(logs, (l) => l.profile ?? "")].filter(([id]) => id);

  const activity = (
    <Section title="DNS activity" action={<small>{rangeLabel(range)}</small>}>
      <Activity logs={logs} range={range} />
    </Section>
  );
  return (
    <>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          [
            "Overview",
            <>
              <div className="identity">
                <DeviceArt device={d} size={66} />
                <div>
                  <h2>{deviceKind(d)}</h2>
                  <div className="under">
                    <State tone={online(d) ? "green" : "gray"}>{online(d) ? "Online" : "Offline"}</State>
                  </div>
                </div>
              </div>
              <InventoryNotice ctx={ctx} edge={d.edge} />
              {!gatewayEdge && !data.active(d.edge) && (
                <OfflineNotice edge={d.edge} ctx={ctx}>
                  {p ? "The gateway hasn't confirmed this assignment." : "The gateway hasn’t reported its current status."} UniFi inventory may be out of date.
                </OfflineNotice>
              )}
              {gatewayEdge && <EdgeDetails edge={gatewayEdge} ctx={ctx} />}
              {!p ? (
                <Note
                  severity="warning"
                  title="No assignment"
                  action={<a className="text-link" {...go.link("diagnostics", "core", d.edge)}>View logs <ArrowUpRight size={14} /></a>}
                >
                  {missingAssignment}
                </Note>
              ) : refusal === "pending_adoption" ? (
                <PendingAdoption />
              ) : refusal && !isPolicyRefusal(refusal) ? (
                <Note severity="warning" title={reason(refusal)}>
                  {refusal === "group_conflict" ? (
                    <>
                      {d.profiles.map((id) => (
                        <ProfileLabel key={id} data={data} id={id} />
                      ))}{" "}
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
              ) : null}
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
              {!!allows.length && (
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
              )}
              {p && <Section title="Effective protection">
                <FactList
                  rows={[
                    ["Default profile", <DeviceProfile d={d} data={data} go={go} />],
                    refusal === "network_unassigned"
                      ? ["Reason", reason(refusal)]
                      : [
                          "Assigned by",
                          refusal === "group_conflict"
                            ? "Conflicting client groups"
                            : p.selected === "network_profile"
                              ? "Network default"
                              : p.selected === "device_tag"
                                ? "Device tag"
                                : p.selected === "group_profile"
                                  ? "Client group"
                                  : "—",
                        ],
                    ["Named DoH / DoT", <NamedProfiles d={d} data={data} go={go} />],
                  ]}
                />
                {(!!d.effective[0]?.named.profiles.length || refusal === "default_none") && (
                  <details className="access-source">
                    <summary>How profiles are assigned</summary>
                    {net && p.selected === "network_profile" && !!inheritedProfiles.length && (
                      <p>
                        {net.name} supplies{" "}
                        {inheritedProfiles.map((b) => (
                          <ProfileLabel key={b.id} id={b.profile} data={data} />
                        ))}{" "}
                        for named requests.
                      </p>
                    )}
                    {(d.profiles.length > 0 || d.allowed.length > 0) && (
                      <>
                        <strong>{"adoption" in d ? "UniFi device tags" : "UniFi client groups"}</strong>
                        {d.profiles.map((id) => (
                          <code key={id}>{id === NO_DEFAULT ? NO_DEFAULT : "Picket:Default:" + id}</code>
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
              </Section>}
              <Section title="Connection">
                <FactList
                  rows={[
                    ["IP address", d.ips?.join(", ")],
                    ["MAC address", <code>{d.mac.toUpperCase()}</code>],
                    ...(net
                      ? [
                          [
                            "Network",
                            <a className="text-link" {...go.link("networks", net.id)}>
                              {net.name}
                              <ArrowUpRight />
                            </a>,
                          ] as const,
                        ]
                      : []),
                    ...(!gatewayEdge ? [["Gateway", <GatewayLabel data={data} edge={d.edge} go={go} />] as const] : []),
                    ...(parent
                      ? [
                          ["Connected via", <DeviceLabel device={parent} go={go} />] as const,
                          ["Uplink", <Connection d={d} />] as const,
                        ]
                      : []),
                    ["Last seen", relativeTime(d.last_seen)],
                  ]}
                />
              </Section>
              {peers.length > 0 && (
                <Section title="Connected devices">
                  <StationList list={peers} go={go} />
                </Section>
              )}
            </>,
          ],
          [
            "Activity",
            <>
              {gatewayEdge && (
                <div className="segments traffic-scope" role="group" aria-label="DNS traffic">
                  <button aria-pressed={!clients} onClick={() => setClients(false)}>Gateway’s own</button>
                  <button aria-pressed={clients} onClick={() => setClients(true)}>Client requests</button>
                </div>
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
          ],
          ...(gatewayEdge ? [["Performance", <EdgePerformance edge={gatewayEdge} demo={ctx.demo} range={range} />] as const] : []),
          ["Settings", <DeviceAccess d={d} ctx={ctx} edge={gatewayEdge} />],
        ]}
      />
    </>
  );
}
export function StationList({ list, go }: { list: Station[]; go: Go }) {
  return list.length ? (
    <>
      {list.map((d) => (
        <LinkRow key={d.id} go={go} page={"adoption" in d ? "unifi" : "clients"} id={d.id} label={<DeviceLabel device={d} />} />
      ))}
    </>
  ) : (
    <p>No devices in this group.</p>
  );
}
type NetworkFirewall = Omit<ProfileFirewall, "grace_s">;
const firewallDefaults: Required<NetworkFirewall> = {
  add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false,
};
export type DemoPolicy = NetworkPolicy & { firewall?: NetworkFirewall };

function NetworkAccess({ n, ctx, rule }: { n: Net; ctx: DetailProps; rule?: Data["policies"][number] }) {
  const { data, demo, changed } = ctx;
  const [draft, setDraft] = useState<DemoPolicy | undefined>(rule?.policy);
  const firewall = { ...firewallDefaults, ...draft?.firewall };
  const savedPolicy: DemoPolicy | undefined = rule?.policy;
  const savedFirewall = { ...firewallDefaults, ...savedPolicy?.firewall };
  const configure = (changes: NetworkFirewall) => draft && setDraft({ ...draft, firewall: { ...firewall, ...changes } });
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
  const [value, set] = useState(current);
  const [allowed, setAllowed] = useState(saved);
  const extras = allowed.filter((id) => id !== value);
  const [preview, setPreview] = useState<ReturnType<Session["preview"]>>();
  const [error, setError] = useState("");
  function change(profile: string, selected: string[]) {
    const next = profile ? selected.filter((id) => id !== profile) : [];
    try {
      const unchanged = profile === current && sameProfiles(next, saved);
      setPreview(unchanged ? undefined : demo.preview(n, profile, next));
      set(profile);
      setAllowed(selected);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  if (!data.active(n.edge))
    return (
      <OfflineNotice edge={n.edge} ctx={ctx}>
        The last reported configuration is shown.
      </OfflineNotice>
    );
  return (
    <InlineEdit
      dirty={paused || !!preview || !!policyChanged}
      unsaved={!!preview || !!policyChanged}
      submit={paused ? "Confirm settings" : "Apply Changes"}
      cancel={() => {
        set(current);
        setAllowed(saved);
        setPreview(undefined);
        setDraft(rule?.policy);
        if (paused) ctx.setTab("Overview");
        setError("");
      }}
      apply={() => {
        if (paused && current && !preview) demo.preview(n, current, saved).save();
        else preview?.save();
        if ((policyChanged || rule?.suspended) && draft) demo.savePolicy(n, draft);
        setPreview(undefined);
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
              {n.bindings
                .filter((b) => b.additional)
                .map((b) => (
                  <ProfileLabel key={b.id} data={data} id={b.profile} />
                ))}
            </p>
          )}
        </Note>
      )}
      <Section title="Default profile" icon={Network}>
        <Choice
          value={value}
          label="Default profile"
          edited={value !== current}
          options={[["", "Unmanaged"], ...defaultOptions(data)]}
          onChange={(v) => change(v, allowed)}
        />
        {!value && current ? (
          <Note severity="warning">Unmanaged removes all network profiles and returns DNS to UniFi.</Note>
        ) : (
          <p>
            {!value ? "UniFi handles DNS on this network." : value === NO_DEFAULT
              ? noDefault
              : "Clients that inherit this profile use it for DNS, DoH and DoT. They can also request it by name."}
          </p>
        )}
      </Section>
      {value && (
        <Section title="Additional profiles" icon={ListPlus}>
          <AdditionalProfiles data={data} profile={value} saved={saved} selected={extras} select={(ids) => change(value, ids)} />
          <p>Clients that inherit this network can request these profiles by name over DoH or DoT.</p>
        </Section>
      )}
      {preview && (
        <Section title={`Affected devices · ${preview.changes.length}`} icon={icons.clients}>
          {preview.changes.map((c) => {
            const device = data.stations.find((d) => d.edge === n.edge && d.mac === c.id);
            return (
              <div className="change" key={c.id}>
                {device ? <DeviceLabel device={device} /> : <strong>{c.name}</strong>}
                {c.before.ordinary.profile !== c.after.ordinary.profile || c.before.ordinary.refusal !== c.after.ordinary.refusal ? (
                  <div>
                    {c.before.ordinary.profile ? <ProfileLabel data={data} id={c.before.ordinary.profile} /> : current ? "None" : "Unmanaged"}
                    <ArrowRight size={14} />
                    {c.after.ordinary.profile ? <ProfileLabel data={data} id={c.after.ordinary.profile} /> : value ? "None" : "Unmanaged"}
                  </div>
                ) : null}
                {!sameProfiles(c.before.named.profiles, c.after.named.profiles) && (
                  <div>
                    <small>Named DoH / DoT after saving</small>
                    <span className="chips">
                      {c.after.named.profiles.length
                        ? c.after.named.profiles.map((id) => <ProfileLabel key={id} data={data} id={id} />)
                        : "None"}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
          {!preview.changes.length && <p>No listed device would change profiles.</p>}
        </Section>
      )}
      {error && <Note severity="warning">{error}</Note>}
      {draft && rule?.editable && (
        <Section title="Network policy" icon={BrickWallShield}>
          <div className="field">
            <SettingLabel label="IPv6 DNS" help="Redirect sends DNS requests made over IPv6 to Picket. Reject refuses them. Devices can still look up IPv6 addresses over IPv4." />
            <Choice
              label="IPv6 DNS"
              edited={(draft.ipv6 ?? "reject") !== (rule.policy.ipv6 ?? "reject")}
              options={[
                ["reject", "Reject"],
                ["redirect", "Redirect"],
              ]}
              value={draft.ipv6 ?? "reject"}
              onChange={(ipv6) => setDraft({ ...draft, ipv6: ipv6 === "redirect" ? "redirect" : "reject" })}
            />
          </div>
          <div className="field">
            <SettingLabel label="Destination firewall" help="Controls which IP addresses devices can connect to. Monitor records connections that Enforce would block. Off leaves DNS filtering in place." />
            <div className="segments traffic-scope" role="group" aria-label="Destination firewall">
              {(["off", "monitor", "enforce"] as const).map((destination) => (
                <button type="button" key={destination} aria-pressed={(draft.destination ?? "off") === destination}
                  onClick={() => setDraft({ ...draft, destination })}>
                  {destination.charAt(0).toUpperCase() + destination.slice(1)}
                </button>
              ))}
            </div>
          </div>
          <p>{draft.destination === "enforce" ? "Block connections to destinations outside the allowed set."
            : draft.destination === "monitor" ? "Record what would be blocked without stopping connections."
              : "Picket does not restrict destinations on this network."}</p>
        </Section>
      )}
      {rule?.editable && draft?.destination && draft.destination !== "off" && (
        <SettingsGroup title="Advanced" icon={Settings} summary="Destination firewall">
          <Toggle label="Allow addresses from DNS answers"
            help="Add IP addresses returned by Picket to the firewall’s allowed destinations for the lifetime of the DNS answer plus the global grace period set in Settings → Destination firewall."
            value={firewall.add_entries}
            onChange={(add_entries) => configure({ add_entries, confirm_before_answer: false })} />
          {firewall.add_entries ? <>
            <div className="field">
              <SettingLabel label="Allow access for" help="Requesting device limits access to the device that looked up the address. All devices lets one lookup open access for everyone on the gateway." />
              <Choice label="Allow access for" value={firewall.granularity}
                options={[["per_device", "Requesting device"], ["global", "All devices on this gateway"]]}
                onChange={(value) => configure({ granularity: value === "global" ? "global" : "per_device" })} />
            </div>
            {draft.destination === "enforce" && <>
              <Toggle label="Confirm access before answering"
                help="Wait for the firewall to allow the returned addresses before sending the DNS reply. This can delay the reply while the gateway confirms access."
                value={firewall.confirm_before_answer}
                onChange={(confirm_before_answer) => configure({ confirm_before_answer })} />
              {firewall.confirm_before_answer ? <p>Return SERVFAIL if any address cannot be confirmed, including when the set is full.</p> :
                <div className="field">
                  <SettingLabel label="When the set is full" help="If the firewall has no room for another allowed IP address, Picket can send the DNS answer even though the connection may fail, or return a DNS error (SERVFAIL)." />
                  <Choice label="When the set is full" value={firewall.on_full}
                    options={[["reply_anyway", "Send the answer"], ["servfail", "Return SERVFAIL"]]}
                    onChange={(v) => configure({ on_full: v === "servfail" ? v : "reply_anyway" })} />
                </div>}
            </>}
          </> : <p>DNS answers will not open firewall access for devices on this network.</p>}
        </SettingsGroup>
      )}
    </InlineEdit>
  );
}
export function NetworkDetails({ n, ctx }: { n: Net; ctx: DetailProps }) {
  const { data, go, tab, setTab } = ctx;
  const rule = data.policies.find((p) => p.network === n.id && p.edge === n.edge);
  const primary = mainBinding(n)?.profile;
  const additional = networkProfiles(n).filter((b) => b.additional);
  const paused = rule?.suspended || n.bindings.some((b) => b.state === "controller_changed");
  const gateway = data.edges.find((e) => e.id === n.edge);
  const pending = !paused && gateway?.connection?.state === "pending";
  const alerts = data.alerts.filter((a) =>
    a.state === "open" && a.area === "health" && a.edge === n.edge &&
    (a.details as { network?: string } | null)?.network === n.id);
  const devices = data.clients.filter((d) => asClient(d).network_id === n.id);
  return (
    <>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          [
            "Overview",
            <>
              <div className="identity">
                <div className="emblem">
                  <Network />
                </div>
                <div>
                  <h2>VLAN {n.vlan}</h2>
                  <div className="under">{data.edge(n.edge)}</div>
                </div>
              </div>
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
                    [
                      "Default profile",
                      primary === NO_DEFAULT ? "None" : primary ? <ProfileLabel data={data} go={go} id={primary} /> : paused ? "Paused" : "Unmanaged",
                    ],
                    [
                      "Additional profiles",
                      additional.length ? additional.map((b) => <ProfileLabel key={b.id} data={data} go={go} id={b.profile} />) : "None",
                    ],
                    ["Subnet", n.subnets?.join(", ")],
                  ]}
                />
              </Section>
              <Section title={`Client devices · ${devices.length}`}>
                <StationList go={go} list={devices} />
              </Section>
            </>,
          ],
          ["Settings", <NetworkAccess n={n} ctx={ctx} rule={rule} />],
        ]}
      />
    </>
  );
}
