import { saysMore, whyWaiting } from "@/lib/plugins";
import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { bundlesOf, feedState, FEED_STATE } from "../src/features/feeds/state";
import { NO_DEFAULT } from "../demo/unifi";
import { DecisionFilters } from "./chart-filters";
import { capitalise, FilterPanel, DataTable, limit, tablePane, toggle, type FilterKind, type FilterGroup, type Selections } from "./table";
import { supportsPresets, presetLabel } from "./layers";
import { decisionColours } from "./decisions";
import { newKind, catalogPages, isArea, specs, fieldName, fieldValue, protocolName } from "./catalog";
import { icons } from "./icons";
import { NamesCell, firstNames } from "./more";
import { PluginState } from "./plugins";
import { saveFile } from "./recovery";
import { Fragment, useMemo, useState, useRef, useEffect, type ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  ChevronsUpDown,
  Columns3,
  Download,
  Funnel,
  Search,
  X,
  Globe,
} from "lucide-react";
import {
  lookupsOf,
  asClient,
  shortestRange,
  servedForClients,
  fmt,
  location,
  lowerLabel,
  mainBinding,
  memory,
  names,
  online,
  pages,
  isPolicyRefusal,
  policy,
  profileBundles,
  purpose,
  reason,
  recent,
  severityRank,
  type Data,
  type List,
  type LinkProps,
  type Log,
  type Station,
  type TimeSpan,
  feedCount,
} from "./model";
import {
  DisabledMark,
  AlertIcon,
  FeedIcon,
  FeedCategory,
  categoryName,
  feedSource,
  DeviceLabel,
  ListSearch,
  GatewayLabel,
  UnknownDevice,
  Pop,
  State,
  Toggle,
  ProfileLabel,
  ProfileList,
  Outcome,
  Activity,
  providerStates,
} from "./shared";
import { GuardStatus } from "./edges";
import { deviceKind } from "./art";
import { Connection, AccessStatus, accessLabel } from "./inventory";
import { buildState, edgeBuild } from "./details";

interface Cell {
  key: string | number;
  text: ReactNode;
  time?: boolean;
  className?: string;
}
const cell = (key: string | number, text: ReactNode = key): Cell => ({ key, text });
const timeCell = (key: string | number, text: ReactNode): Cell => ({ key, text, time: typeof text !== "string" });
type Row = {
  id: string;
  search: string;
  tags: string[];
  cells: Cell[];
  values?: Partial<Record<FilterKind, string[]>>;
  log?: Log;
};
type Column = [string, number, number?, boolean?]; // label, minimum width, collapse priority, right align
type QueryDevice = {
  id: string;
  label: string;
  station?: Station;
  source: string;
  edge: string;
  mac?: string | null;
  addresses: Set<string>;
};
const choices = (kind: FilterKind, ids: string[]): FilterGroup => ({
  kind,
  options: ids.map((id) => ({ id, text: id, label: capitalise(id) })),
});
const namedOptions = (items: { id: string; name: string }[]) =>
  items.map(({ id, name }) => ({ id, text: name + " " + id, label: name }));

type Table = {
  headers: Column[];
  rows: Row[];
  filters: string[];
  groups: FilterGroup[];
  sort?: number;
};
const nameCell = (title: string, icon: ReactNode, label: ReactNode = title) =>
  cell(
    title,
    <span className="name" title={title}>
      {icon}
      <span>{label}</span>
    </span>,
  );

/** An IPv6 address needs more room than the other values, a port number less. */
function columnWidth(column: string, index: number) {
  if (column === "ip") return 160;
  if (column === "port") return 90;
  if (column === "group") return 178;
  return index === 2 ? 156 : 132;
}

/** A provider that waits for its plugin is enabled too. */
const enabledLabel = ({ values }: Pick<Data["providers"][number], "values">) => (values.enabled === "Yes" ? "Enabled" : "Disabled");

function catalogTable(data: Data, page: keyof typeof catalogPages): Table {
  const spec = specs[page],
    Icon = icons[page];
  const key = spec.columns[0];
  const withPreset = supportsPresets(page);
  const labels = [...new Set(data[page].map((item) => presetLabel(page, item.values)))];
  const value = (item: (typeof data)[typeof page][number], field: string) => fieldValue(page, item, field, data);
  const values = [...new Set(data[page].map((r) => value(r, key)))];
  const groups: FilterGroup[] = [{ kind: "type", options: values.map((id) => ({ id, text: id, label: id })) }];
  if (withPreset) groups.push(choices("preset", labels));
  const filters = page === "providers" ? ["Enabled", "Disabled"] : [];
  return {
    headers: [
      ["Name", 235],
      ...(withPreset ? [["Preset", 150, 2] as Column] : []),
      ...spec.columns.map((col, i): Column => [fieldName(page, col), columnWidth(col, i), i + 1]),
    ],
    filters,
    groups,
    rows: data[page].map((item) => {
      const preset = withPreset ? presetLabel(page, item.values) : "";
      const cells = spec.columns.map((k) => {
        const field = value(item, k);
        if (k === "updated" && item.values.updated) return timeCell(field, relativeTime(field, undefined, { inline: true }));
        if (Array.isArray(item.values[k]) || !spec.fields.some((f) => f.key === k && f.ref)) return cell(field);
        return { ...cell(field, <span className="record-name">{field}</span>), className: k === "group" ? "related-name" : undefined };
      });
      return {
        id: item.id,
        search: [item.name, item.id, preset, item.values.source, item.values.module, ...cells.map((c) => c.key)].join(" "),
        tags: [page === "providers" ? enabledLabel(item) : value(item, key)],
        values: { type: [value(item, key)], preset: [preset] },
        cells: [nameCell(item.name, <Icon />), ...(withPreset ? [cell(preset)] : []), ...cells],
      };
    }),
  };
}

function deviceCell(device: Data["unifi"][number], issue?: string) {
  return cell(device.name, <DeviceLabel device={device} detail={issue && <State attention tone="amber">{issue}</State>} />);
}

function guardCell(e?: Data["edges"][number]) {
  return e ? cell(e.guard.status, <GuardStatus report={e.guard} />) : cell("—");
}

function guardIssue(e?: Data["edges"][number]) {
  if (e?.guard.status === "Not installed") return "Guard not installed";
  return e?.guard.status === "Failed" ? "Guard failed" : undefined;
}

function standaloneIssue(e: Data["edges"][number]) {
  if (e.delay) return "Firewall delay";
  if (!e.online && e.lastSeen) return "Gateway offline";
  return guardIssue(e);
}

function standaloneDeviceRow(d: Extract<Data["unifi"][number], { standalone: Data["edges"][number] }>, kind: string): Row {
  const e = d.standalone;
  const issue = standaloneIssue(e);
  return {
    id: d.id,
    search: [e.name, d.id, e.id, "gateway no controller", !e.online && !e.lastSeen ? "never connected" : "", e.guard.status, issue].join(" "),
    values: { type: [kind], guard: [e.guard.status] },
    tags: [e.online ? "Online" : "Offline", "Gateways", ...(issue ? ["Needs attention"] : [])],
    cells: [
      deviceCell(d, issue),
      cell(kind),
      guardCell(e),
      cell("—"),
      cell("—"),
      cell("—"),
      cell("No controller", <span className="muted">No controller</span>),
      cell(-1, "—"),
      cell(-1, "—"),
      cell(-1, "—"),
      e.lastSeen ? timeCell(e.lastSeen / 1000, relativeTime(e.lastSeen / 1000, undefined, { inline: true })) : cell(0, <span className="muted">Never connected</span>),
    ],
  };
}

function stationIssue(
  active: boolean,
  request: ReturnType<Data["grantRequest"]>,
  edge: Data["edges"][number] | undefined,
  site: NonNullable<Data["edges"][number]["connection"]>["site"] | undefined,
  assignment: ReturnType<typeof policy>,
) {
  if (!active) return "Gateway offline";
  if (request && request.refusal) return "Temporary allow refused";
  if (edge?.delay) return "Firewall delay";
  if (site && site.freshness !== "fresh") return "Inventory out of date";
  if (!assignment || (assignment.refusal && !isPolicyRefusal(assignment.refusal))) return accessLabel(assignment?.refusal, !assignment);
  return guardIssue(edge);
}

function stationNetworkCell(isGateway: boolean, clients: boolean, network: string | undefined, data: Data, edgeId: string) {
  if (isGateway) return cell("—");
  if (clients) return cell(network || "—");
  return cell(network || "—", <GatewayLabel data={data} edge={edgeId} />);
}

function stationDeviceRow(
  d: Station,
  kind: string,
  clients: boolean,
  data: Data,
  logs: Log[],
  range: TimeSpan,
): Row {
  const onlineNow = !!online(d),
    p = policy(d);
  const requests = logs.filter((l) => l.device === d.mac && l.edge === d.edge);
  const network = clients ? data.networkOf(d)?.name : data.edge(d.edge);
  const isGateway = Boolean("is_gateway" in d && d.is_gateway);
  const gateway = data.edges.find((e) => e.id === d.edge);
  const edge = isGateway ? gateway : undefined;
  const issue = stationIssue(data.active(d.edge), data.grantRequest(d), edge, gateway?.connection?.site, p);
  const tags = [
    onlineNow ? "Online" : "Offline",
    ...(issue ? ["Needs attention"] : []),
    ...(isGateway ? ["Gateways"] : []),
  ];
  const ip = d.ips?.[0] ?? "—";
  // Named access commonly includes the ordinary profile. Keep its position
  // first and use this same set for the column, search and the profile filter.
  const profiles = [...new Set([...(p?.profile ? [p.profile] : []), ...(d.effective[0]?.named.profiles ?? [])])];
  const access = [
    ...(p?.profile ? [] : [accessLabel(p?.refusal, !p)]),
    ...profiles.map((id) => data.profiles.find((profile) => profile.id === id)?.name ?? id),
  ].join(", ");
  return {
    id: d.id,
    values: {
      profile: profiles,
      access: [data.allowsFor(d).length ? "Temporary allows" : "No temporary allows"],
      type: [kind],
      guard: edge ? [edge.guard.status] : [],
    },
    tags,
    search: [
      d.name, d.id, ...(d.ips ?? []), d.mac, asClient(d).hostname, network, location(d), kind, edge?.guard.status,
      d.uplink?.essid, p?.profile, access, data.edge(d.edge), data.parent(d)?.name, p?.refusal && reason(p.refusal), issue,
    ].join(" "),
    cells: [
      deviceCell(d, issue),
      ...(clients ? [] : [cell(kind), guardCell(edge)]),
      cell(
        access,
        <ProfileList
          data={data}
          ids={profiles}
          label={"Profiles for " + d.name}
          empty={null}
          preview
          leading={!p?.profile && <AccessStatus refusal={p?.refusal} missing={!p} inTable hasProfiles={profiles.length > 0} />}
        />,
      ),
      cell(ip, <span className="num">{ip}</span>),
      stationNetworkCell(isGateway, clients, network, data, d.edge),
      cell(location(d) + String(d.uplink?.port ?? ""), <Connection d={d} />),
      cell(requests.length, <Activity logs={requests} range={range} size="mini" />),
      cell(requests.length),
      cell(requests.filter((l) => l.decision === "block").length),
      timeCell(d.last_seen ?? 0, relativeTime(d.last_seen, undefined, { inline: true })),
    ],
  };
}

function devicesTable(data: Data, page: "clients" | "unifi", logs: Log[], range: TimeSpan, byProfile: FilterGroup): Table {
  const clients = page === "clients";
  const infrastructure: Column[] = clients
    ? []
    : [
        ["Device type", 104, 2],
        ["Picket Guard", 122, 2],
      ];
  return {
    headers: [
      ["Name", clients ? 202 : 187],
      ...infrastructure,
      ["Profiles", clients ? 216 : 150, 1],
      ["IP address", 111, clients ? 3 : 4],
      [clients ? "Network" : "Gateway", clients ? 96 : 176, 5],
      ["Connection", 99, 4],
      ["Activity", 96, clients ? 2 : 3],
      ["Queries", 82, clients ? 3 : 4, true],
      ["Blocked", 88, 6, true],
      ["Last seen", 100, 7, true],
    ],
    filters: ["Online", "Offline", ...(clients ? [] : ["Gateways"]), "Needs attention"],
    groups: clients
      ? [byProfile, choices("access", ["Temporary allows", "No temporary allows"])]
      : [
          byProfile,
          choices("type", [...new Set(data.unifi.map(deviceKind))]),
          choices("guard", [...new Set(data.edges.map((e) => e.guard.status))]),
        ],
    sort: 6 + infrastructure.length,
    rows: data[page].map((d) => {
      const kind = deviceKind(d);
      if ("standalone" in d) return standaloneDeviceRow(d, kind);
      return stationDeviceRow(d, kind, clients, data, logs, range);
    }),
  };
}

function networkDefaultCell(id: string | undefined, paused: boolean, data: Data) {
  if (id === NO_DEFAULT) return cell(id, <State>None</State>);
  if (id) return cell(id, <ProfileLabel id={id} data={data} />);
  return cell("", <State tone={paused ? "amber" : "gray"}>{paused ? "Review settings" : "Unmanaged"}</State>);
}

function networkDnsCell(id: string | undefined, live: boolean, paused: boolean) {
  if (paused) return cell("Paused", <State attention tone="amber">Paused</State>);
  if (!live) return cell("Pending", <State tone="amber">Pending</State>);
  const label = id ? "Redirected" : "UniFi";
  return cell(label, <State tone={id ? "green" : "gray"}>{label}</State>);
}

/** The name the Gateway column shows, which can differ from the one of the Picket edge on it. */
const gatewayName = (data: Data, edge: string) =>
  data.unifi.find((d) => d.id === data.edges.find((e) => e.id === edge)?.gatewayId)?.name;

function networksTable(data: Data, byProfile: FilterGroup): Table {
  return {
    headers: [
      ["Network", 150],
      ["VLAN", 74, 3],
      ["Subnet", 131, 4],
      ["Default profile", 122, 1],
      ["DNS", 112, 2],
      ["Gateway", 176, 5],
      ["Clients", 72, 3, true],
    ],
    filters: ["Assigned", "Unassigned"],
    groups: [byProfile],
    rows: data.networks.map((n) => {
      const id = mainBinding(n)?.profile;
      const count = data.clients.filter((d) => d.edge === n.edge && asClient(d).network_id === n.id).length;
      const live = data.active(n.edge);
      const paused =
        n.bindings.some((b) => b.state === "controller_changed") ||
        data.policies.some((p) => p.network === n.id && p.edge === n.edge && p.suspended);
      return {
        id: n.id,
        values: { profile: n.bindings.filter((b) => b.state === "active").map((b) => b.profile) },
        tags: [id ? "Assigned" : "Unassigned"],
        search: [n.name, n.id, id === NO_DEFAULT ? "None" : id, n.vlan, data.edge(n.edge), gatewayName(data, n.edge), n.subnets?.join()].join(" "),
        cells: [
          n.enabled === false
            ? cell(n.name, <span className="marked-name">{nameCell(n.name, <icons.networks />).text}<DisabledMark /></span>)
            : nameCell(n.name, <icons.networks />),
          cell(n.vlan ?? "—"),
          cell(n.subnets?.[0] ?? "—"),
          networkDefaultCell(id, paused, data),
          networkDnsCell(id, live, paused),
          cell(data.edge(n.edge), <GatewayLabel data={data} edge={n.edge} />),
          cell(count),
        ],
      };
    }),
  };
}

function profilesTable(data: Data, logs: Log[], range: TimeSpan): Table {
  return {
    headers: [
      ["Profile", 176],
      ["Default clients", 82, 2, true],
      ["Default networks", 90, 3, true],
      ["Bundles", 84, 4, true],
      ["Upstream", 106, 5],
      ["Activity", 100, 3],
      ["Queries", 84, 1, true],
      ["Blocked", 86, 2, true],
    ],
    filters: [],
    groups: [{ kind: "bundle", options: namedOptions(data.bundles) }],
    rows: data.profiles.map((p) => {
      const requests = logs.filter((l) => l.profile === p.id);
      const bundles = profileBundles(p);
      return {
        id: p.id,
        tags: [],
        values: { bundle: bundles },
        search: [p.name, p.id, p.dns_name, p.upstream_group, ...bundles].join(" "),
        cells: [
          nameCell(p.name, <icons.profiles />, <ProfileLabel data={data} id={p.id} />),
          cell(data.clients.filter((d) => policy(d)?.profile === p.id).length),
          cell(data.networks.filter((n) => mainBinding(n)?.profile === p.id).length),
          cell(bundles.length),
          cell(data.groups.find((g) => g.id === p.upstream_group)?.name ?? "—"),
          cell(requests.length, <Activity logs={requests} range={range} size="mini" />),
          cell(requests.length),
          cell(requests.filter((l) => l.decision === "block").length),
        ],
      };
    }),
  };
}

function feedStatusCell(state: ReturnType<typeof feedState>) {
  if (!state) return cell("—", <State>—</State>);
  if (state === "held") return cell("Held", <State attention tone="amber">Held</State>);
  const { label } = FEED_STATE[state];
  if (state === "failing" || state === "rejected") {
    return cell(label, <State attention tone="red">{label}</State>);
  }
  if (state === "retry") {
    return cell(label, <State tone="amber">{label}</State>);
  }
  if (state === "busy") {
    return cell(label, <State tone="blue">{label}</State>);
  }
  if (state === "off" || state === "provider_off" || state === "empty") {
    return cell(label, <State tone="gray">{label}</State>);
  }
  return cell(label, <State tone="green">{label}</State>);
}

function feedsTable(data: Data): Table {
  const providers = providerStates(data);
  return {
    headers: [
      ["Feed", 223],
      ["Status", 126, 2],
      ["Source", 97, 3],
      ["Category", 109, 5],
      ["Records", 93, 1, true],
      ["Decided · 24h", 110, 4, true],
      ["Updated", 95, 6, true],
    ],
    sort: 4,
    filters: ["Provider", "Manual", "Picket", "Held"],
    groups: [
      choices("status", ["Unused", "Needs attention"]),
      {
        kind: "category",
        options: [...new Set(data.feeds.map((f) => f.category ?? "mixed"))].map((id) => ({
          id,
          text: id,
          label: <FeedCategory category={id} />,
        })),
      },
    ],
    rows: data.feeds.map((f) => {
      const state = feedState(f, f.status, providers);
      const held = state === "held";
      const status = [];
      if (!bundlesOf(f.id, data.bundles).length) status.push("Unused");
      if (held || state === "failing" || state === "rejected" || state === "retry") status.push("Needs attention");
      const count = feedCount(f);
      const updated = f.status.last_change || f.status.latest_run?.confirmed_at;
      return {
        id: f.id,
        values: { status, category: [f.category ?? "mixed"] },
        tags: [f.provider ? "Provider" : feedSource(f), ...(held ? ["Held"] : [])],
        search: [f.name, f.id, feedSource(f), f.category, f.format].join(" "),
        cells: [
          nameCell(f.name, <FeedIcon feed={f} />),
          feedStatusCell(state),
          cell(feedSource(f)),
          cell(f.category ?? "mixed", categoryName(f.category)),
          cell(count, fmt(count)),
          cell(f.status.hits_24h?.decisive ?? "—"),
          timeCell(updated ?? "", relativeTime(updated, undefined, { inline: true })),
        ],
      };
    }),
  };
}

function bundlesTable(data: Data): Table {
  return {
    headers: [
      ["Bundle", 202],
      ["Purpose", 94, 4],
      ["Feeds", 62, 5, true],
      ["Records", 94, 1, true],
      ["RAM / edge", 108, 2, true],
      ["Last built", 98, 6, true],
      ["Build", 132, 3],
    ],
    filters: ["Block", "Allow", "IDS", "Ignore", "Other"],
    groups: [
      {
        kind: "feed",
        options: data.feeds.map((f) => ({
          id: f.id,
          text: f.name + " " + f.id,
          label: (
            <span className="feed-label">
              <FeedIcon feed={f} />
              {f.name}
            </span>
          ),
        })),
      },
    ],
    sort: 3,
    rows: data.bundles.map((b) => {
      const edge = edgeBuild(b);
      const status = buildState(b);
      const built = b.purpose !== "ignore";
      return {
        id: b.id,
        search: [b.name, b.id, b.purpose, ...(b.feeds ?? []).map((f) => f.feed)].join(" "),
        values: { feed: (b.feeds ?? []).map((f) => f.feed) },
        tags: [edge || b.purpose === "ids" || !built ? purpose(b.purpose) : "Other"],
        cells: [
          b.trial_profile ? cell(b.name, <span className="marked-name">
            {nameCell(b.name, <icons.bundles />).text}<small>Trial</small>
          </span>) : nameCell(b.name, <icons.bundles />),
          cell(purpose(b.purpose)),
          cell(b.feeds?.length || 0),
          cell(edge ? b.keys : -1, edge ? fmt(b.keys) : "—"),
          cell(edge ? b.ram : -1, edge ? memory(b.ram) : "—"),
          built ? timeCell(b.build.built_at ?? "", relativeTime(b.build.built_at, undefined, { inline: true })) : cell("", "—"),
          built ? cell(status.label, <State attention={status.tone === "red"} tone={status.tone}>{status.label}</State>) : cell("", "—"),
        ],
      };
    }),
  };
}

function queriesTable(data: Data, logs: Log[], byProfile: FilterGroup): Table {
  // Keep ended trials discoverable for as long as the log contains their matches.
  const trials = new Set(data.profiles.flatMap((p) => (p.trial_bundles ?? []).map((id) => p.id + "/" + id)));
  const devices = new Map<string, QueryDevice>();
  const source = (l: Log) => {
    const station = data.stationFor(l);
    const id = station?.id ?? JSON.stringify([l.edge, l.source_addr]);
    let device = devices.get(id);
    if (!device) {
      device = {
        id,
        label: station?.name ?? "Unknown device · " + l.source_addr + " · " + data.edge(l.edge),
        station,
        source: l.source_addr,
        edge: data.edge(l.edge),
        mac: l.device,
        addresses: new Set(station?.ips),
      };
      devices.set(id, device);
    }
    device.addresses.add(l.source_addr);
    return device;
  };
  const sources = new Map(data.queries.map((log) => {
    const trial = (log.trials ?? []).map((hit) => `${log.profile}/${hit.bundle}`);
    for (const key of trial) trials.add(key);
    return [log.id, { device: source(log), trial }];
  }));
  return {
    groups: [
      {
        kind: "device",
        options: [...devices.values()]
          .sort((a, b) => a.label.localeCompare(b.label))
          .map((d) => ({
            id: d.id,
            text: [d.label, d.station && asClient(d.station).hostname, d.mac, ...d.addresses].join(" "),
            label: d.station ? (
              <DeviceLabel device={d.station} detail={d.source} />
            ) : (
              <UnknownDevice address={d.source + " · " + d.edge} />
            ),
            chip: d.station && <DeviceLabel device={d.station} />,
          })),
      },
      byProfile,
      choices("lookup", ["inline", "background", "none"]),
      {
        kind: "trial",
        options: [...trials].map((id) => {
          const [profile, bundle] = id.split("/");
          const profileName = data.profiles.find((p) => p.id === profile)?.name ?? "Removed profile";
          const bundleName = data.bundles.find((b) => b.id === bundle)?.name ?? "Removed bundle";
          const label = profileName + " · " + bundleName;
          return { id, text: label, label, chip: "Trial · " + label };
        }),
      },
    ],
    headers: [
      ["Domain", 207],
      ["Decision", 102, 1],
      ["Device", 189, 3],
      ["Profile", 86, 4],
      ["Type", 59, 5],
      ["Protocol", 84, 6],
      ["Date and time", 167, 2, true],
    ],
    filters: [],
    rows: logs.map((l) => {
      const { device, trial } = required(sources.get(l.id), "query source");
      const stamp = timestamp(l.ts, undefined, { inline: true });
      const domain = data.display(l.qname);
      const lookup = [];
      if (lookupsOf(l).length) lookup.push("inline");
      if (l.async_waterfall?.spans.length) lookup.push("background");
      if (!lookup.length) lookup.push("none");
      return {
        id: l.id,
        log: l,
        values: { device: [device.id], profile: [l.profile ?? ""], lookup, trial },
        tags: [names[l.decision] ?? l.decision],
        search: [
          l.qname,
          ...lookupsOf(l).map((x) => "lookup:" + x.provider),
          ...(l.async_waterfall?.spans ?? []).map((x) => "lookup:" + x.provider),
          device.label,
          device.station && asClient(device.station).hostname,
          l.qtype,
          l.source_addr,
          l.device,
          l.profile && "profile:" + l.profile,
          l.proto,
          ...l.answers,
          ...l.targets,
          ...l.cname,
        ].join(" "),
        cells: [
          cell(
            domain,
            <div className="query-name">
              {nameCell(domain, <Globe />).text}
              <small>{stamp}</small>
            </div>,
          ),
          cell(l.decision, <Outcome l={l} />),
          cell(
            device.label,
            device.station ? <DeviceLabel device={device.station} /> : <UnknownDevice address={l.source_addr} />,
          ),
          cell(l.profile ?? "", <ProfileLabel id={l.profile} data={data} />),
          cell(l.qtype),
          cell(protocolName(l.proto)),
          timeCell(l.ts, stamp),
        ],
      };
    }),
  };
}

function pluginsTable(data: Data): Table {
  return {
    headers: [
      ["Plugin", 235],
      ["Version", 96, 2],
      ["Status", 240, 1],
      ["Providers", 160, 3],
      ["Uploaded", 100, 4, true],
    ],
    filters: ["Running", "Waiting", "Switched off"],
    groups: [],
    rows: data.plugins.map((p) => {
      const running = p.waiting ? "Waiting" : "Running";
      const status = p.off ? "Switched off" : running;
      const providers = p.providers.map((used) => used.name);
      return {
        id: p.id,
        tags: [status],
        search: [p.name, p.module, p.version, status, ...providers].join(" "),
        cells: [
          nameCell(p.name, <icons.plugins />),
          cell(p.version),
          cell(status, <><PluginState plugin={p} />{p.waiting && saysMore(p.waiting, p) && <small className="under plugin-reason">{whyWaiting(p.waiting, { ...p, own: true })}</small>}</>),
          cell(firstNames(providers, { shown: 2 }) || "None", <NamesCell names={providers} none="None" />),
          timeCell(p.uploaded_at, relativeTime(p.uploaded_at, undefined, { inline: true })),
        ],
      };
    }),
  };
}

function alertsTable(data: Data): Table {
  return {
    headers: [
      ["Alert", 254],
      ["Status", 88, 1],
      ["Type", 106, 2],
      ["Area", 78, 4],
      ["Severity", 108, 1],
      ["Last seen", 88, 4, true],
    ],
    filters: ["Open", "Resolved"],
    sort: 4,
    groups: [
      choices("type", ["operational", "security"]),
      choices("severity", ["critical", "warning", "info"]),
      choices("area", ["health", "lists", "traffic"]),
    ],
    rows: data.alerts.map((a) => ({
      id: a.id,
      values: { type: [a.type], area: [a.area], severity: [a.severity] },
      search: [a.title, a.id, a.type, a.severity, a.area, a.kind].join(" "),
      tags: [a.state === "open" ? "Open" : "Resolved"],
      cells: [
        nameCell(a.name, <AlertIcon severity={a.severity} state={a.state} />),
        cell(a.state, <State tone={a.state === "open" ? "amber" : "gray"}>{a.state === "open" ? "Open" : "Resolved"}</State>),
        cell(a.type, capitalise(a.type)),
        cell(a.area, capitalise(a.area)),
        cell(severityRank[a.severity], capitalise(a.severity)),
        timeCell(a.last_seen, relativeTime(a.last_seen, undefined, { inline: true })),
      ],
    })),
  };
}

function table(data: Data, page: List, range: TimeSpan): Table {
  const logs = recent(data.queries, range);
  const byProfile: FilterGroup = {
    kind: "profile",
    options: data.profiles.map((p) => ({
      id: p.id,
      text: [p.name, p.id, p.dns_name].join(" "),
      label: <ProfileLabel data={data} id={p.id} />,
    })),
  };
  if (isArea(page)) return catalogTable(data, page);
  switch (page) {
    case "clients":
    case "unifi":
      return devicesTable(data, page, logs, range, byProfile);
    case "networks":
      return networksTable(data, byProfile);
    case "profiles":
      return profilesTable(data, logs, range);
    case "feeds":
      return feedsTable(data);
    case "bundles":
      return bundlesTable(data);
    case "queries":
      return queriesTable(data, logs, byProfile);
    case "alerts":
      return alertsTable(data);
    case "plugins":
      return pluginsTable(data);
  }
}
const itemNames: Record<List, string> = {
  ...(Object.fromEntries(Object.entries(catalogPages).map(([key, name]) => [key, lowerLabel(name)])) as Record<
    keyof typeof catalogPages,
    string
  >),
  clients: "clients",
  unifi: "devices",
  queries: "queries",
  feeds: "feeds",
  networks: "networks",
  profiles: "profiles",
  bundles: "bundles",
  alerts: "alerts",
  plugins: "plugins",
};
const singular = (page: List) => itemNames[page].replace(/ies$/, "y").replace(/s$/, "");
export type ListFilters = Selections & {
  decision?: string[];
  quick?: string[];
  exact?: string[];
  provider?: string[];
  served?: string[];
};
const emptyFilters: ListFilters = {};

function usesLookupProvider(log: Log | undefined, id: string) {
  if (!log) return false;
  return lookupsOf(log).some((x) => x.provider === id) || (log.async_waterfall?.spans ?? []).some((x) => x.provider === id);
}

function rowMatchesScope(
  r: Row,
  term: string,
  servedId: string | undefined,
  gateway: Station | undefined,
  providerId: string | undefined,
  exactName: string | undefined,
) {
  if (servedId && !(gateway && r.log && servedForClients(r.log, gateway))) return false;
  if (providerId && !usesLookupProvider(r.log, providerId)) return false;
  if (exactName && r.log?.qname.toLowerCase() !== exactName.trim().toLowerCase().replaceAll("[.]", ".")) return false;
  if (term && !r.search.toLowerCase().includes(term)) return false;
  return true;
}

function rowMatchesGroups(r: Row, groups: readonly FilterGroup[], selected: ListFilters) {
  return groups.every(({ kind }) => r.values?.[kind]?.some((v) => selected[kind]?.includes(v)));
}

const rowMatchesSegments = (r: Row, segments: readonly string[]) => !segments.length || r.tags.some((tag) => segments.includes(tag));

function computePageStart(current: number, listPage: number | undefined, manualPage: number | undefined, total: number) {
  const lastStart = Math.floor(Math.max(0, total - 1) / limit) * limit;
  if (manualPage !== undefined) return Math.min((manualPage - 1) * limit, lastStart);
  if (current >= 0) return Math.floor(current / limit) * limit;
  if (listPage) return Math.min((listPage - 1) * limit, lastStart);
  return 0;
}

type QueryScopeKey = "served" | "provider" | "exact";
type QueryScopeEntry = { key: QueryScopeKey; label: string };

function resolveQueryScope(page: List, selected: ListFilters, data: Data) {
  if (page !== "queries") {
    return {
      exactName: undefined,
      providerId: undefined,
      servedId: undefined,
      gateway: undefined,
      scopeEntries: [] as QueryScopeEntry[],
    };
  }
  const exactName = selected.exact?.[0];
  const providerId = selected.provider?.[0];
  const servedId = selected.served?.[0];
  const lookup = providerId ? data.lookups.find((p) => p.id === providerId) : undefined;
  const gateway = servedId
    ? data.managed.find((d) => "is_gateway" in d && d.is_gateway && d.id === servedId)
    : undefined;
  const scopeEntries: QueryScopeEntry[] = [];
  if (servedId) scopeEntries.push({ key: "served", label: "Clients via " + (gateway?.name ?? servedId) });
  if (providerId) scopeEntries.push({ key: "provider", label: "Lookup provider · " + (lookup?.name ?? providerId) });
  if (exactName) scopeEntries.push({ key: "exact", label: data.display(exactName) });
  return { exactName, providerId, servedId, gateway, scopeEntries };
}

function nextSegments(page: List, selected: ListFilters, filters: string[], initialAlertView: string) {
  if (page === "queries") return (selected.decision ?? []).filter((d) => Object.hasOwn(decisionColours, d));
  if (selected.quick) return selected.quick.filter((value) => filters.includes(value));
  if (page !== "alerts") return [];
  return [initialAlertView];
}

function sortCollectionRows(rows: Row[], sort: { col: number; desc: boolean }) {
  if (sort.col < 0) return rows;
  const direction = sort.desc ? -1 : 1;
  return rows.toSorted((a, b) => {
    const x = a.cells[sort.col]?.key ?? "";
    const y = b.cells[sort.col]?.key ?? "";
    if (typeof x === "number" && typeof y === "number") return direction * (x - y);
    return direction * String(x).localeCompare(String(y), undefined, { numeric: true });
  });
}

function keptToolbarFilters(selected: ListFilters): ListFilters | undefined {
  const kept: ListFilters = {};
  if (selected.quick) kept.quick = selected.quick;
  if (selected.decision) kept.decision = selected.decision;
  return Object.keys(kept).length ? kept : undefined;
}

function renderScopeChips(entries: QueryScopeEntry[], dropScope: (key: QueryScopeKey) => void) {
  if (!entries.length) return false;
  return entries.map(({ key, label }) => (
    <button
      key={key}
      className="clear-filter"
      aria-label={"Clear filter " + label}
      onClick={() => dropScope(key)}
    >
      {label}
      <X size={13} />
    </button>
  ));
}

function columnSortAria(sort: { col: number; desc: boolean }, i: number) {
  if (sort.col !== i) return "none" as const;
  return sort.desc ? ("descending" as const) : ("ascending" as const);
}

function columnSortIcon(sort: { col: number; desc: boolean }, i: number) {
  if (sort.col !== i) return <ChevronsUpDown className="sort-icon" />;
  return sort.desc ? <ArrowDown /> : <ArrowUp />;
}

function cellTitle(value: Cell) {
  if (value.time) return undefined;
  return String(typeof value.text === "string" ? value.text : value.key);
}

function CollectionToolbar({
  page,
  matches,
  filters,
  segments,
  range,
  zoomed,
  onZoom,
  activeGroups,
  groups,
  selected,
  term,
  hasScope,
  search,
  scopeChips,
  updateScope,
  reset,
  changeFilter,
  clearPopover,
  headers,
  hide,
  folded,
  setHide,
  filteredCount,
  exportQueries,
}: Readonly<{
  page: List;
  matches: Row[];
  filters: string[];
  segments: string[];
  range: TimeSpan;
  zoomed: boolean;
  onZoom: (range?: TimeSpan) => void;
  activeGroups: FilterGroup[];
  groups: FilterGroup[];
  selected: ListFilters;
  term: string;
  hasScope: boolean;
  search: string;
  scopeChips: ReactNode;
  updateScope: (search: string, filters?: ListFilters) => void;
  reset: () => void;
  changeFilter: (kind: FilterKind, id: string) => void;
  clearPopover: () => void;
  headers: Column[];
  hide: number[];
  folded: (index: number) => boolean;
  setHide: (next: number[]) => void;
  filteredCount: number;
  exportQueries: () => void;
}>) {
  return (
    <div className="toolbar">
      {page === "queries" ? (
        <DecisionFilters
          decisions={matches.map((row) => required(row.tags[0], "query outcome"))}
          selected={segments}
          onChange={(next) => {
            updateScope(search, { ...selected, decision: next });
            reset();
          }}
        />
      ) : filters.length > 0 && (
        <fieldset className="segments" aria-label="Quick filters">
          {["All", ...filters].map((f) => {
            const total = f === "All";
            const count = total ? matches.length : matches.filter((r) => r.tags.includes(f)).length;
            const active = total ? !segments.length : segments.includes(f);
            return (
              <button
                type="button"
                key={f}
                aria-pressed={active}
                onClick={() => {
                  updateScope(search, { ...selected, quick: total || active ? ["All"] : [f] });
                  reset();
                }}
              >
                {f}
                <span>{count}</span>
              </button>
            );
          })}
        </fieldset>
      )}
      <div className="tools">
        {page === "queries" && (matches.length > 0 || zoomed) && (
          <div className="zoom-actions">
            <small>{range.to - range.from > shortestRange ? "Drag to zoom" : "1 min minimum"}</small>
            {zoomed && (
              <button className="text-link" onClick={() => onZoom()}>
                Reset zoom
              </button>
            )}
          </div>
        )}
        <Pop
          label="Filter"
          active={!!activeGroups.length || !!term || hasScope}
          trigger={<Funnel size={16} />}
          buttonClass="tool"
        >
          {page === "queries" && scopeChips}
          <FilterPanel
            groups={groups}
            selected={selected}
            onChange={changeFilter}
            clear={clearPopover}
            search={
              <ListSearch
                className="table-search"
                label={"Search " + lowerLabel(pages[page])}
                placeholder={page === "queries" ? "Search domain, IP, device or answer" : "Search " + lowerLabel(pages[page])}
                value={search}
                onChange={(e) => { updateScope(e.target.value, selected); reset(); }}
              />
            }
          />
        </Pop>
        <Pop label="Table columns" trigger={<Columns3 size={16} />} buttonClass="tool">
          {headers.map(
            ([title], i) =>
              i > 0 && (
                <Fragment key={title}>
                  <Toggle
                    label={title}
                    value={!hide.includes(i)}
                    onChange={(v) => setHide(v ? hide.filter((x) => x !== i) : [...hide, i])}
                  />
                  {folded(i) && <small className="folded-column">Doesn’t fit at this width</small>}
                </Fragment>
              ),
          )}
          <p>A column that doesn’t fit stays out of the table until there is room.</p>
          <button className="text-link" onClick={() => setHide([])}>
            Reset columns
          </button>
        </Pop>
        {page === "queries" && (
          <button
            className="tool"
            title="Export matching queries as JSON"
            aria-label="Export matching queries as JSON"
            disabled={!filteredCount}
            onClick={exportQueries}
          >
            <Download size={16} />
          </button>
        )}
      </div>
    </div>
  );
}

function FilterChipList({
  activeGroups,
  selected,
  data,
  changeFilter,
  scopeChips,
  searchChip,
}: Readonly<{
  activeGroups: FilterGroup[];
  selected: ListFilters;
  data: Data;
  changeFilter: (kind: FilterKind, id: string) => void;
  scopeChips: ReactNode;
  searchChip: ReactNode;
}>) {
  return (
    <div className="filter-chips">
      {activeGroups.map(({ kind, options }) =>
        selected[kind]?.map((key) => {
          const option = options.find((o) => o.id === key);
          const missingStation = !option && kind === "device" && data.stations.find((d) => d.id === key);
          return (
            <button
              key={kind + ":" + key}
              className="clear-filter"
              aria-label={"Clear " + kind + " filter" + ((selected[kind]?.length ?? 0) > 1 ? " " + (option?.text ?? key) : "")}
              onClick={() => changeFilter(kind, key)}
            >
              {missingStation ? <DeviceLabel device={missingStation} /> : (option?.chip ?? option?.label ?? key)}
              <X size={13} />
            </button>
          );
        }),
      )}
      {scopeChips}
      {searchChip}
    </div>
  );
}

function exportQuerySnapshot(params: {
  activeGroups: FilterGroup[];
  selected: ListFilters;
  segments: string[];
  servedId?: string;
  providerId?: string;
  exactName?: string;
  term: string;
  search: string;
  range: TimeSpan;
  filtered: Row[];
}) {
  const { activeGroups, selected, segments, servedId, providerId, exactName, term, search, range, filtered } = params;
  // Capture the current result before pagination, including the exact window used by Follow or zoom.
  const exported = new Date().toISOString();
  const criteria: Record<string, unknown> = {};
  for (const { kind } of activeGroups) {
    const ids = selected[kind] ?? [];
    criteria[kind] = kind === "trial" ? ids.map((id) => {
      const [profile, bundle] = id.split("/");
      return { profile, bundle };
    }) : ids;
  }
  if (segments.length) criteria.decision = segments;
  if (servedId) criteria.clients_via = servedId;
  if (providerId) criteria.lookup_provider = providerId;
  if (exactName) criteria.name = exactName.trim().toLowerCase().replaceAll("[.]", ".");
  if (term) criteria.search = search;
  const snapshot = {
    exported_at: exported,
    range: { from: new Date(range.from).toISOString(), to: new Date(range.to).toISOString() },
    filters: criteria,
    queries: filtered.map(({ log, values }) => ({
      ...log,
      device_id: values?.device?.[0],
      lookups: log ? lookupsOf(log) : [],
    })),
  };
  saveFile("picket-queries-" + exported.replaceAll(":", "-") + ".json", JSON.stringify(snapshot, null, 2), "application/json");
}

function computeVisibleColumns(headers: Column[], hide: number[], width: number) {
  const chosen = headers
    .map(([title, colWidth, priority = 0, right], i) => ({ title, width: colWidth, priority, right, i }))
    .filter((c) => !hide.includes(c.i));
  // The most important first. One that is too wide leaves its room to a narrower one after it.
  const kept = new Set(chosen.filter((c) => c.priority <= 1));
  let min = [...kept].reduce((sum, c) => sum + c.width, 0);
  for (const column of chosen.filter((c) => c.priority > 1).sort((a, b) => a.priority - b.priority || b.i - a.i)) {
    if (min + column.width > width - 18) continue;
    kept.add(column);
    min += column.width;
  }
  return { visible: chosen.filter((c) => kept.has(c)), min };
}

function scrollSelectedRowIntoView(box: HTMLElement | null, id?: string) {
  const row = id && box?.querySelector<HTMLElement>("tr[aria-selected=true]");
  if (!row || !box) return;
  // Preserve the scroll position when clicking a partially visible row.
  if (row.matches(":hover, :focus-within")) return;
  const view = box.getBoundingClientRect();
  const bounds = row.getBoundingClientRect();
  const top = view.top + (box.querySelector("thead")?.clientHeight ?? 0);
  if (bounds.top < top) box.scrollTop += bounds.top - top;
  else if (bounds.bottom > view.bottom) box.scrollTop += bounds.bottom - view.bottom;
}

function CollectionEmptyState({
  page,
  hasRows,
  zoomed,
  onClear,
  elsewhere,
  elsewhereLabel,
  onShowAll,
}: Readonly<{
  page: List;
  hasRows: boolean;
  zoomed: boolean;
  onClear: () => void;
  /** What the search finds outside the chosen quick filter or device. */
  elsewhere: number;
  elsewhereLabel: string;
  onShowAll: () => void;
}>) {
  return (
    <div className="empty">
      <Search />
      <h3>
        {hasRows ? "No matching" : "No"} {itemNames[page]}
      </h3>
      {!hasRows && page === "queries" && (
        <p>{zoomed ? "Reset zoom or choose a wider time range." : "Choose a wider time range."}</p>
      )}
      {!hasRows && newKind(page) && <p>Add your first {newKind(page)}.</p>}
      {elsewhere > 0 && (
        <p>
          <button className="text-link" onClick={onShowAll}>
            Show {fmt(elsewhere)} {elsewhere === 1 ? "match" : "matches"} {elsewhereLabel}
          </button>
        </p>
      )}
      {hasRows && (
        <button className="text-link" onClick={onClear}>
          Clear filters
        </button>
      )}
    </div>
  );
}

function CollectionCellContent({
  i,
  r,
  value,
  rowLink,
  inlineFeedStatus,
  inlineType,
  inlineGuard,
}: Readonly<{
  i: number;
  r: Row;
  value: Cell;
  rowLink: (id: string) => LinkProps;
  inlineFeedStatus: boolean;
  inlineType: boolean;
  inlineGuard: boolean;
}>) {
  if (i === 0) {
    return (
      <a {...rowLink(r.id)}>
        {value.text}
        {inlineFeedStatus && r.values?.status?.includes("Needs attention") && (
          <small className="feed-warning">{r.cells[1]?.text}</small>
        )}
        {inlineType && <small className="folded-device">{r.cells[1]?.text}</small>}
        {inlineGuard && r.cells[2]?.key !== "—" && (
          <small className="folded-device">Guard · {r.cells[2]?.text}</small>
        )}
      </a>
    );
  }
  return value.text;
}

export function Collection({
  page,
  data,
  range,
  rowLink,
  zoomed,
  following,
  pause,
  onZoom,
  id,
  select,
  search,
  filters: selected = emptyFilters,
  listPage,
  setListPage,
  updateScope,
  order,
}: Readonly<{
  page: List;
  data: Data;
  range: TimeSpan;
  rowLink: (id: string) => LinkProps;
  zoomed: boolean;
  following: boolean;
  pause: () => void;
  onZoom: (range?: TimeSpan) => void;
  id?: string;
  select: (id?: string) => void;
  search: string;
  filters?: ListFilters;
  listPage?: number;
  setListPage: (page?: number) => void;
  updateScope: (search: string, filters?: ListFilters) => void;
  order: (ids: string[]) => void;
}>) {
  const { headers, rows, filters, groups, sort: initial } = useMemo(() => table(data, page, range), [data, page, range]);
  const [initialAlertView] = useState(() =>
    page === "alerts" && data.alerts.find((a) => a.id === id)?.state === "resolved" ? "Resolved" : "Open",
  );
  const { exactName, providerId, servedId, gateway, scopeEntries } = useMemo(
    () => resolveQueryScope(page, selected, data),
    [page, selected, data],
  );
  const term = search.trim().toLowerCase().replaceAll("[.]", ".");
  const segments = useMemo(
    () => nextSegments(page, selected, filters, initialAlertView),
    [page, selected, filters, initialAlertView],
  );
  const activeGroups = useMemo(() => groups.filter(({ kind }) => selected[kind]?.length), [groups, selected]);
  const [hide, setHide] = useState<number[]>([]);
  const [sort, setSort] = useState({ col: initial ?? -1, desc: initial !== undefined });
  useEffect(() => {
    if (following) setSort({ col: -1, desc: false });
  }, [following]);
  const [manualPage, setManualPage] = useState<number>();
  const anchor = `${id ?? ""}|${range.from}:${range.to}`;
  const [manualAnchor, setManualAnchor] = useState(anchor);
  const staleManual = manualAnchor !== anchor || (manualPage !== undefined && manualPage !== (listPage ?? 1));
  const effectiveManualPage = staleManual ? undefined : manualPage;
  if (manualAnchor !== anchor) setManualAnchor(anchor);
  if (effectiveManualPage !== manualPage) setManualPage(effectiveManualPage);
  const frame = useRef<HTMLDivElement>(null);
  function scrollToStart() {
    const pane = tablePane(frame.current);
    if (pane) pane.scrollTop = 0;
  }
  useEffect(() => {
    const pane = tablePane(frame.current);
    if (!following || !pane) return;
    const onScroll = () => {
      if (pane.scrollTop > 0) pause();
    };
    pane.addEventListener("scroll", onScroll);
    return () => pane.removeEventListener("scroll", onScroll);
  }, [following, pause]);
  const prevRange = useRef(`${range.from}:${range.to}`);
  useEffect(() => {
    const span = `${range.from}:${range.to}`;
    if (prevRange.current === span) return;
    prevRange.current = span;
    scrollToStart();
  }, [range.from, range.to]);
  const matches = useMemo(
    () =>
      rows.filter(
        (r) =>
          rowMatchesScope(r, term, servedId, gateway, providerId, exactName) &&
          rowMatchesGroups(r, activeGroups, selected),
      ),
    [rows, term, servedId, gateway, providerId, exactName, activeGroups, selected],
  );
  const filtered = useMemo(
    () =>
      sortCollectionRows(
        matches.filter((r) => rowMatchesSegments(r, segments)),
        sort,
      ),
    [matches, segments, sort],
  );
  // Another device can have asked for the name. Every other filter stays, as it does when the device is cleared.
  const otherDevices = useMemo(() => {
    if (page !== "queries" || filtered.length || !selected.device?.length) return 0;
    const others = activeGroups.filter(({ kind }) => kind !== "device");
    return rows.filter(
      (r) =>
        rowMatchesScope(r, term, servedId, gateway, providerId, exactName) &&
        rowMatchesGroups(r, others, selected) &&
        rowMatchesSegments(r, segments),
    ).length;
  }, [page, filtered, selected, activeGroups, segments, rows, term, servedId, gateway, providerId, exactName]);
  const ids = useMemo(() => filtered.map((r) => r.id), [filtered]);
  const current = ids.indexOf(id || "");
  const [width, setWidth] = useState(940);
  const start = computePageStart(current, listPage, effectiveManualPage, ids.length);
  useEffect(() => {
    order(ids);
  }, [ids, order]);
  useEffect(() => {
    scrollSelectedRowIntoView(tablePane(frame.current), id);
  }, [id, start, width]);
  useEffect(() => {
    if (effectiveManualPage !== undefined || current < 0) return;
    const shownPage = Math.floor(start / limit) + 1;
    const expectedPage = shownPage > 1 ? shownPage : undefined;
    if (expectedPage !== listPage) setListPage(expectedPage);
  }, [effectiveManualPage, current, listPage, start, setListPage]);
  function reset(clearPage = false) {
    setManualPage(undefined);
    if (clearPage) setListPage(undefined);
    scrollToStart();
  }
  const { visible, min } = computeVisibleColumns(headers, hide, width);
  useEffect(() => {
    const observer = new ResizeObserver(([e]) => {
      if (e) setWidth(e.contentRect.width);
    });
    if (frame.current) observer.observe(frame.current);
    return () => observer.disconnect();
  }, []);
  const folded = (index: number) => !hide.includes(index) && !visible.some((c) => c.i === index);
  const inlineType = page === "unifi" && folded(1),
    inlineGuard = page === "unifi" && folded(2),
    inlineFeedStatus = page === "feeds" && folded(1);
  function exportQueries() {
    exportQuerySnapshot({ activeGroups, selected, segments, servedId, providerId, exactName, term, search, range, filtered });
  }
  function changeFilter(kind: FilterKind, v: string) {
    const next = { ...selected, [kind]: toggle(selected[kind] ?? [], v) };
    updateScope(search, next);
    reset();
  }
  function dropScope(key: QueryScopeKey) {
    const next = { ...selected };
    Reflect.deleteProperty(next, key);
    updateScope(search, Object.keys(next).length ? next : undefined);
    reset();
  }
  const scopeChips = renderScopeChips(scopeEntries, dropScope);
  const searchLabel = data.display(search);
  const searchChip = term && (
    <button
      className="clear-filter"
      aria-label={"Clear filter " + searchLabel}
      onClick={() => {
        updateScope("", selected);
        reset();
      }}
    >
      {searchLabel}
      <X size={13} />
    </button>
  );
  function clearPopover() {
    updateScope("", keptToolbarFilters(selected));
    reset();
  }
  function clearFilters() {
    updateScope("", page === "alerts" ? { quick: ["All"] } : undefined);
    reset();
  }
  const setPage = (at: number) => {
    if (following) pause();
    const nextPage = Math.floor(at / limit) + 1;
    setManualPage(nextPage);
    setListPage(nextPage);
    scrollToStart();
  };
  return (
    <>
      <CollectionToolbar
        page={page}
        matches={matches}
        filters={filters}
        segments={segments}
        range={range}
        zoomed={zoomed}
        onZoom={onZoom}
        activeGroups={activeGroups}
        groups={groups}
        selected={selected}
        term={term}
        hasScope={scopeEntries.length > 0}
        search={search}
        scopeChips={scopeChips}
        updateScope={updateScope}
        reset={reset}
        changeFilter={changeFilter}
        clearPopover={clearPopover}
        headers={headers}
        hide={hide}
        folded={folded}
        setHide={setHide}
        filteredCount={filtered.length}
        exportQueries={exportQueries}
      />
      <FilterChipList
        activeGroups={activeGroups}
        selected={selected}
        data={data}
        changeFilter={changeFilter}
        scopeChips={scopeChips}
        searchChip={searchChip}
      />
      <div className="grid-scroll page-table" ref={frame}>
        {page === "queries" && (filtered.length > 0 || zoomed) && (
          <Activity logs={filtered.flatMap((r) => r.log ?? [])} range={range} size="timeline" onZoom={onZoom} decisions={segments} filtered={rows.length > 0} />
        )}
        <DataTable
          className={page + (page === "queries" && !visible.some((c) => c.i === 6) && !hide.includes(6) ? " inline-dates" : "")}
          label={pages[page]}
          count={ids.length}
          total={rows.length}
          start={start}
          setPage={setPage}
          noun={ids.length === 1 ? singular(page) : itemNames[page]}
          empty={
            <CollectionEmptyState
              page={page}
              hasRows={rows.length > 0}
              zoomed={zoomed}
              elsewhere={page === "queries" ? otherDevices : matches.length}
              elsewhereLabel={page === "queries" ? "from all devices" : "under All"}
              onShowAll={() => {
                const next = { ...selected };
                if (page === "queries") delete next.device;
                else next.quick = ["All"];
                updateScope(search, next);
                reset();
              }}
              onClear={() => {
                clearFilters();
                if (page === "queries" && zoomed) onZoom();
              }}
            />
          }
          action={id && current < 0 && data[page].some((item) => item.id === id) && (
            <button className="text-link" onClick={() => select()}>
              Selection outside filters · Close
            </button>
          )}
        >
          <colgroup>
            {visible.map(({ i, width }) => (
              <col key={i} style={{ width: `${(width / min) * 100}%` }} />
            ))}
          </colgroup>
          <thead>
            <tr>
              {visible.map(({ i, title, right }) => (
                <th
                  key={i}
                  className={right ? "right" : ""}
                  aria-sort={columnSortAria(sort, i)}
                >
                  <button
                    onClick={() => {
                      if (following) pause();
                      setSort({ col: i, desc: sort.col === i ? !sort.desc : false });
                      reset(true);
                    }}
                  >
                    {title}
                    {columnSortIcon(sort, i)}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.slice(start, start + limit).map((r) => (
              <tr
                key={r.id}
                aria-selected={id === r.id}
              >
                {visible.map(({ i, right }) => {
                  const value = required(r.cells[i], "table cell");
                  return (
                    <td
                      key={i}
                      className={right ? "right" : value.className}
                      title={cellTitle(value)}
                    >
                      <CollectionCellContent
                        i={i}
                        r={r}
                        value={value}
                        rowLink={rowLink}
                        inlineFeedStatus={inlineFeedStatus}
                        inlineType={inlineType}
                        inlineGuard={inlineGuard}
                      />
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </DataTable>
      </div>
    </>
  );
}
