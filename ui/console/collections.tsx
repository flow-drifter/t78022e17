import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { bundlesOf, feedState, FEED_STATE } from "../src/features/feeds/state";
import { NO_DEFAULT } from "../demo/unifi";
import { DecisionFilters } from "./chart-filters";
import { capitalise, FilterPanel, DataTable, limit, toggle, type FilterKind, type FilterGroup, type Selections } from "./table";
import { supportsPresets, presetLabel } from "./layers";
import { newKind, catalogPages, isArea, specs, fieldName, fieldValue } from "./catalog";
import { icons } from "./icons";
import { saveFile } from "./recovery";
import { useMemo, useState, useRef, useEffect, type ReactNode } from "react";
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
  decisionColours,
  Outcome,
  Activity,
} from "./shared";
import { GuardStatus } from "./edges";
import { deviceKind } from "./art";
import { Connection, AccessStatus, accessLabel } from "./inventory";
import { buildState, edgeBuild } from "./details";

interface Cell {
  key: string | number;
  text: ReactNode;
  time?: boolean;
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
  const name = (title: string, icon: ReactNode, label: ReactNode = title) =>
    cell(
      title,
      <span className="name" title={title}>
        {icon}
        <span>{label}</span>
      </span>,
    );
  if (isArea(page)) {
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
        ["Name", 195],
        ...(withPreset ? [["Preset", 150, 2] as Column] : []),
        ...spec.columns.map((col, i): Column => [fieldName(page, col), i === 2 ? 156 : 132, i + 1]),
      ],
      filters,
      groups,
      rows: data[page].map((item) => {
        const preset = withPreset ? presetLabel(page, item.values) : "";
        const cells = spec.columns.map((k) => {
          const field = value(item, k);
          return k === "updated" && item.values.updated ? timeCell(field, relativeTime(field)) : cell(field);
        });
        return {
          id: item.id,
          search: [item.name, item.id, preset, ...cells.map((c) => c.key)].join(" "),
          tags: [page === "providers" ? value(item, "enabled") : value(item, key)],
          values: { type: [value(item, key)], preset: [preset] },
          cells: [name(item.name, <Icon />), ...(withPreset ? [cell(preset)] : []), ...cells],
        };
      }),
    };
  }
  if (page === "clients" || page === "unifi") {
    const clients = page === "clients";
    const infrastructure: Column[] = clients
      ? []
      : [
          ["Device type", 104, 2],
          ["Picket Guard", 122, 2],
        ];
    const deviceCell = (device: Data["unifi"][number], issue?: string) =>
      cell(device.name, <DeviceLabel device={device} detail={issue && <State attention tone="amber">{issue}</State>} />);
    const guardCell = (e?: Data["edges"][number]) => (e ? cell(e.guard.status, <GuardStatus report={e.guard} />) : cell("—"));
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
        if ("standalone" in d) {
          const e = d.standalone;
          const issue = e.delay ? "Firewall delay" : !e.online && e.lastSeen ? "Gateway offline" : undefined;
          return {
            id: d.id,
            search: [e.name, e.id, "gateway no controller", e.guard.status].join(" "),
            values: { type: [kind], guard: [e.guard.status] },
            tags: [e.online ? "Online" : "Offline", "Gateways", ...(issue || e.guard.status === "Not installed" ? ["Needs attention"] : [])],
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
              timeCell(e.lastSeen / 1000, relativeTime(e.lastSeen / 1000)),
            ],
          };
        }
        const onlineNow = !!online(d),
          p = policy(d);
        const requests = logs.filter((l) => l.device === d.mac && l.edge === d.edge);
        const network = clients ? data.networkOf(d)?.name : data.edge(d.edge);
        const isGateway = "is_gateway" in d && d.is_gateway;
        const gateway = data.edges.find((e) => e.id === d.edge);
        const edge = isGateway ? gateway : undefined;
        const request = data.grantRequest(d);
        const site = gateway?.connection?.site;
        const issue = !data.active(d.edge) ? "Gateway offline"
          : request && request.refusal ? "Temporary allow refused"
          : edge?.delay ? "Firewall delay"
          : site && site.freshness !== "fresh" ? "Inventory out of date" : undefined;
        const tags = [
          onlineNow ? "Online" : "Offline",
          ...(issue || edge?.guard.status === "Not installed" || !p || (p.refusal && !isPolicyRefusal(p.refusal)) ? ["Needs attention"] : []),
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
            d.name,
            ip,
            d.mac,
            asClient(d).hostname,
            network,
            location(d),
            kind,
            edge?.guard.status,
            d.uplink?.essid,
            p?.profile,
            access,
            data.edge(d.edge),
            data.parent(d)?.name,
            p?.refusal && reason(p.refusal),
          ].join(" "),
          cells: [
            deviceCell(d, issue),
            ...(clients ? [] : [cell(kind), guardCell(edge)]),
            cell(
              access,
              <div className="chips">
                {!p?.profile && <AccessStatus refusal={p?.refusal} missing={!p} inTable hasProfiles={profiles.length > 0} />}
                {profiles.slice(0, 3).map((id) => (
                  <ProfileLabel key={id} id={id} data={data} />
                ))}
                {profiles.length > 3 && <small>+{profiles.length - 3} more</small>}
              </div>,
            ),
            cell(ip, <span className="num">{ip}</span>),
            isGateway || clients
              ? cell(isGateway ? "—" : network || "—")
              : cell(network || "—", <GatewayLabel data={data} edge={d.edge} />),
            cell(location(d) + String(d.uplink?.port ?? ""), <Connection d={d} />),

            cell(requests.length, <Activity logs={requests} range={range} size="mini" />),
            cell(requests.length),
            cell(requests.filter((l) => l.decision === "block").length),
            timeCell(d.last_seen ?? 0, relativeTime(d.last_seen)),
          ],
        };
      }),
    };
  }
  if (page === "networks")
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
        const count = data.clients.filter((d) => asClient(d).network_id === n.id).length;
        const live = data.active(n.edge);
        const paused =
          n.bindings.some((b) => b.state === "controller_changed") ||
          data.policies.some((p) => p.network === n.id && p.edge === n.edge && p.suspended);
        return {
          id: n.id,
          values: { profile: n.bindings.filter((b) => b.state === "active").map((b) => b.profile) },
          tags: [id ? "Assigned" : "Unassigned"],
          search: [n.name, id === NO_DEFAULT ? "None" : id, n.vlan, data.edge(n.edge), n.subnets?.join()].join(" "),
          cells: [
            name(n.name, <icons.networks />),
            cell(n.vlan ?? "—"),
            cell(n.subnets?.[0] ?? "—"),
            cell(
              id ?? "",
              id === NO_DEFAULT ? (
                <State>None</State>
              ) : id ? (
                <ProfileLabel id={id} data={data} />
              ) : (
                <State tone={paused ? "amber" : "gray"}>{paused ? "Review settings" : "Unmanaged"}</State>
              ),
            ),
            cell(
              id ?? "",
              paused ? (
                <State attention tone="amber">Paused</State>
              ) : (
                <State tone={live ? (id ? "green" : "gray") : "amber"}>{live ? (id ? "Redirected" : "UniFi") : "Pending"}</State>
              ),
            ),
            cell(data.edge(n.edge), <GatewayLabel data={data} edge={n.edge} />),
            cell(count),
          ],
        };
      }),
    };
  if (page === "profiles")
    return {
      headers: [
        ["Profile", 134],
        ["Clients", 78, 2, true],
        ["Networks", 90, 3, true],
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
            name(p.name, <icons.profiles />, <ProfileLabel data={data} id={p.id} />),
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
  if (page === "feeds")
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
      filters: ["Provider", "Manual", "Held"],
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
        const state = feedState(f, f.status);
        const held = state === "held";
        const status = [];
        if (!bundlesOf(f.id, data.bundles).length) status.push("Unused");
        if (held || state === "failing" || state === "retry") status.push("Needs attention");
        const count = feedCount(f);
        const updated = f.status.last_change || f.status.latest_run?.confirmed_at;
        return {
          id: f.id,
          values: { status, category: [f.category ?? "mixed"] },
          tags: [f.provider ? "Provider" : "Manual", ...(held ? ["Held"] : [])],
          search: [f.name, f.id, feedSource(f), f.category, f.format].join(" "),
          cells: [
            name(f.name, <FeedIcon feed={f} />),
            state === "off"
              ? cell("Disabled", <State>Disabled</State>)
              : state === "failing" || state === "retry"
                ? cell(state, <State attention={state === "failing"} tone={state === "retry" ? "amber" : "red"}>{FEED_STATE[state].label}</State>)
                : cell(held ? "Held" : "Current", <State attention={held} tone={held ? "amber" : "green"}>{held ? "Held" : "Up to date"}</State>),
            cell(feedSource(f)),
            cell(f.category ?? "mixed", categoryName(f.category)),
            cell(count, fmt(count)),
            cell(f.status.hits_24h.decisive),
            timeCell(updated ?? "", relativeTime(updated)),
          ],
        };
      }),
    };
  if (page === "bundles")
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
      filters: ["Block", "Allow", "IDS", "Other"],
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
        return {
          id: b.id,
          search: [b.name, b.id, b.purpose, ...(b.feeds ?? []).map((f) => f.feed)].join(" "),
          values: { feed: (b.feeds ?? []).map((f) => f.feed ?? "") },
          tags: [edge || b.purpose === "ids" ? purpose(b.purpose) : "Other"],
          cells: [
            b.trial_profile ? cell(b.name, <span className="trial-name">
              {name(b.name, <icons.bundles />).text}<small>Trial</small>
            </span>) : name(b.name, <icons.bundles />),
            cell(purpose(b.purpose)),
            cell(b.feeds?.length || 0),
            cell(edge ? b.keys : -1, edge ? fmt(b.keys) : "—"),
            cell(edge ? b.ram : -1, edge ? memory(b.ram) : "—"),
            timeCell(b.build.built_at ?? "", relativeTime(b.build.built_at)),
            cell(status.label, <State attention={status.tone === "red"} tone={status.tone}>{status.label}</State>),
          ],
        };
      }),
    };
  if (page === "queries") {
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
        const stamp = timestamp(l.ts);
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
                {name(domain, <Globe />).text}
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
            cell(l.proto.toUpperCase()),
            timeCell(l.ts, stamp),
          ],
        };
      }),
    };
  }
  return {
    headers: [
      ["Alert", 254],
      ["Status", 86, 1],
      ["Type", 106, 2],
      ["Area", 78, 4],
      ["Severity", 94, 1],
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
      search: [a.title, a.type, a.severity, a.area, a.kind].join(" "),
      tags: [a.state === "open" ? "Open" : "Resolved"],
      cells: [
        name(a.name, <AlertIcon severity={a.severity} state={a.state} />),
        cell(a.state, <State tone={a.state === "open" ? "amber" : "gray"}>{a.state === "open" ? "Open" : "Resolved"}</State>),
        cell(a.type, capitalise(a.type)),
        cell(a.area, capitalise(a.area)),
        cell(severityRank[a.severity], capitalise(a.severity)),
        timeCell(a.last_seen, relativeTime(a.last_seen)),
      ],
    })),
  };
}
const itemNames: Record<List, string> = {
  ...(Object.fromEntries(Object.entries(catalogPages).map(([key, name]) => [key, name.toLowerCase()])) as Record<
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
};
const singular = (page: List) => (page === "queries" ? "query" : itemNames[page].slice(0, -1));
export type ListFilters = Selections & { decision?: string[]; quick?: string[] };
const emptyFilters: ListFilters = {};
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
  updateScope,
  order,
}: {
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
  updateScope: (search: string, filters?: ListFilters) => void;
  order: (ids: string[]) => void;
}) {
  const { headers, rows, filters, groups, sort: initial } = useMemo(() => table(data, page, range), [data, page, range]);
  const [initialAlertView] = useState(() =>
    page === "alerts" && data.alerts.find((a) => a.id === id)?.state === "resolved" ? "Resolved" : "Open",
  );
  const segments = useMemo(() => {
    if (page === "queries") return (selected.decision ?? []).filter((d) => Object.hasOwn(decisionColours, d));
    if (selected.quick) return selected.quick.filter((value) => filters.includes(value));
    if (page !== "alerts") return [];
    return [initialAlertView];
  }, [page, selected, filters, initialAlertView]);
  const exact = page === "queries" && search.startsWith("name:");
  const lookup = page === "queries" && data.lookups.find((p) => search === "lookup:" + p.id);
  const gateway = page === "queries" && data.managed.find((d) => "is_gateway" in d && d.is_gateway && search === "served:" + d.id);
  const term = (exact ? search.slice(5) : search).trim().toLowerCase().replaceAll("[.]", ".");
  const filterLabel = gateway
    ? "Clients via " + gateway.name
    : lookup ? "Lookup provider · " + lookup.name : data.display(exact ? term : search);
  const activeGroups = useMemo(() => groups.filter(({ kind }) => selected[kind]?.length), [groups, selected]);
  const [hide, setHide] = useState<number[]>([]);
  const [sort, setSort] = useState({ col: initial ?? -1, desc: initial !== undefined });
  useEffect(() => {
    if (following) setSort({ col: -1, desc: false });
  }, [following]);
  const [offset, setOffset] = useState(0);
  const frame = useRef<HTMLDivElement>(null);
  useEffect(() => {
    reset();
  }, [range]);
  const matches = useMemo(
    () =>
      rows.filter(
        (r) =>
          (!term || (gateway ? r.log && servedForClients(r.log, gateway)
            : exact ? r.log?.qname.toLowerCase() === term : r.search.toLowerCase().includes(term))) &&
          activeGroups.every(({ kind }) => r.values?.[kind]?.some((id) => selected[kind]?.includes(id))),
      ),
    [rows, term, exact, activeGroups, selected, gateway],
  );
  const filtered = useMemo(
    () =>
      matches
        .filter((r) => !segments.length || r.tags.some((tag) => segments.includes(tag)))
        .sort((a, b) => {
          if (sort.col < 0) return 0;
          const x = a.cells[sort.col]?.key ?? "",
            y = b.cells[sort.col]?.key ?? "";
          return (
            (sort.desc ? -1 : 1) *
            (typeof x === "number" && typeof y === "number"
              ? x - y
              : String(x).localeCompare(String(y), undefined, { numeric: true }))
          );
        }),
    [matches, segments, sort],
  );
  const ids = useMemo(() => filtered.map((r) => r.id), [filtered]);
  const current = ids.indexOf(id || "");
  const [width, measure] = useState(940);
  const start = current >= 0 ? Math.floor(current / limit) * limit : offset >= ids.length ? 0 : offset;
  useEffect(() => {
    order(ids);
  }, [ids, order]);
  useEffect(() => {
    const box = frame.current;
    const row = id && box?.querySelector<HTMLElement>("tr[aria-selected=true]");
    if (!row || !box) return;
    // Preserve the scroll position when clicking a partially visible row.
    if (row.matches(":hover, :focus-within")) return;
    const view = box.getBoundingClientRect();
    const bounds = row.getBoundingClientRect();
    const top = view.top + (box.querySelector("thead")?.clientHeight ?? 0);
    if (bounds.top < top) box.scrollTop += bounds.top - top;
    else if (bounds.bottom > view.bottom) box.scrollTop += bounds.bottom - view.bottom;
  }, [id, start, width]);
  function reset() {
    setOffset(0);
    if (frame.current) frame.current.scrollTop = 0;
  }
  const visible = headers
    .map(([title, width, priority = 0, right], i) => ({ title, width, priority, right, i }))
    .filter((c) => !hide.includes(c.i));
  useEffect(() => {
    const observer = new ResizeObserver(([e]) => {
      if (e) measure(e.contentRect.width);
    });
    if (frame.current) observer.observe(frame.current);
    return () => observer.disconnect();
  }, []);
  const optional = visible.filter((c) => c.priority > 1).sort((a, b) => b.priority - a.priority);
  const minimum = () => visible.reduce((sum, c) => sum + c.width, 0);
  for (const column of optional) {
    if (minimum() <= width - 18) break;
    visible.splice(visible.indexOf(column), 1);
  }
  const min = minimum();
  const folded = (index: number) => !hide.includes(index) && !visible.some((c) => c.i === index);
  const inlineType = page === "unifi" && folded(1),
    inlineGuard = page === "unifi" && folded(2),
    inlineFeedStatus = page === "feeds" && folded(1);
  function exportQueries() {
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
    if (gateway) criteria.clients_via = gateway.id;
    else if (lookup) criteria.lookup_provider = lookup.id;
    else if (exact) criteria.name = term;
    else if (term) criteria.search = search;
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
  function changeFilter(kind: FilterKind, id: string) {
    const next = { ...selected, [kind]: toggle(selected[kind] ?? [], id) };
    updateScope(search, next);
    reset();
  }
  const searchChip = term && (
    <button
      className="clear-filter"
      aria-label={"Clear filter " + filterLabel}
      onClick={() => {
        updateScope("", selected);
        reset();
      }}
    >
      {filterLabel}
      <X size={13} />
    </button>
  );
  function clearFilters() {
    updateScope("", page === "alerts" ? { quick: ["All"] } : undefined);
    reset();
  }
  const setPage = (at: number) => {
    if (following) pause();
    select();
    setOffset(at);
    if (frame.current) frame.current.scrollTop = 0;
  };
  return (
    <>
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
          <div className="segments" role="group" aria-label="Quick filters">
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
          </div>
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
            active={!!activeGroups.length || !!segments.length || !!term}
            trigger={<Funnel size={16} />}
            buttonClass="tool"
          >
            {page === "queries" && searchChip}
            <FilterPanel
              groups={groups}
              selected={selected}
              onChange={changeFilter}
              clear={clearFilters}
              search={page !== "queries" && (
                <ListSearch label={"Search " + pages[page].toLowerCase()} value={search}
                  onChange={(e) => { updateScope(e.target.value, selected); reset(); }} />
              )}
            />
          </Pop>
          <Pop label="Table columns" trigger={<Columns3 size={16} />} buttonClass="tool">
            {headers.map(
              ([title], i) =>
                i > 0 && (
                  <Toggle
                    key={title}
                    label={title}
                    value={!hide.includes(i)}
                    onChange={(v) => setHide(v ? hide.filter((x) => x !== i) : [...hide, i])}
                  />
                ),
            )}
            <p>Lower-priority columns hide first on smaller screens.</p>
            <button className="text-link" onClick={() => setHide([])}>
              Reset columns
            </button>
          </Pop>
          {page === "queries" && (
            <button
              className="tool"
              title="Export matching queries as JSON"
              aria-label="Export matching queries as JSON"
              disabled={!filtered.length}
              onClick={exportQueries}
            >
              <Download size={16} />
            </button>
          )}
        </div>
      </div>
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
        {searchChip}
      </div>
      <div className="grid-scroll" ref={frame} onScroll={(e) => { if (following && e.currentTarget.scrollTop > 0) pause(); }}>
        {page === "queries" && (filtered.length > 0 || zoomed) && (
          <Activity logs={filtered.flatMap((r) => r.log ?? [])} range={range} size="timeline" onZoom={onZoom} />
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
            <div className="empty">
              <Search />
              <h3>
                {rows.length ? "No matching" : "No"} {itemNames[page].toLowerCase()}
              </h3>
              {!rows.length && page === "queries" && (
                <p>{zoomed ? "Reset zoom or choose a wider time range." : "Choose a wider time range."}</p>
              )}
              {!rows.length && newKind(page) && <p>Use New to add your first record.</p>}
              {rows.length > 0 && (
                <button
                  className="text-link"
                  onClick={() => {
                    clearFilters();
                    if (page === "queries") onZoom(undefined);
                  }}
                >
                  Clear filters
                </button>
              )}
            </div>
          }
          action={id && current < 0 && (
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
                  aria-sort={sort.col === i ? (sort.desc ? "descending" : "ascending") : "none"}
                >
                  <button
                    onClick={() => {
                      if (following) pause();
                      setSort({ col: i, desc: sort.col === i ? !sort.desc : false });
                      reset();
                    }}
                  >
                    {title}
                    {sort.col === i ? sort.desc ? <ArrowDown /> : <ArrowUp /> : <ChevronsUpDown className="sort-icon" />}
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
                onClick={(e) => {
                  if (!(e.target as Element).closest("a, button")) select(r.id);
                }}
              >
                {visible.map(({ i, right }) => {
                  const value = required(r.cells[i], "table cell");
                  return (
                  <td
                    key={i}
                    className={right ? "right" : ""}
                    title={value.time ? undefined : String(typeof value.text === "string" ? value.text : value.key)}
                  >
                    {i === 0 ? (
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
                    ) : value.time ? (
                      <a {...rowLink(r.id)} tabIndex={-1}>{value.text}</a>
                    ) : (
                      value.text
                    )}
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
