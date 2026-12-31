import { EDGE_HOME, EDGE_OFFICE } from "../demo/ids";
import { ListOrdered } from "lucide-react";
import { canonicalIp } from "../src/features/network/addresses";
import { OrderButtons } from "./actions";
import type { Entry, Values } from "./catalog";
import { proxyAllows } from "./connections";
import { groupServers, presetsFor } from "./layers";
import type { DetailProps } from "./inventory";
import { fmt } from "./model";
import { Choice, FactList, GatewayLabel, LinkRow, Section, SettingsGroup } from "./shared";

function canonicalAddress(raw: Values[string] | undefined) {
  const text = String(raw ?? "").trim();
  return canonicalIp(text) ?? text;
}

function formatEndpoint(transport: Values[string] | undefined, ip: string, port: Values[string] | undefined) {
  return `${String(transport)} · ${(ip.includes(":") ? "[" + ip + "]" : ip)}:${String(port)}`;
}

function endpoint(v: Values) {
  return formatEndpoint(v.transport, canonicalAddress(v.ip), v.port);
}

// Captured examples belong to the endpoint. A newly entered address has no history.
const observations: Record<string, [number, number, number]> = {
  "DoT · 9.9.9.9:853": [84, 0, 11.2],
  "DoT · 149.112.112.112:853": [14, 2, 36.8],
  "DoT · 1.1.1.1:853": [144, 0, 8.4],
  "DoT · 1.0.0.1:853": [71, 0, 12.5],
  "DoT · [2606:4700:4700::1111]:853": [32, 0, 14.1],
  "DoT · [2606:4700:4700::1001]:853": [27, 1, 19.3],
  "DoH · 1.1.1.1:443": [53, 0, 10.6],
};

function expectedObservationHost(v: Values, ip: string) {
  if (v.transport === "DoH") return "cloudflare-dns.com";
  const quad9 = ip === "9.9.9.9" || ip === "149.112.112.112";
  return quad9 ? "dns.quad9.net" : "one.one.one.one";
}

function observation(v: Values, ip: string) {
  const key = formatEndpoint(v.transport, ip, v.port);
  if (!Object.hasOwn(observations, key)) return;
  const host = expectedObservationHost(v, ip);
  if (host === v.host && (v.transport !== "DoH" || v.path === "/dns-query")) return observations[key];
}

function missingFamilyForSource(source: string) {
  if (source === EDGE_HOME) return "IPv6";
  if (source === EDGE_OFFICE) return "IPv4";
  return undefined;
}

function missingHealthMessage(reason: string | undefined, state: React.ReactNode) {
  if (reason) return `Skipped · ${reason}`;
  if (state === "Offline") return "Gateway offline.";
  return "No recorded queries for this endpoint.";
}

// Only model Internet routes for the demo resolver addresses. A custom resolver
// could be on a LAN or VPN. Production needs the actual route from each sender.
const wanAddresses = new Set(presetsFor("groups", {}).flatMap(({ id }) =>
  groupServers(id, { preset: id, configuration: "example" }).map((s) => canonicalAddress(s.values.ip)),
));

function sourceFor(ctx: DetailProps) {
  const [selected, setSource] = ctx.healthSource;
  const edge = ctx.data.edges.find((e) => e.id === selected);
  const source = edge?.id ?? "core";
  const picker = <Choice small label="Health source" value={source} onChange={setSource} options={[
    { value: "core", label: "Picket Core" },
    ...ctx.data.edges.map((e) => ({ value: e.id, label: <GatewayLabel data={ctx.data} edge={e.id} /> })),
  ]} />;
  const offline = edge && !edge.online;
  const missing = missingFamilyForSource(source);
  function routeFor(proxyId?: Values[string]) {
    const proxy = ctx.data.proxies.find((p) => p.id === proxyId);
    function inspect(v: Values) {
      if (offline) return { state: "Offline" };
      if (proxyId) {
        if (!proxy || !proxyAllows(proxy.values, source)) return { state: "Skipped", reason: "Proxy access is disabled." };
        // The proxy makes the onward connection. Direct samples do not describe this path.
        return { state: "No data" };
      }
      const ip = canonicalAddress(v.ip);
      const ipv6 = ip.includes(":");
      if (wanAddresses.has(ip) && missing === (ipv6 ? "IPv6" : "IPv4"))
        return { state: "Skipped", reason: `No ${missing} route from this gateway.` };
      const expectedSource = ipv6 ? "core" : EDGE_HOME;
      const sample = source === expectedSource ? observation(v, ip) : undefined;
      if (!sample) return { state: "No data" };
      const errorNoun = sample[1] === 1 ? "error" : "errors";
      const state = sample[1] ? <span className="amber">{sample[1]} {errorNoun}</span>
        : <span className="green">Healthy</span>;
      return { state, sample };
    }
    return { proxy, inspect };
  }
  return { picker, routeFor };
}

type Props = { item: Entry; ctx: DetailProps };

export function EndpointHealth({ item, ctx }: Readonly<Props>) {
  const { picker, routeFor } = sourceFor(ctx);
  const groups = ctx.data.groups.filter((g) => g.id === item.owner || g.values.members?.includes(item.id));
  const routes = new Set(groups.map((g) => g.values.proxy || ""));
  if (!routes.size) routes.add("");
  return <Section title="Endpoint health" action={<small>Last 24 hours</small>}>
    {picker}
    <FactList rows={[{ label: "Endpoint", value: endpoint(item.values) }]} />
    {Array.from(routes, (id) => {
      const { inspect, proxy } = routeFor(id);
      const { state, sample, reason } = inspect(item.values);
      const errorTone = sample?.[1] ? "amber" : "green";
      return <div key={String(id)}>
        {(id || routes.size > 1) && <p>{proxy ? `Via ${proxy.name}` : "Direct"}</p>}
        {sample ? <FactList rows={[
          { label: "Queries", value: fmt(sample[0]) },
          { label: "Errors", value: <span className={errorTone}>{fmt(sample[1])}</span> },
          { label: "Median response", value: `${sample[2]} ms` },
        ]} /> : <p>{missingHealthMessage(reason, state)}</p>}
      </div>;
    })}
  </Section>;
}

function standalone(v: Values, upstreams: Entry[]) {
  return (v.members as string[]).flatMap((id) => upstreams.filter((s) => !s.owner && s.id === id));
}

export function ServerList({ item, ctx }: Readonly<Props>) {
  const servers = ctx.data.upstreams;
  const ordered = [...servers.filter((s) => s.owner === item.id), ...standalone(item.values, servers)];
  const failover = item.values.strategy === "Failover";
  const { picker, routeFor } = sourceFor(ctx);
  const { inspect, proxy } = routeFor(item.values.proxy);
  const rows = ordered.map((s) => ({ ...s, ...inspect(s.values) }));
  const reason = rows.find((s) => s.reason)?.reason;
  return <Section title={failover ? "Failover order" : "Endpoint health"} action={<small>Last 24 hours</small>}>
    {picker}
    {proxy && <p>Via {proxy.name}</p>}
    {reason && <p>{reason}</p>}
    {rows.map((s, i) => <LinkRow key={s.id} page="upstreams" go={ctx.go} id={s.id}
      label={<span className="endpoint-name">{failover && `${i + 1}. `}{s.owner ? `${String(s.values.transport)} ${canonicalAddress(s.values.ip)}` : s.name}</span>} meta={s.state} />)}
  </Section>;
}

export function Failover({ preset, values, upstreams, change }: Readonly<{
  preset: string[]; values: Values; upstreams: Entry[]; change: (ids: string[]) => void;
}>) {
  const servers = standalone(values, upstreams);
  if (values.strategy !== "Failover" || preset.length + servers.length < 2) return null;
  return <SettingsGroup title="Failover order" icon={ListOrdered} summary={`${preset.length + servers.length} servers`}>
    <p>{preset.length ? "Preset servers run first in their fixed order. " : ""}Try each server in order until one answers.</p>
    {preset.map((name, index) => <div className="provider-order" key={name}><span>{index + 1}. {name}</span></div>)}
    {servers.map(({ id, name }, index) => <div key={id} className="provider-order">
      <span>{preset.length + index + 1}. {name}</span>
      {servers.length > 1 && <OrderButtons name={name} index={index} items={values.members as string[]} move={change} />}
    </div>)}
  </SettingsGroup>;
}
