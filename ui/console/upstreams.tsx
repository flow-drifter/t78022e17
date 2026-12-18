import { ListOrdered } from "lucide-react";
import { OrderButtons } from "./actions";
import type { Entry, Values } from "./catalog";
import type { DetailProps } from "./inventory";
import { fmt } from "./model";
import { FactList, LinkRow, Section, SettingsGroup } from "./shared";

function endpoint(v: Values) {
  const ip = String(v.ip ?? "");
  return `${String(v.transport)} · ${(ip.includes(":") ? "[" + ip + "]" : ip)}:${String(v.port)}`;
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

function observation(v: Values) {
  const key = endpoint(v);
  if (!Object.hasOwn(observations, key)) return;
  const quad9 = v.ip === "9.9.9.9" || v.ip === "149.112.112.112";
  const host = v.transport === "DoH" ? "cloudflare-dns.com" : quad9 ? "dns.quad9.net" : "one.one.one.one";
  if (host === v.host && (v.transport !== "DoH" || v.path === "/dns-query")) return observations[key];
}

function health(v: Values) {
  const sample = observation(v);
  if (!sample) return "No data";
  return sample[1] ? <span className="amber">{sample[1]} {sample[1] === 1 ? "error" : "errors"}</span>
    : <span className="green">Healthy</span>;
}

export function EndpointHealth({ values }: { values: Values }) {
  const sample = observation(values);
  return <Section title="Endpoint health" action={<small>Last 24 hours</small>}>
    <FactList rows={[["Endpoint", endpoint(values)]]} />
    {sample ? <FactList rows={[
      ["Queries", fmt(sample[0])], ["Errors", <span className={sample[1] ? "amber" : "green"}>{fmt(sample[1])}</span>],
      ["Median response", `${sample[2]} ms`],
    ]} /> : <p>No recorded queries for this endpoint.</p>}
  </Section>;
}

function standalone(v: Values, upstreams: Entry[]) {
  return (v.members as string[]).flatMap((id) => upstreams.filter((s) => !s.owner && s.id === id));
}

export function ServerList({ item, ctx }: { item: Entry; ctx: DetailProps }) {
  const servers = ctx.data.upstreams;
  const ordered = [...servers.filter((s) => s.owner === item.id), ...standalone(item.values, servers)];
  const failover = item.values.strategy === "Failover";
  return <Section title={failover ? "Failover order" : "Endpoint health"} action={<small>Last 24 hours</small>}>
    {ordered.map((s, i) => <LinkRow key={s.id} page="upstreams" go={ctx.go} id={s.id}
      label={(failover ? `${(i + 1)}. ` : "") + s.name} meta={health(s.values)} />)}
  </Section>;
}

export function Failover({ preset, values, upstreams, change }: {
  preset: string[]; values: Values; upstreams: Entry[]; change: (ids: string[]) => void;
}) {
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
