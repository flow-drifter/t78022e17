// Picket's own lists, with the rules that Core gives them (apps/picket-core/src/config/picket.rs).
import { hash } from "../../ids";
import { found, type Schemas } from "../../routes";
import { Content } from "./content";
import { versionOf, type ListsState } from "./state";

type PicketRule = Pick<Schemas["PicketRule"], "id" | "rule" | "about">;

export const PICKET_LISTS: Readonly<Record<string, { name: string; rules: readonly PicketRule[] }>> = {
  "picket--allow": {
    name: "Names Picket allows",
    rules: [
      { id: "nat64-discovery", rule: "|ipv4only.arpa^", about: "Phones and computers look this name up to find out whether the network has NAT64. Address lists such as FireHOL level 1 block its answers." },
    ],
  },
  "picket--block": {
    name: "Names Picket blocks",
    rules: [
      { id: "firefox-dns-over-https", rule: "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;", about: "Asks Firefox not to turn on its own encrypted DNS by itself, which would go past Picket." },
      { id: "icloud-private-relay", rule: "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;", about: "Asks Apple devices not to use iCloud Private Relay, which would go past Picket." },
      { id: "icloud-private-relay-h2", rule: "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;", about: "The second name that Apple devices use for iCloud Private Relay." },
    ],
  },
  "picket--lookup-exclude": {
    name: "Names Picket keeps from lookups",
    rules: [
      { id: "local", rule: "||local^", about: "Names of devices on the local network (mDNS)." },
      { id: "lan", rule: "||lan^", about: "Names that many routers give local devices." },
      { id: "arpa", rule: "||arpa^", about: "Lookups of a name by its address, local ones included." },
      { id: "home-arpa", rule: "||home.arpa^", about: "The domain reserved for home networks." },
    ],
  },
};

const rulesOf = (feed: string) => found(PICKET_LISTS[feed], "list of Picket's").rules;
const key = (feed: string, rule: string) => `${feed} ${rule}`;

/** The list's file holds the rules that are on. */
export const picketText = (s: ListsState, feed: string) =>
  rulesOf(feed).filter((r) => !s.picketOff.has(key(feed, r.id))).map((r) => `! ${r.about}\n${r.rule}\n`).join("");

export const picketRules = (s: ListsState, feed: string): Schemas["PicketRule"][] =>
  rulesOf(feed).map((r) => {
    const why = s.picketOff.get(key(feed, r.id)) ?? null;
    return { ...r, on: why === null, why };
  });

export function switchPicketRule(s: ListsState, feed: string, rule: string, on: boolean): Schemas["PicketRule"][] {
  const was = found(picketRules(s, feed).find((r) => r.id === rule), "rule in the list");
  if (was.on === on) return picketRules(s, feed);
  if (on) s.picketOff.delete(key(feed, rule));
  else s.picketOff.set(key(feed, rule), "admin");
  const text = picketText(s, feed);
  const now = s.core.now();
  const state = s.feed(feed);
  state.file = { text, savedAt: now, version: versionOf(text) };
  state.content = new Content(s.def(feed) ?? {}, { text });
  state.changedAt = now;
  const one = { dns: 1, ip: 0, browser: 0 };
  const row = s.run(feed, { kind: "save", at: now, total: state.content.totals, content: state.content, blob: hash(text), ...(on ? { added: one } : { removed: one }) });
  state.runs.unshift(row);
  s.changed(feed, row);
  s.core.areas.alerts.clear("picket_rules_off");
  return picketRules(s, feed);
}
