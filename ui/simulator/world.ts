// The sample installation that every area tells of: gateways, networks, devices, and the names they ask for.
// Everything is made up. Addresses are of the ranges kept for documentation, MAC addresses are locally administered
// and names end in .example.
import { EDGE_ANNEX, EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, EDGE_WAREHOUSE, mac, random, uuid, withLast } from "./ids";
import type { Sample } from "./samples";
import { DAY, HOUR, MINUTE } from "./time";

export interface Gateway {
  id: string;
  name: string;
  /** UniFi's id of the gateway device. */
  device: string;
  /** The release it runs. */
  version: string;
  /** Since when Core hears nothing from it, as an age at the start; undefined while it is online. */
  offlineFor?: number;
  /** It has a UniFi controller that Core reads. */
  controller: boolean;
  /** When it first connected, if that was after the start. */
  connectedAt?: number;
}

export interface Network {
  id: string;
  edge: string;
  name: string;
  vlan: number | null;
  purpose: string;
  subnet: string;
  ipv6: boolean;
  /** The profile its clients get, `none` for an explicit refusal, and undefined where nobody chose one. */
  profile?: string;
  /** Profiles its clients may name over encrypted DNS. */
  additional: string[];
  destination: "off" | "monitor" | "enforce";
  /** Switched off in UniFi. */
  disabled?: boolean;
  /** A VPN whose DNS Picket redirects. */
  vpn?: "wireguard_server" | "ipsec_site";
  /** Of a route-based tunnel to another site. */
  tunnel?: { interface: string; remote: string[] };
}

export type Interest = "office" | "family" | "kids" | "media" | "things" | "infrastructure";

export interface Device {
  id: string;
  mac: string;
  name: string;
  hostname: string;
  edge: string;
  /** Undefined for a UniFi device. */
  network?: string;
  address: string;
  more: string[];
  /** A UniFi device, and which. Clients have none. */
  equipment?: "Gateway" | "Switch" | "Access point";
  pending?: boolean;
  /** Its own profiles, from UniFi groups or tags. More than one is a conflict. */
  profiles: string[];
  allowed: string[];
  uplink?: { switch_mac?: string; ap_mac?: string; port?: number; port_name?: string; essid?: string };
  active: boolean;
  /** How long before the start it was last seen. */
  seenAgo: number;
  interest: Interest;
  /** Queries in a busy hour. */
  busy: number;
}

/** What the lists say of a name. */
export interface Listed {
  name: string;
  does: "block" | "allow" | "rewrite";
  feed: string;
  bundle: string;
  rule: string;
  line: number;
  answer?: string;
  /** How long before the start the feed gained the rule. Queries from before that were answered. */
  addedAgo?: number;
}

export const PROFILE = { default: "default", kids: "kids", guests: "guests", work: "work", media: "television" } as const;
export const BUNDLE = {
  block: "block-common",
  allow: "allow-common",
  ignore: "ignore-common",
  reference: "warn-common",
  lookupExclude: "lookup-exclude",
  ids: "ids-common",
  kids: uuid("bundle:kids"),
  trial: uuid("bundle:social-trial"),
} as const;
export const FEED = {
  manualBlock: "manual-block",
  manualAllow: "manual-allow",
  manualWarn: "manual-warn",
  manualIgnore: "manual-ignore",
  lookupExclude: "lookup-exclude",
  picketAllow: "picket--allow",
  picketBlock: "picket--block",
  picketLookupExclude: "picket--lookup-exclude",
  threats: "hagezi-adblock-tif",
  light: "hagezi-adblock-light",
  pro: "hagezi-adblock-pro",
  oisd: "oisd-big-abp-big",
  partner: uuid("provider:partner-threats"),
  video: uuid("feed:video"),
  social: uuid("feed:social"),
  localIds: uuid("feed:local-ids"),
} as const;
export const PROVIDER = {
  hagezi: "hagezi",
  oisd: "oisd-big",
  emergingThreats: "emerging-threats",
  partner: uuid("provider:partner-threats"),
  office: uuid("provider:office-lists"),
  example: uuid("provider:example-threats"),
} as const;
export const LOOKUP = { quad9: uuid("lookup:quad9"), reputation: uuid("lookup:reputation") } as const;
export const QUEUE = { partner: uuid("queue:partner"), staging: uuid("queue:staging") } as const;
/** The upstream groups. The first two are Core's own. */
export const GROUP = {
  cloudflare: "cloudflare",
  security: "cloudflare-security",
  quad9: uuid("group:quad9"),
  lan: uuid("group:lan"),
  office: uuid("group:office"),
} as const;
export const ZONE = { home: uuid("zone:home"), reverse: uuid("zone:reverse"), work: uuid("zone:work") } as const;
export const PROXY = { outbound: uuid("proxy:outbound"), lab: uuid("proxy:lab") } as const;
export const STORE = { home: uuid("store:home") } as const;
/** The secrets' names, as `${secret:name}` has them. */
export const SECRET = {
  partner: "partner-key",
  github: "github-token",
  homeController: "home-gateway-unifi-api-key",
  cabinController: "cabin-unifi-api-key",
  proxy: "outbound-proxy-password",
} as const;
/** The modules that uploaded plugins bring. The file of `office` is missing, and `team` is switched off. `scores` is
 * only in the full sample, and keeps crashing. */
export const PLUGIN = {
  example: "example_list",
  reputation: "name_reputation",
  office: "office_lists",
  team: "team_lists",
  scores: "community_scores_of_the_upstairs_annex",
} as const;

export const NETWORK = {
  home: uuid("network:home"),
  guests: uuid("network:guests"),
  lab: uuid("network:lab"),
  office: uuid("network:office"),
  cabin: uuid("network:cabin"),
  warehouse: uuid("network:warehouse"),
  annex: uuid("network:annex"),
  /** Deleted in UniFi. Its DNS redirect is left there. */
  guestLab: uuid("network:guest-lab"),
} as const;
/** The record of the redirect left of the deleted network. */
export const LEFT_REDIRECT = { marker: random("marker:guest-lab", 16), rule: uuid("nat-rule:guest-lab") } as const;

/** The devices that the samples of several areas name. */
export const DEVICE = {
  workstation: mac(1, 0x20),
  build: mac(1, 0x21),
  kidsConsole: mac(1, 0x23),
  tablet: mac(1, 0x24),
  guestLaptop: mac(1, 0x25),
  tv: mac(1, 0x27),
  laptop: mac(1, 0x28),
  gateway: mac(1, 1),
  switch: mac(1, 2),
  accessPoint: mac(1, 3),
} as const;

/** The names that the lists decide. The feeds hold these rules, and the query log follows them. */
export const LISTED: readonly Listed[] = [
  { name: "ads.example.net", does: "block", feed: FEED.light, bundle: BUNDLE.block, rule: "||ads.example.net^", line: 1042 },
  { name: "tracker.example.com", does: "block", feed: FEED.light, bundle: BUNDLE.block, rule: "||tracker.example.com^", line: 2210 },
  { name: "metrics.shop.example", does: "block", feed: FEED.pro, bundle: BUNDLE.block, rule: "||metrics.shop.example^", line: 50_231 },
  { name: "telemetry.vendor.example", does: "block", feed: FEED.manualBlock, bundle: BUNDLE.block, rule: "||telemetry.vendor.example^", line: 3 },
  { name: "c2.malware-hub.example", does: "block", feed: FEED.threats, bundle: BUNDLE.block, rule: "||c2.malware-hub.example^", line: 88_213 },
  { name: "telemetry.badcdn.example", does: "block", feed: FEED.threats, bundle: BUNDLE.block, rule: "||telemetry.badcdn.example^", line: 91_204, addedAgo: 10 * MINUTE },
  { name: "videos.tv.example", does: "block", feed: FEED.video, bundle: BUNDLE.kids, rule: "||videos.tv.example^", line: 14 },
  { name: "chat.social.example", does: "block", feed: FEED.social, bundle: BUNDLE.kids, rule: "||chat.social.example^", line: 7 },
  { name: "search.example", does: "rewrite", feed: FEED.manualBlock, bundle: BUNDLE.block, rule: "||search.example^$dnsrewrite=safe.search.example", line: 5, answer: "safe.search.example" },
  { name: "cdn.shop.example", does: "allow", feed: FEED.manualAllow, bundle: BUNDLE.allow, rule: "@@||cdn.shop.example^", line: 2 },
];

/** Names that no list decides, by who asks for them. */
export const ORDINARY: Record<Interest, readonly string[]> = {
  office: ["mail.example.org", "docs.dev.example", "calendar.example.org", "code.dev.example", "chat.work.example", "www.example.com"],
  family: ["www.example.com", "photos.cloud.example", "news.example", "weather.example", "shop.example", "mail.example.org"],
  kids: ["school.edu.example", "games.example", "music.fm.example", "www.example.com"],
  media: ["stream.tv.example", "music.fm.example", "art.tv.example"],
  things: ["api.weather.example", "time.example.net", "updates.sensor.example"],
  infrastructure: ["updates.os.example", "time.example.net"],
};
/** Names that nobody can resolve. */
export const BROKEN = ["broken.invalid", "expired.dnssec.example"] as const;
/** Its zone is signed wrongly: an upstream answers, and Core's DNSSEC check finds the answer bogus. */
export const BOGUS = { zone: "dnssec-failed.example", name: "www.dnssec-failed.example" } as const;
/** The name that lookup providers give a block verdict for. */
export const LOOKUP_BLOCKED = "update.files-cdn.example";

const client = (block: number, n: number, name: string, network: Network, address: string, more: Partial<Device>): Device => ({
  id: uuid(`device:${block}:${n}`),
  mac: mac(block, n),
  name,
  hostname: name.toLowerCase().replaceAll(" ", "-"),
  edge: network.edge,
  network: network.id,
  address,
  more: [],
  profiles: [],
  allowed: [],
  active: true,
  seenAgo: 0,
  interest: "family",
  busy: 12,
  ...more,
});

const equipment = (n: number, edge: string, name: string, kind: NonNullable<Device["equipment"]>, address: string, more: Partial<Device> = {}): Device => ({
  id: uuid(`device:1:${n}`),
  mac: mac(1, n),
  name,
  hostname: name.toLowerCase().replaceAll(" ", "-"),
  edge,
  address,
  more: [],
  equipment: kind,
  profiles: [PROFILE.default],
  allowed: [],
  active: true,
  seenAgo: 0,
  interest: "infrastructure",
  busy: 2,
  ...more,
});

const port = (n: number, name: string) => ({ switch_mac: DEVICE.switch, port: n, port_name: name });
const wifi = (essid: string) => ({ ap_mac: DEVICE.accessPoint, essid });

export interface World {
  gateways: Gateway[];
  networks: Network[];
  devices: Device[];
}

function basicWorld(release: string): World {
  const gateways: Gateway[] = [
    { id: EDGE_HOME, name: "Home gateway", device: uuid("device:1:1"), version: release, controller: true },
    // Updated by hand, ahead of Core. Its controller was removed, so Core doesn't know its clients.
    { id: EDGE_OFFICE, name: "Office", device: uuid("device:1:64"), version: withLast(release, (n) => n + 1), controller: false },
    { id: EDGE_CABIN, name: "Cabin", device: uuid("device:1:80"), version: release, offlineFor: 3 * HOUR + 12 * MINUTE, controller: true },
  ];
  const home: Network = { id: NETWORK.home, edge: EDGE_HOME, name: "Home", vlan: null, purpose: "corporate", subnet: "192.0.2.1/25", ipv6: true, profile: PROFILE.default, additional: [PROFILE.guests], destination: "enforce" };
  const guests: Network = { id: NETWORK.guests, edge: EDGE_HOME, name: "Guest Wi-Fi", vlan: 20, purpose: "guest", subnet: "192.0.2.129/26", ipv6: false, profile: PROFILE.guests, additional: [], destination: "monitor" };
  // Nobody chose a profile for it: its clients get no answers.
  const lab: Network = { id: NETWORK.lab, edge: EDGE_HOME, name: "Lab", vlan: 40, purpose: "corporate", subnet: "192.0.2.193/26", ipv6: false, additional: [], destination: "off" };
  const cabin: Network = { id: NETWORK.cabin, edge: EDGE_CABIN, name: "Cabin LAN", vlan: null, purpose: "corporate", subnet: "203.0.113.1/26", ipv6: false, profile: PROFILE.default, additional: [], destination: "off" };
  const away = { active: false, seenAgo: 3 * HOUR + 12 * MINUTE };
  return {
    gateways,
    networks: [home, guests, lab, cabin],
    devices: [
      equipment(1, EDGE_HOME, "Home gateway", "Gateway", "192.0.2.1"),
      equipment(2, EDGE_HOME, "Office switch", "Switch", "192.0.2.2", { uplink: { switch_mac: DEVICE.gateway, port: 1 } }),
      equipment(3, EDGE_HOME, "Hall access point", "Access point", "192.0.2.3", { uplink: port(3, "Hall access point") }),
      equipment(4, EDGE_HOME, "New access point", "Access point", "192.0.2.4", { uplink: port(4, "New access point"), pending: true, profiles: [] }),
      client(1, 0x20, "Office workstation", home, "192.0.2.20", { uplink: port(7, "Office desk"), interest: "office", profiles: [PROFILE.work], busy: 40 }),
      client(1, 0x21, "Build VM", home, "192.0.2.21", { uplink: port(7, "Office desk"), interest: "office", busy: 25 }),
      client(1, 0x23, "Kids console", home, "192.0.2.23", { uplink: port(5, "Living room"), interest: "kids", profiles: [PROFILE.kids], busy: 18 }),
      client(1, 0x24, "Family tablet", home, "192.0.2.24", { uplink: wifi("Home"), interest: "kids", profiles: [PROFILE.kids], more: ["2001:db8:1::24"], busy: 24 }),
      client(1, 0x25, "Guest laptop", guests, "192.0.2.137", { uplink: wifi("Guest"), active: false, seenAgo: HOUR, busy: 10 }),
      client(1, 0x26, "Lab sensor", lab, "192.0.2.202", { uplink: port(8, "Workbench"), interest: "things", busy: 6 }),
      client(1, 0x27, "Living room TV", home, "192.0.2.27", { uplink: port(4, "TV cabinet"), interest: "media", profiles: [PROFILE.media], allowed: [PROFILE.kids], busy: 20 }),
      // In two groups at once, which Picket refuses.
      client(1, 0x28, "Family laptop", home, "192.0.2.28", { uplink: wifi("Home"), profiles: [PROFILE.kids, PROFILE.guests], busy: 8 }),
      equipment(0x50, EDGE_CABIN, "Cabin gateway", "Gateway", "203.0.113.1", away),
      client(1, 0x51, "Weather station", cabin, "203.0.113.12", { uplink: { switch_mac: mac(1, 0x50), port: 2 }, interest: "things", busy: 5, ...away }),
    ],
  };
}

const LONG = "with a long descriptive name for the upstairs annex";
/** Address blocks for the networks of the full sample: 14 hosts each, apart from those of the basic one. */
const BLOCKS: readonly [edge: string, prefix: string][] = [
  ...Array.from({ length: 16 }, (_, i): [string, string] => [EDGE_HOME, `198.51.100.${i * 16}`]),
  ...Array.from({ length: 8 }, (_, i): [string, string] => [EDGE_HOME, `203.0.113.${i * 16}`]),
  ...Array.from({ length: 16 }, (_, i): [string, string] => [EDGE_CABIN, `198.51.100.${i * 16}`]),
];
const host = (block: string, n: number) => withLast(block, (last) => last + n);

/** The full sample's numbered profiles: more than a page of them, some with long names. */
export const MANY_PROFILES = Array.from({ length: 60 }, (_, i) => ({
  id: `team-${String(i + 1).padStart(3, "0")}`,
  name: `Team ${String(i + 1).padStart(3, "0")}` + (i % 7 === 6 ? " " + LONG : ""),
}));

/** What the full sample has beside many of everything: the kinds of network and gateway that few installations have. */
function addRare(world: World, release: string) {
  const older = withLast(release, (n) => Math.max(0, n - 1));
  world.gateways.push(
    { id: EDGE_WAREHOUSE, name: `Warehouse ${LONG}`, device: uuid("device:1:96"), version: older, controller: true },
    { id: EDGE_ANNEX, name: "Annex", device: uuid("device:1:112"), version: release, controller: true },
  );
  const plain = { vlan: null, purpose: "corporate", ipv6: false, profile: PROFILE.default, additional: [], destination: "off" } as const;
  const more = (id: string, edge: string, name: string, subnet: string, rest: Partial<Network> = {}) =>
    world.networks.push({ ...plain, additional: [], id, edge, name, subnet, ...rest });
  more(NETWORK.warehouse, EDGE_WAREHOUSE, "Warehouse LAN", "192.0.2.1/26");
  more(NETWORK.annex, EDGE_ANNEX, "Annex LAN", "192.0.2.65/26");
  more(uuid("network:vpn"), EDGE_HOME, "Remote workers VPN", "203.0.113.209/28", { purpose: "remote-user-vpn", vpn: "wireguard_server" });
  more(uuid("network:vpn-l2tp"), EDGE_HOME, "Remote workers VPN (L2TP)", "203.0.113.225/28", { purpose: "remote-user-vpn", profile: undefined });
  more(uuid("network:tunnel"), EDGE_HOME, `Warehouse tunnel ${LONG}`, "", {
    purpose: "site-vpn", vpn: "ipsec_site", profile: PROFILE.work, tunnel: { interface: "vti64", remote: ["192.0.2.0/26", "192.0.2.64/26"] },
  });
  more(uuid("network:vpn-client"), EDGE_HOME, "Outbound VPN client", "203.0.113.242/32", { purpose: "vpn-client", profile: undefined });
  more(uuid("network:storage"), EDGE_HOME, "Storage (switched off)", "203.0.113.249/29", { vlan: 60, disabled: true, destination: "monitor" });
  world.devices.push(
    equipment(0x60, EDGE_WAREHOUSE, "Warehouse gateway", "Gateway", "192.0.2.1"),
    equipment(0x70, EDGE_ANNEX, "Annex gateway", "Gateway", "192.0.2.65"),
    ...Array.from({ length: 60 }, (_, i) => {
      const n = i + 1;
      const kind = n > 25 ? "Access point" : "Switch";
      const name = `${kind} ${String(n).padStart(3, "0")}` + (n % 13 ? "" : " " + LONG);
      return equipment(n, EDGE_HOME, name, kind, host("203.0.113.128", n), {
        id: uuid(`device:3:${n}`), mac: mac(3, n), uplink: port(n % 48 + 1, `Rack port ${n}`), active: n % 9 !== 0, seenAgo: n % 9 ? 0 : n * HOUR,
      });
    }),
  );
}

/** The `k`th workstation of the `n`th floor. */
function workstation(network: Network, n: number, k: number, address: string): Device {
  const id = (n - 1) * 12 + k;
  const name = id % 11 ? `Workstation ${String(id).padStart(3, "0")}` : `Workstation-${id}-warehouse-inventory-scanner-loading-dock`;
  const offline = id % 6 ? 0 : (id % 50) * HOUR;
  const away = network.edge === EDGE_CABIN;
  return client(2, id, name, network, address, {
    uplink: id % 3 ? wifi(`Floor ${n}`) : port(id % 48, `Desk ${id}`),
    interest: (["office", "family", "things"] as const)[id % 3],
    profiles: id % 17 ? [] : [PROFILE.work],
    active: !away && id % 6 !== 0,
    seenAgo: away ? 3 * HOUR + 12 * MINUTE : offline,
    more: n % 3 ? [] : [`2001:db8:${n}::${k}`],
    busy: 2 + (id % 5),
  });
}

function fullWorld(release: string): World {
  const world = basicWorld(release);
  addRare(world, release);
  for (const [i, [edge, block]] of BLOCKS.entries()) {
    const n = i + 1;
    const network: Network = {
      id: uuid(`network:full:${n}`),
      edge,
      name: n % 9 ? `Floor ${n}` : `Floor ${n} ${LONG}`,
      vlan: 100 + n,
      purpose: n % 5 ? "corporate" : "guest",
      subnet: `${host(block, 1)}/28`,
      ipv6: n % 3 === 0,
      profile: n % 11 ? MANY_PROFILES[i % MANY_PROFILES.length]?.id : undefined,
      additional: n % 4 ? [] : [PROFILE.default, PROFILE.guests],
      destination: (["off", "monitor", "enforce"] as const)[n % 3] ?? "off",
    };
    world.networks.push(network);
    for (let k = 2; k < 14; k++) world.devices.push(workstation(network, n, k, host(block, k)));
  }
  return world;
}

/** What the gateways, networks and devices of a sample are. A new installation has none. */
export function worldOf(sample: Sample, release: string): World {
  if (sample === "new") return { gateways: [], networks: [], devices: [] };
  if (sample === "full") return fullWorld(release);
  return basicWorld(release);
}

/** When Core itself was down: no gateway could deliver what it measured then. */
export interface Outage {
  from: number;
  to: number;
}

export function outagesOf(sample: Sample, startedAt: number): Outage[] {
  return sample === "outage" ? [{ from: startedAt - 7 * HOUR, to: startedAt - 4 * HOUR - 20 * MINUTE }] : [];
}

/** How long Core has run for the first time. */
export const installedAgo = (sample: Sample) => (sample === "new" ? 2 * HOUR : 40 * DAY);
