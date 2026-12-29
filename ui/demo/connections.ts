// The shared objects the Connections pages list: forward zones, proxies and SQS queues. They are
// seeded and read only: the demo refuses a change to them, like any write it doesn't simulate.
import type { components } from "../src/api/schema";
import type { FeedProviderDef } from "../src/api/types";
import { iso, type DemoState } from "./seed";

type Schemas = components["schemas"];

const MIN = 60_000;

const FORWARD_ZONES: Schemas["ForwardZoneDef"][] = [
  { id: "home-lan", zone: "localdomain", group: "lan", fallback: "none" },
  { id: "home-reverse", zone: "2.0.192.in-addr.arpa", group: "lan", fallback: "default" },
];

export const PROXIES: Schemas["ProxyDef"][] = [
  {
    id: "office-egress",
    name: "Office egress",
    protocol: "https",
    address: "10.20.0.9:3129",
    tls_server_name: "proxy.office.home.arpa",
    authentication: { username_secret: "${secret:office-proxy-user}", password_secret: "${secret:office-proxy-password}" },
    reachable_from: { core: true, edges: ["e-office"] },
  },
  { id: "home-socks", name: "Home SOCKS", protocol: "socks5", address: "192.0.2.9:1080", authentication: null, reachable_from: { core: true, edges: [] } },
];

/** The console's ID of the lookup provider Quad9, "q9" here. */
export const QUAD9_ID = "3dd91e3a-52e5-4275-a015-4f73b0e7813d";
export const SQS_QUEUES: Schemas["SqsQueueDef"][] = [
  {
    id: "lists",
    name: "List changes",
    queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
    access_key_id: "${secret:sqs_lists_access_key}",
    secret_access_key: "${secret:sqs_lists_secret_key}",
    proxy: "office-egress",
  },
  {
    id: "staging",
    name: "List changes (staging)",
    queue_url: "https://sqs.eu-west-1.amazonaws.com/123456789012/lists-staging",
    access_key_id: "${secret:sqs_staging_access_key}",
    secret_access_key: "${secret:sqs_staging_secret_key}",
  },
];

/** What core read from a queue so far: the staging queue never had a subscriber. */
const RECEIVED: Record<string, { received: number; matched: number; unmatched: number; unreadable: number; last_unreadable: string }> = {
  lists: { received: 214, matched: 198, unmatched: 16, unreadable: 1, last_unreadable: "the body isn't JSON" },
};

const COLLECTIONS = new Map<string, { what: string; items: { id?: string }[] }>([
  ["forward-zones", { what: "forward zone", items: FORWARD_ZONES }],
  ["proxies", { what: "proxy", items: PROXIES }],
  ["sqs-queues", { what: "SQS queue", items: SQS_QUEUES }],
]);

/** A list of these objects or one of them, or null for another path. */
export function connections(seg: string[]): { status: number; body: unknown } | null {
  const c = COLLECTIONS.get(seg[0] ?? "");
  if (!c || seg.length > 2) return null;
  if (seg.length === 1) return { status: 200, body: { items: c.items, next_cursor: null } };
  const one = c.items.find((x) => x.id === seg[1]);
  return one ? { status: 200, body: one } : { status: 404, body: { error: { code: "not_found", message: `no such ${c.what}` } } };
}

/** `GET sqs-queue-status`: every SQS queue's polling status. */
export function allQueueStatuses(s: DemoState, providers: FeedProviderDef[], now: number): Schemas["QueueStatus"][] {
  return SQS_QUEUES.map((q) => queueStatus(s, q.id, providers, now)).filter(
    (st): st is Schemas["QueueStatus"] => st !== null,
  );
}

/** `GET sqs-queues/{id}/status`: core reads a queue while a provider that is on subscribes to it. */
export function queueStatus(s: DemoState, id: string, providers: FeedProviderDef[], now: number): Schemas["QueueStatus"] | null {
  const queue = SQS_QUEUES.find((q) => q.id === id);
  if (!queue) return null;
  const subscribers = providers.filter((p) => p.trigger?.kind === "sqs" && p.trigger.queue === id);
  const polled = subscribers.some((p) => p.enabled !== false);
  // Moves on only while core reads the queue.
  const lastReceive = polled ? now - 12_000 : s.startedAt;
  return {
    queue: id,
    name: queue.name,
    subscribers: subscribers.map((p) => p.id ?? ""),
    polled,
    alert: false,
    ...(RECEIVED[id] ?? { received: 0, matched: 0, unmatched: 0, unreadable: 0, last_unreadable: null }),
    last_receive_at: id in RECEIVED ? iso(lastReceive) : null,
    last_message_at: id in RECEIVED ? iso(s.startedAt - 47 * MIN) : null,
    last_error: null,
    last_error_at: null,
    receive_failing_since: null,
    delete_failing_since: null,
  };
}
