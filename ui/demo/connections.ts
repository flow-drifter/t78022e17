// The SQS queues feed providers subscribe to. They are seeded and read only.
import type { components } from "../src/api/schema";
import type { FeedProviderDef } from "../src/api/types";
import { iso, type DemoState } from "./seed";

type Schemas = components["schemas"];

const MIN = 60_000;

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
