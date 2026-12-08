// An SQS queue's status (#322): its subscribers, what it received and matched, its errors and
// its `sqs_queue_down` alert, as core reports them.
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";

/** Under the feed providers' keys: a provider's or a queue's edit refreshes it. */
export function useQueueStatus(id: string) {
  return useQuery({
    queryKey: qk.provider(`sqs-queue:${id}`, "status"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/sqs-queues/{id}/status", { params: { path: { id } }, signal })),
  });
}

/** `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>`, as core checks it. */
export const QUEUE_URL = /^https:\/\/sqs\.[a-z0-9-]{1,32}\.amazonaws\.com\/\d{12}\/[A-Za-z0-9_-]{1,80}(\.fifo)?$/;
