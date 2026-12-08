// An SQS queue's status (#322): its subscribers, what it received and matched, its errors and
// its `sqs_queue_down` alert, as core reports them.
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";

/** Under the providers' statuses (`qk.providerStatus`): an alert event, a provider's or a queue's edit refreshes it. */
export function useQueueStatus(id: string) {
  return useQuery({
    queryKey: [...qk.providerStatus, "sqs-queue", id],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/sqs-queues/{id}/status", { params: { path: { id } }, signal })),
  });
}
