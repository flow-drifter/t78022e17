import * as React from "react";
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { useDeleteEntity, useEntities } from "@/api/queries";
import type { FeedProviderDef, SqsQueueDef } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { Empty, PageHeader } from "@/components/patterns/page";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { formatNumber } from "@/lib/format";
import { useQueueStatus } from "./data";
import { SqsQueueEditor } from "./sqs-queue-editor";

/** The providers subscribed to `queue`. */
export function subscribersOf(queue: string, providers: FeedProviderDef[]): FeedProviderDef[] {
  return providers.filter((p) => p.trigger?.kind === "sqs" && p.trigger.queue === queue);
}

function QueueState({ id }: Readonly<{ id: string }>) {
  const st = useQueueStatus(id);
  if (st.isError) return <>Unavailable</>;
  if (!st.data) return <>Loading…</>;
  const s = st.data;
  if (!s.polled) return <StatusText tone="neutral">Not read: no provider that is on subscribes</StatusText>;
  if (s.alert) return <StatusText tone="critical">Failing</StatusText>;
  if (s.receive_failing_since || s.delete_failing_since) return <StatusText tone="attention">Errors</StatusText>;
  return (
    <span>
      <StatusText tone="ok">Read</StatusText>
      <span className="block text-small text-muted-foreground">
        {formatNumber(s.received)} received · {formatNumber(s.matched)} matched · {formatNumber(s.unmatched)} unmatched · {formatNumber(s.unreadable)} unreadable
      </span>
    </span>
  );
}

interface QueueActions {
  subscribers: (id: string) => FeedProviderDef[] | undefined;
  edit: (q: SqsQueueDef) => void;
  remove: (id: string) => void;
  deleting: boolean;
}

function queueColumns({ subscribers, edit, remove, deleting }: QueueActions): Column<SqsQueueDef>[] {
  return [
    { id: "name", header: "Name", priority: "primary", cell: (q) => <button className="font-medium hover:underline" onClick={() => edit(q)}><SafeText>{q.name}</SafeText></button>, sort: (a, b) => a.name.localeCompare(b.name) },
    { id: "url", header: "Queue URL", priority: "detail", cell: (q) => <SafeText mono>{q.queue_url}</SafeText> },
    { id: "state", header: "State", priority: "detail", cell: (q) => <QueueState id={q.id} /> },
    { id: "subscribers", header: "Subscribers", priority: "detail", cell: (q) => {
      const subs = subscribers(q.id);
      if (!subs) return "Loading…";
      return subs.length
        ? <ul>{subs.map((p) => <li key={p.id}><Link to="/feed-providers/$providerId" params={{ providerId: p.id ?? "" }} className="underline underline-offset-2"><SafeText>{p.name || p.id}</SafeText></Link>{p.enabled === false && <span className="text-small text-muted-foreground"> (off)</span>}</li>)}</ul>
        : "None";
    }},
    { id: "actions", header: "Actions", headerHidden: true, priority: "action", align: "right", cell: (q) => <div className="flex justify-end gap-2">
      <Button variant="outline" size="sm" onClick={() => edit(q)}>Edit</Button>
      <Confirm title={'Delete ' + q.name + '?'} description="Picket stops reading the queue. The queue itself stays in AWS." confirmLabel="Delete queue" destructive onConfirm={() => remove(q.id)}>
        <Button variant="outline" size="sm" title={subscribers(q.id)?.length ? "Move the providers that subscribe to it to another trigger first." : undefined} disabled={deleting || subscribers(q.id)?.length !== 0}>Delete</Button>
      </Confirm>
    </div> },
  ];
}

export function SqsQueuesPage() {
  const queues = useEntities("sqs-queues");
  const providers = useEntities("feed-providers");
  const remove = useDeleteEntity("sqs-queues");
  const [editor, setEditor] = React.useState<SqsQueueDef | "new" | null>(null);
  const columns = queueColumns({
    subscribers: (id) => (providers.data ? subscribersOf(id, providers.data) : undefined),
    edit: setEditor,
    remove: remove.mutate,
    deleting: remove.isPending,
  });
  return (
    <>
      <PageHeader
        title="SQS queues"
        description="AWS queues that announce list changes. Feed providers subscribe to a queue, each with conditions on the message; core reads each queue once."
        actions={<Button onClick={() => setEditor("new")}><PlusIcon /> New queue</Button>}
      />
      {remove.error && <ErrorState error={remove.error} />}
      {providers.error && <ErrorState error={providers.error} onRetry={() => void providers.refetch()} />}
      {queues.error && <ErrorState error={queues.error} onRetry={() => void queues.refetch()} />}
      {queues.isPending && <LoadingState />}
      {queues.data &&
        <CollectionTable
          label="SQS queues"
          rows={queues.data}
          columns={columns}
          rowKey={(q) => q.id}
          rowLabel={(q) => q.name}
          empty={<Empty title="No SQS queues yet">A feed provider checked when a queue message arrives subscribes to one.</Empty>}
        />}
      {editor && <SqsQueueEditor saved={editor === "new" ? undefined : editor} onSaved={() => setEditor(null)} onClose={() => setEditor(null)} />}
    </>
  );
}
