import { Link } from "@tanstack/react-router";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty } from "@/components/patterns/page";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { client, unwrap } from "@/api/http";
import { useEdgeMutation } from "@/api/queries";
import type { PendingEdge } from "@/api/types";
import { CopyValue } from "@/features/network/copy";

const columnsOf = (busy: boolean, forget: (key: PendingEdge) => void): Column<PendingEdge>[] => [
  { id: "key", header: "Key fingerprint", priority: "primary", cell: (p) => <CopyValue value={p.key} label={`Copy the key fingerprint ${p.key}`} /> },
  {
    id: "act",
    className: "max-sm:w-28",
    header: "Actions",
    headerHidden: true,
    priority: "action",
    cell: (p) => (
      <span className="flex flex-wrap justify-end gap-2">
        <Button asChild size="sm" className="max-sm:h-auto max-sm:max-w-full max-sm:px-1 max-sm:py-1 max-sm:text-center max-sm:whitespace-normal">
          <Link to="/new/edge" search={{ pending: p.key_path }} aria-label={`Review and approve key ${p.key}`}>
            Review and approve
          </Link>
        </Button>
        <Confirm
          title="Forget this key?"
          description={
            <>
              <Mono>{p.key}</Mono> leaves this list. It is listed again if it tries to connect again.
            </>
          }
          confirmLabel="Forget the key"
          onConfirm={() => forget(p)}
        >
          <Button size="sm" variant="outline" disabled={busy} aria-label={`Forget key ${p.key}`}>
            Forget
          </Button>
        </Confirm>
      </span>
    ),
  },
  {
    id: "claimed",
    header: "Name it claims",
    priority: "detail",
    from: "md",
    cell: (p) => (p.claimed_name ? <SafeText>{p.claimed_name}</SafeText> : <span className="text-muted-foreground">None</span>),
  },
  { id: "addr", header: "Connected from", priority: "detail", from: "md", cell: (p) => (p.addr ? <SafeText mono>{p.addr}</SafeText> : <span className="text-muted-foreground">Not known</span>) },
  { id: "first", header: "First tried", priority: "detail", from: "lg", cell: (p) => <TimeAgo value={p.first_seen} /> },
  { id: "last", header: "Last tried", priority: "detail", from: "lg", cell: (p) => <TimeAgo value={p.last_seen} /> },
];

/**
 * Keys that tried to connect and are not an edge yet. Everything in a row except the key was
 * claimed by whoever holds the key, so it is labelled as a claim; approving happens on its own
 * page, where the key is compared first.
 */
export function WaitingKeys({ pending }: Readonly<{ pending: PendingEdge[] }>) {
  const out = useOutcome();
  const forget = useEdgeMutation((fp: string) => unwrap(client.DELETE("/api/ui/v1/edges/pending/{fp}", { params: { path: { fp } } })));
  const columns = columnsOf(out.busy, (p) => void out.run({ doing: "Forgetting the key…", done: "The key was forgotten", failed: "The key was not forgotten" }, () => forget.mutateAsync(p.key_path)));
  return (
    <div className="space-y-3">
      <p className="text-body text-muted-foreground">
        Keys that tried to connect and are not an edge yet. Anyone who can reach core can put a key here, with any name: approve one only after comparing its fingerprint with what <Mono>picket-edge key</Mono> prints on the machine you
        installed.
      </p>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} />
      <CollectionTable
        label="Keys waiting for approval"
        columns={columns}
        rows={pending}
        rowKey={(p) => p.key_path}
        rowLabel={(p) => p.key}
        empty={<Empty title="No key is waiting.">A key appears here when a machine running picket-edge tries to connect with a key core does not know.</Empty>}
      />
    </div>
  );
}
