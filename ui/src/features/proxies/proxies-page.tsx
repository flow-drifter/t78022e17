import * as React from "react";
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { useDeleteEntity, useEntities } from "@/api/queries";
import type { FeedProviderDef, ProxyDef } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { Empty, PageHeader } from "@/components/patterns/page";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { ProxyEditor } from "./proxy-editor";

interface ProxyActions {
  consumers: (id: string) => FeedProviderDef[] | undefined;
  usageUnavailable: boolean;
  edit: (proxy: ProxyDef) => void;
  remove: (id: string) => void;
  deleting: boolean;
}

function proxyColumns({ consumers, usageUnavailable, edit, remove, deleting }: ProxyActions): Column<ProxyDef>[] {
  return [
    { id: "name", header: "Name", priority: "primary", cell: (p) => <button className="font-medium hover:underline" onClick={() => edit(p)}><SafeText>{p.name}</SafeText></button>, sort: (a, b) => a.name.localeCompare(b.name) },
    { id: "protocol", header: "Protocol", priority: "detail", cell: (p) => (p.protocol ?? "socks5").toUpperCase() },
    { id: "address", header: "Address", priority: "detail", cell: (p) => <><code>{p.address}</code>{p.tls_server_name && <div className="text-small text-muted-foreground">TLS name · <SafeText>{p.tls_server_name}</SafeText></div>}</> },
    { id: "auth", header: "Authentication", priority: "detail", cell: (p) => p.authentication ? "Username and password" : "None" },
    { id: "users", header: "Used by", priority: "detail", cell: (p) => {
      const users = consumers(p.id);
      if (!users) return usageUnavailable ? "Unavailable" : "Loading…";
      return users.length ? <ul>{users.map((u) => <li key={u.id}><Link to="/feed-providers/$providerId" params={{ providerId: u.id ?? "" }} className="underline underline-offset-2"><SafeText>{u.name || u.id || ""}</SafeText></Link></li>)}</ul> : "Unused";
    }},
    { id: "actions", header: "Actions", headerHidden: true, priority: "action", align: "right", cell: (p) => <div className="flex justify-end gap-2">
      <Button variant="outline" size="sm" onClick={() => edit(p)}>Edit</Button>
      <Confirm title={'Delete ' + p.name + '?'} description="This removes the shared proxy from Picket." confirmLabel="Delete proxy" destructive onConfirm={() => remove(p.id)}>
        <Button variant="outline" size="sm" title={consumers(p.id)?.length ? "Choose another route for these providers before deleting this proxy." : undefined} disabled={deleting || consumers(p.id)?.length !== 0}>Delete</Button>
      </Confirm>
    </div> },
  ];
}

export function ProxiesPage() {
  const proxies = useEntities("proxies");
  const feeds = useEntities("feed-providers");
  const remove = useDeleteEntity("proxies");
  const [editor, setEditor] = React.useState<ProxyDef | "new" | null>(null);
  const columns = proxyColumns({
    consumers: (id) => feeds.data?.filter((p) => p.proxy === id),
    usageUnavailable: feeds.isError,
    edit: setEditor,
    remove: remove.mutate,
    deleting: remove.isPending,
  });
  return (
    <>
      <PageHeader title="Proxies" description="Manage shared proxies for feed downloads and SQS requests." actions={<Button onClick={() => setEditor("new")}><PlusIcon /> New proxy</Button>} />
      {remove.error && <ErrorState error={remove.error} />}
      {feeds.error && <ErrorState error={feeds.error} onRetry={() => void feeds.refetch()} />}
      {proxies.error && <ErrorState error={proxies.error} onRetry={() => void proxies.refetch()} />}
      {proxies.isPending && <LoadingState />}
      {proxies.data &&
        <CollectionTable
          label="Proxies"
          rows={proxies.data}
          columns={columns}
          rowKey={(p) => p.id}
          rowLabel={(p) => p.name}
          empty={<Empty title="No proxies yet">Providers connect directly until you select a proxy.</Empty>}
        />}
      {editor && <ProxyEditor saved={editor === "new" ? undefined : editor} onSaved={() => setEditor(null)} onClose={() => setEditor(null)} />}
    </>
  );
}
