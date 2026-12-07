import * as React from "react";
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { useDeleteEntity, useEntities } from "@/api/queries";
import type { ProxyDef } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Confirm } from "@/components/patterns/confirm";
import { Empty, PageHeader } from "@/components/patterns/page";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { ProxyEditor } from "./proxy-editor";

/** One consumer of a proxy (#66): a feed provider, an upstream group or a lookup provider, by its page. */
export interface ProxyUser {
  kind: "feed_provider" | "upstream_group" | "lookup_provider";
  id: string;
  name: string;
}

const USER_WORD: Record<ProxyUser["kind"], string> = { feed_provider: "Feed provider", upstream_group: "Upstream group", lookup_provider: "Lookup provider" };

function UserLink({ u }: Readonly<{ u: ProxyUser }>) {
  const text = <SafeText>{u.name || u.id}</SafeText>;
  const cls = "underline underline-offset-2";
  if (u.kind === "feed_provider") return <Link to="/feed-providers/$providerId" params={{ providerId: u.id }} className={cls}>{text}</Link>;
  if (u.kind === "upstream_group") return <Link to="/upstream-groups/$groupId" params={{ groupId: u.id }} className={cls}>{text}</Link>;
  return <Link to="/lookup-providers/$providerId" params={{ providerId: u.id }} className={cls}>{text}</Link>;
}

/** Where a proxy can be reached from, in words. */
export function reachWords(p: ProxyDef): string {
  const r = p.reachable_from;
  const core = r?.core ?? true;
  const listed = Array.isArray(r?.edges) ? r.edges.length : 0;
  let edges = "";
  if (r?.edges === "all") edges = "every edge";
  else if (listed === 1) edges = "1 edge";
  else if (listed > 1) edges = `${listed} edges`;
  return [core ? "core" : "", edges].filter(Boolean).join(" and ") || "nowhere";
}

interface ProxyActions {
  consumers: (id: string) => ProxyUser[] | undefined;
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
    { id: "reach", header: "Reachable from", priority: "detail", cell: (p) => reachWords(p) },
    { id: "users", header: "Used by", priority: "detail", cell: (p) => {
      const users = consumers(p.id);
      if (!users) return usageUnavailable ? "Unavailable" : "Loading…";
      return users.length ? <ul>{users.map((u) => <li key={`${u.kind}:${u.id}`}><span className="text-small text-muted-foreground">{USER_WORD[u.kind]} · </span><UserLink u={u} /></li>)}</ul> : "Unused";
    }},
    { id: "actions", header: "Actions", headerHidden: true, priority: "action", align: "right", cell: (p) => <div className="flex justify-end gap-2">
      <Button variant="outline" size="sm" onClick={() => edit(p)}>Edit</Button>
      <Confirm title={'Delete ' + p.name + '?'} description="This removes the shared proxy from Picket." confirmLabel="Delete proxy" destructive onConfirm={() => remove(p.id)}>
        <Button variant="outline" size="sm" title={consumers(p.id)?.length ? "Choose another route for what uses it before deleting this proxy." : undefined} disabled={deleting || consumers(p.id)?.length !== 0}>Delete</Button>
      </Confirm>
    </div> },
  ];
}

export function ProxiesPage() {
  const proxies = useEntities("proxies");
  const feeds = useEntities("feed-providers");
  const groups = useEntities("upstream-groups");
  const lookups = useEntities("lookup-providers");
  const remove = useDeleteEntity("proxies");
  const [editor, setEditor] = React.useState<ProxyDef | "new" | null>(null);
  const columns = proxyColumns({
    consumers: (id) => {
      if (!feeds.data || !groups.data || !lookups.data) return undefined;
      return [
        ...feeds.data.filter((p) => p.proxy === id).map((p): ProxyUser => ({ kind: "feed_provider", id: p.id ?? "", name: p.name ?? "" })),
        ...groups.data.filter((g) => g.proxy === id).map((g): ProxyUser => ({ kind: "upstream_group", id: g.id ?? "", name: g.name ?? "" })),
        // A `dns` provider's queries follow its servers' group: a `proxy` it kept from an
        // earlier release routes nothing, and doesn't hold the proxy (#66).
        ...lookups.data.filter((l) => l.module !== "dns" && l.proxy === id).map((l): ProxyUser => ({ kind: "lookup_provider", id: l.id ?? "", name: l.name ?? "" })),
      ];
    },
    usageUnavailable: feeds.isError || groups.isError || lookups.isError,
    edit: setEditor,
    remove: remove.mutate,
    deleting: remove.isPending,
  });
  return (
    <>
      <PageHeader title="Proxies" description="Shared proxies for feed downloads and SQS requests, upstream groups and lookup providers." actions={<Button onClick={() => setEditor("new")}><PlusIcon /> New proxy</Button>} />
      {remove.error && <ErrorState error={remove.error} />}
      {feeds.error && <ErrorState error={feeds.error} onRetry={() => void feeds.refetch()} />}
      {groups.error && <ErrorState error={groups.error} onRetry={() => void groups.refetch()} />}
      {lookups.error && <ErrorState error={lookups.error} onRetry={() => void lookups.refetch()} />}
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
