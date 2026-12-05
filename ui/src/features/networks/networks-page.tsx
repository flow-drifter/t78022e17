// Networks (decision record 0220, "Networks"): every network with its entries in brief and what
// uses it, the built-in ones marked. A network is opened on its own page.
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { useEdges, useEntities, useSettings } from "@/api/queries";
import type { NetworkDef } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import type { Consumer } from "@/components/patterns/impact";
import { Empty, PageHeader } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { entrySummary, networkUsers, orderNetworks } from "./model";

/** How many users a row names before "and N more". */
const SHOWN = 4;

function Users({ users }: { users: Consumer[] | null }) {
  if (users === null) return <span className="text-small text-muted-foreground">Not known yet</span>;
  if (users.length === 0) return <StatusText tone="neutral">Not used</StatusText>;
  return (
    <span>
      {users.slice(0, SHOWN).map((u, i) => (
        <span key={`${u.kind}:${u.label}`}>
          {i > 0 && ", "}
          <Link to={u.to} params={u.params as never} search={u.search as never} className="hover:underline">
            {u.kind === "Setting" ? <SafeText>{u.label.toLowerCase()}</SafeText> : <><span className="text-muted-foreground">{u.kind.toLowerCase()} </span><SafeText>{u.label}</SafeText></>}
          </Link>
        </span>
      ))}
      {users.length > SHOWN && <span className="text-small text-muted-foreground"> and {users.length - SHOWN} more</span>}
    </span>
  );
}

/** The networks table's columns; `usersOf` says what uses a network, or null while that is not known. */
function networkColumns(usersOf: (n: NetworkDef) => ReturnType<typeof networkUsers> | null): Column<NetworkDef>[] {
  return [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      sort: (a, b) => a.name.localeCompare(b.name),
      cell: (n) => (
        <span className="flex flex-wrap items-center gap-2">
          <Link to="/networks/$networkId" params={{ networkId: n.id }} className="font-medium hover:underline">
            <SafeText>{n.name}</SafeText>
          </Link>
          {n.system && <Badge variant="secondary">Built in</Badge>}
        </span>
      ),
    },
    { id: "count", header: "Entries", priority: "status", align: "right", sort: (a, b) => a.entries.length - b.entries.length, cell: (n) => <span className="tabular-nums">{n.entries.length}</span> },
    { id: "preview", header: "Addresses", priority: "detail", cell: (n) => <Mono className="text-small">{entrySummary(n.entries)}</Mono> },
    { id: "users", header: "Used by", priority: "detail", from: "md", cell: (n) => <Users users={usersOf(n)} /> },
  ];
}

export function NetworksPage() {
  const networks = useEntities("networks");
  const profiles = useEntities("profiles");
  const edges = useEdges();
  const settings = useSettings();
  // Never "Not used" while a part of what could use it is unread.
  const usersOf = (n: NetworkDef) => (profiles.data && edges.data && settings.data ? networkUsers(n.id, profiles.data, edges.data, settings.data.settings) : null);
  const columns = networkColumns(usersOf);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Networks"
        description="Named sets of address ranges and MAC addresses. Profiles' admitted sources, edges' firewalls and Settings' allow lists refer to them by name, so a change here reaches all of them."
        actions={
          <Button asChild>
            <Link to="/new/network">
              <PlusIcon /> New network
            </Link>
          </Button>
        }
      />
      <QueryView query={networks} what="The networks" rows={5}>
        {(all) => (
          <CollectionTable
            label="Networks"
            rows={orderNetworks(all)}
            columns={columns}
            rowKey={(n) => n.id}
            rowLabel={(n) => n.name}
            empty={<Empty title="No networks">Core lists its built-in networks here.</Empty>}
          />
        )}
      </QueryView>
    </div>
  );
}
