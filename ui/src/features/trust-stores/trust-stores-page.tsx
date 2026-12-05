// Trust stores (#11, decision record 0220): named sets of certificates that upstreams, providers
// and HTTPS proxies trust beside the public certificate authorities, or in place of them (#73).
import { Link } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import type { Consumer } from "@/components/patterns/impact";
import { Empty, PageHeader } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities } from "@/api/queries";
import type { TrustStoreDef } from "@/api/types";
import { formatTime, timeOrder } from "@/lib/format";
import { PUBLIC_ROOTS, addsMozilla, earliest, effectiveRoots, expiryOf } from "./certificates";
import { useTrustStoreUsers } from "./usage";

function NewTrustStore() {
  return (
    <Button asChild>
      <Link to="/new/trust-store">
        <PlusIcon /> New trust store
      </Link>
    </Button>
  );
}

/** The first certificate to expire, with whether it has or soon will. */
function EarliestExpiry({ store }: { store: TrustStoreDef }) {
  const first = earliest(store);
  // A store of Mozilla's roots alone has no certificate of its own to expire (#73).
  if (!first && (store.pem ?? "").trim() === "" && addsMozilla(store)) return <span className="text-muted-foreground">None of its own</span>;
  if (!first) return <span className="text-muted-foreground">Not read</span>;
  const state = expiryOf(first.not_after);
  return (
    <span className="flex flex-col gap-0.5">
      <span>{formatTime(first.not_after)}</span>
      {state === "expired" && <StatusText tone="critical">Expired</StatusText>}
      {state === "soon" && <StatusText tone="attention">Within 30 days</StatusText>}
    </span>
  );
}

/** What uses a store, one link each, the first four. */
function UsedByCell({ users }: { users: Consumer[] | null }) {
  if (users === null) return <span className="text-muted-foreground">Not known</span>;
  if (users.length === 0) return <span className="text-muted-foreground">Unused</span>;
  return (
    <ul className="space-y-0.5">
      {users.slice(0, 4).map((u) => (
        <li key={`${u.kind}:${u.label}`}>
          <span className="text-small text-muted-foreground">{u.kind}</span>{" "}
          {u.to ? (
            <Link to={u.to} params={u.params as never} className="hover:underline">
              <SafeText>{u.label}</SafeText>
            </Link>
          ) : (
            <SafeText>{u.label}</SafeText>
          )}
        </li>
      ))}
      {users.length > 4 && <li className="text-small text-muted-foreground">and {users.length - 4} more</li>}
    </ul>
  );
}

/** The trust stores table's columns; `usersOf` says what uses a store. */
function trustStoreColumns(usersOf: ReturnType<typeof useTrustStoreUsers>): Column<TrustStoreDef>[] {
  return [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      sort: (a, b) => (a.name || a.id).localeCompare(b.name || b.id),
      cell: (t) => (
        <Link to="/trust-stores/$storeId" params={{ storeId: t.id }} className="font-medium hover:underline">
          <SafeText>{t.name || t.id}</SafeText>
        </Link>
      ),
    },
    { id: "certificates", header: "Trusts", priority: "detail", sort: (a, b) => (a.certificates?.length ?? 0) - (b.certificates?.length ?? 0), cell: (t) => effectiveRoots(t) },
    { id: "expiry", header: "Earliest expiry", priority: "detail", sort: (a, b) => timeOrder(earliest(a)?.not_after, earliest(b)?.not_after), cell: (t) => <EarliestExpiry store={t} /> },
    { id: "users", header: "Used by", priority: "detail", cell: (t) => <UsedByCell users={usersOf(t.id)} /> },
  ];
}

export function TrustStoresPage() {
  const stores = useEntities("trust-stores");
  const usersOf = useTrustStoreUsers();
  const columns = trustStoreColumns(usersOf);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Trust stores"
        description={`Certificate authorities you choose to trust, beside the public ones or in their place: for a resolver, feed server, lookup service or HTTPS proxy whose certificate comes from your own authority. Anything that names no trust store trusts the default, ${PUBLIC_ROOTS}.`}
        actions={<NewTrustStore />}
      />
      <QueryView query={stores} what="Trust stores" rows={4}>
        {(rows) => (
          <CollectionTable
            label="Trust stores"
            rows={rows}
            columns={columns}
            rowKey={(t) => t.id}
            rowLabel={(t) => t.name || t.id}
            empty={
              <Empty title="No trust stores yet" action={<NewTrustStore />}>
                Upstreams, providers and proxies trust the public certificate authorities until you choose a trust store for them.
              </Empty>
            }
          />
        )}
      </QueryView>
    </div>
  );
}
