// Secrets (#122): named credentials that providers refer to as ${secret:name}. A value can be
// set and replaced, never read back. The page shows which secrets have a value, where each comes
// from, what uses each, where each stands on each edge that needs it (#169: a new value is in
// use only once the edge reports using it), and which names are used but not stored.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { CheckIcon, CopyIcon } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useEntities, useSecrets } from "@/api/queries";
import type { ProxyDef, SecretOnEdge } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Field } from "@/components/patterns/field";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, RefetchError } from "@/components/patterns/states";
import { StatusText, type Tone } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SECRET_DELIVERY, term } from "@/lib/terms";
import { copyText } from "@/features/network/copy";
import { SECRET_NAME, secretReference } from "./secret-picker";

export { SECRET_NAME };

/** What uses a secret: a provider whose settings name it. */
export interface SecretUser {
  kind: "Feed provider" | "Lookup provider" | "Proxy";
  id: string;
  label: string;
}

/** The secret names a value refers to as `${secret:name}`, anywhere inside it (config/model.rs `collect_secret_refs`). */
export function secretRefs(value: unknown, out = new Set<string>()): Set<string> {
  if (typeof value === "string") {
    for (const m of value.matchAll(/\$\{secret:([^}]*)\}/g)) if (m[1] !== undefined) out.add(m[1]);
  } else if (Array.isArray(value)) {
    for (const v of value) secretRefs(v, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value)) secretRefs(v, out);
  }
  return out;
}

/**
 * Who uses each secret, read the way core reads it before it refuses a delete: a feed provider's
 * settings and its change notifications, and a lookup provider's settings.
 */
export function secretUsers(feedProviders: { id?: string | null; name?: string | null; config?: unknown; trigger?: unknown }[], lookupProviders: { id?: string | null; name?: string | null; config?: unknown }[], proxies: ProxyDef[] = []): Map<string, SecretUser[]> {
  const out = new Map<string, SecretUser[]>();
  const add = (name: string, u: SecretUser) => out.set(name, [...(out.get(name) ?? []), u]);
  for (const p of feedProviders) for (const n of secretRefs([p.config, p.trigger])) add(n, { kind: "Feed provider", id: p.id ?? "", label: p.name || p.id || "" });
  for (const p of lookupProviders) for (const n of secretRefs(p.config)) add(n, { kind: "Lookup provider", id: p.id ?? "", label: p.name || p.id || "" });
  for (const p of proxies) {
    const auth = p.authentication;
    if (!auth) continue;
    const refs = [auth.password_secret];
    if ("username_secret" in auth) refs.push(auth.username_secret);
    for (const n of secretRefs(refs)) add(n, { kind: "Proxy", id: p.id, label: p.name });
  }
  return out;
}

interface Row {
  name: string;
  /** Stored with a value, stored without one (after a restore), or used but no source lists it. */
  state: "set" | "empty" | "missing";
  /** The source that provides it (`local`: Picket's own store); empty when none lists it. */
  source: string;
  /** Its value is set here; a read-only source's is managed where it lives. */
  writable: boolean;
  /** Each edge whose config needs it. */
  edges: SecretOnEdge[];
  users: SecretUser[] | null;
}

/** Copies how provider settings refer to the secret, and says in words whether it worked. */
function CopyReference({ name }: { name: string }) {
  const [state, setState] = React.useState<"idle" | "copied" | "refused">("idle");
  React.useEffect(() => {
    if (state === "idle") return;
    const t = window.setTimeout(() => setState("idle"), 4_000);
    return () => window.clearTimeout(t);
  }, [state]);
  return (
    <>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={`Copy the reference to ${name}`} title={secretReference(name)} onClick={() => { void copyText(secretReference(name)).then((ok) => setState(ok ? "copied" : "refused")); }}>
        {state === "copied" ? <CheckIcon /> : <CopyIcon />}
      </Button>
      <span role="status" className="text-caption text-muted-foreground">
        {state === "copied" ? "Copied" : state === "refused" ? "The browser did not allow copying." : ""}
      </span>
    </>
  );
}

/** Where a value comes from, in words. */
function sourceLabel(source: string): string {
  return source === "local" ? "Picket" : source === "" ? "No source lists it" : source;
}

const DELIVERY_TONE: Record<string, Tone> = { applied: "ok", pending: "info", waiting_for_key: "attention", source_unavailable: "attention", no_value: "critical" };

/** Where the secret stands on each edge that needs it. */
function EdgeStates({ edges }: { edges: SecretOnEdge[] }) {
  if (edges.length === 0) return <span className="text-muted-foreground">No edge</span>;
  return (
    <ul className="space-y-0.5">
      {edges.map((e) => {
        const t = term(SECRET_DELIVERY, e.state);
        const revisions = [e.sent_revision ? `sent revision ${e.sent_revision}` : null, e.applied_revision ? `in use: revision ${e.applied_revision}` : null].filter(Boolean).join("; ");
        return (
          <li key={e.edge} className="flex flex-wrap items-center gap-x-2" title={[t.help, revisions].filter(Boolean).join(" ")}>
            <Link to="/edges/$edgeId" params={{ edgeId: e.edge }} className="underline underline-offset-2">
              <SafeText>{e.name || e.edge}</SafeText>
            </Link>
            <StatusText tone={DELIVERY_TONE[e.state] ?? "neutral"}>{t.label}</StatusText>
            {!e.online && e.state !== "applied" && <span className="text-small text-muted-foreground">offline</span>}
          </li>
        );
      })}
    </ul>
  );
}

function SecretUserLink({ user }: Readonly<{ user: SecretUser }>) {
  const label = <SafeText>{user.label}</SafeText>;
  const className = "underline underline-offset-2";
  if (user.kind === "Proxy") return <Link to="/proxies" className={className}>{label}</Link>;
  const to = user.kind === "Feed provider" ? "/feed-providers/$providerId" : "/lookup-providers/$providerId";
  return <Link to={to} params={{ providerId: user.id }} className={className}>{label}</Link>;
}

function UserLinks({ users }: { users: SecretUser[] | null }) {
  if (users === null) return <span className="text-muted-foreground">Not known</span>;
  if (users.length === 0) return <span className="text-muted-foreground">Nothing</span>;
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-0.5">
      {users.map((u) => (
        <span key={`${u.kind}:${u.id}`}>
          <span className="text-small text-muted-foreground">{u.kind} </span>
          <SecretUserLink user={u} />
        </span>
      ))}
    </span>
  );
}

export function SecretsPage() {
  const qc = useQueryClient();
  const secrets = useSecrets();
  const feedProviders = useEntities("feed-providers");
  const proxies = useEntities("proxies");
  const lookupProviders = useEntities("lookup-providers");
  const [name, setName] = React.useState("");
  const [value, setValue] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const [deleting, setDeleting] = React.useState<Row | null>(null);
  const valueInput = React.useRef<HTMLInputElement>(null);
  const { outcome, run, clear, busy } = useOutcome();
  const usersKnown = feedProviders.data !== undefined && lookupProviders.data !== undefined && proxies.data !== undefined;
  const users = usersKnown ? secretUsers(feedProviders.data, lookupProviders.data, proxies.data) : null;
  const stored = secrets.data ?? [];
  const rows: Row[] = [
    ...stored.map(
      (s): Row => ({
        name: s.name,
        // Listed by no source (it is down, or nothing provides it): stored here, it is Picket's.
        state: s.source === "" ? "missing" : s.has_value ? "set" : "empty",
        source: s.source,
        writable: s.writable || s.source === "",
        edges: s.edges,
        users: users ? (users.get(s.name) ?? []) : null,
      }),
    ),
    ...(users
      ? [...users.keys()].filter((n) => !stored.some((s) => s.name === n)).map((n): Row => ({ name: n, state: "missing", source: "", writable: true, edges: [], users: users.get(n) ?? [] }))
      : []),
  ].sort((a, b) => a.name.localeCompare(b.name));
  const replacing = stored.some((s) => s.name === name && s.has_value && s.writable);
  const elsewhere = stored.find((s) => s.name === name && !s.writable && s.source !== "");
  const problems = {
    name: !SECRET_NAME.test(name)
      ? "Use 1 to 64 lower-case letters, digits, hyphens or underscores."
      : elsewhere
        ? `${elsewhere.source} provides this secret: change its value there.`
        : null,
    value: value === "" ? "Enter the value." : null,
  };
  const edit = (n: string) => {
    setName(n);
    setValue("");
    setTried(false);
    valueInput.current?.focus();
  };
  const store = (e: React.SubmitEvent) => {
    e.preventDefault();
    setTried(true);
    if (problems.name || problems.value) return;
    const n = name;
    void run({ doing: `Storing ${n}…`, done: replacing ? `The value of ${n} was replaced` : `${n} was stored`, failed: `${n} was not stored` }, async () => {
      await unwrap(client.PUT("/api/ui/v1/secrets/{name}", { params: { path: { name: n } }, body: { value } }));
      setName("");
      setValue("");
      setTried(false);
      await Promise.all([qc.invalidateQueries({ queryKey: qk.secrets }), qc.invalidateQueries({ queryKey: qk.issues })]);
    });
  };
  const remove = (row: Row) => {
    setDeleting(null);
    void run({ doing: `Deleting ${row.name}…`, done: `${row.name} was deleted`, failed: `${row.name} was not deleted` }, async () => {
      try {
        await unwrap(client.DELETE("/api/ui/v1/secrets/{name}", { params: { path: { name: row.name } } }));
      } catch (e) {
        // Core refuses to delete a secret a provider still names.
        if (e instanceof ApiError && e.status === 409) throw new Error(`It is still used: ${errorMessage(e)}. Remove it from what uses it first.`, { cause: e });
        throw e;
      } finally {
        await qc.invalidateQueries({ queryKey: qk.secrets });
      }
    });
  };
  const columns: Column<Row>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (r) => (
        <span className="inline-flex items-center gap-1">
          <Mono>{r.name}</Mono>
          <CopyReference name={r.name} />
        </span>
      ),
      sort: (a, b) => a.name.localeCompare(b.name),
    },
    {
      id: "state",
      header: "Value",
      priority: "status",
      cell: (r) =>
        r.state === "set" ? (
          <StatusText tone="ok">Has a value</StatusText>
        ) : r.state === "empty" ? (
          <StatusText tone="attention">No value</StatusText>
        ) : (
          <StatusText tone="attention">Not stored</StatusText>
        ),
    },
    {
      id: "source",
      header: "Source",
      priority: "detail",
      from: "md",
      cell: (r) => (
        <span className={r.source === "" ? "text-muted-foreground" : undefined}>
          {sourceLabel(r.source)}
          {r.source !== "" && !r.writable && <span className="text-small text-muted-foreground"> (read-only)</span>}
        </span>
      ),
    },
    { id: "users", header: "Used by", priority: "detail", from: "md", cell: (r) => <UserLinks users={r.users} /> },
    { id: "edges", header: "On edges", priority: "detail", from: "md", cell: (r) => <EdgeStates edges={r.edges} /> },
    {
      id: "actions",
      header: "Actions",
      headerHidden: true,
      priority: "action",
      cell: (r) => {
        const used = r.users !== null && r.users.length > 0;
        if (!r.writable) return <span className="text-small text-muted-foreground">Managed in {r.source}</span>;
        return (
          <span className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="outline" size="sm" className="max-sm:h-auto max-sm:max-w-full max-sm:py-1 max-sm:whitespace-normal" onClick={() => edit(r.name)} aria-label={`${r.state === "set" ? "Replace the value of" : "Set the value of"} ${r.name}`}>
              {r.state === "set" ? "Replace value" : "Set value"}
            </Button>
            {r.state !== "missing" && r.source === "local" && (
              <Button type="button" variant="outline" size="sm" disabled={used || busy} title={used ? "Still used. Remove it from what uses it first." : undefined} onClick={() => setDeleting(r)} aria-label={`Delete ${r.name}`}>
                Delete
              </Button>
            )}
          </span>
        );
      },
    },
  ];
  return (
    <div>
      <PageHeader
        title="Secrets"
        description="A secret is a named credential, such as an API token, that a provider or proxy needs to sign in to its service. The provider's settings name it as ${secret:name}. A value can be set and replaced but never read back: it is not shown, exported or written to the history. An edge gets only the secrets its own lookup providers need, encrypted to that edge's key."
      />
      <div className="space-y-4">
        {secrets.data === undefined ? (
          secrets.error ? (
            <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} />
          ) : (
            <Skeleton className="h-32 w-full" aria-label="Loading" />
          )
        ) : (
          <>
            {secrets.error && <RefetchError error={secrets.error} onRetry={() => void secrets.refetch()} />}
            {!usersKnown && (feedProviders.error || lookupProviders.error || proxies.error) && (
              <p role="status" className="rounded-md border border-dashed px-3 py-2 text-body text-muted-foreground">
                The providers or proxies could not be read, so what uses each secret is not known, and names that are used but not stored cannot be listed.
              </p>
            )}
            <CollectionTable
              label="Secrets"
              columns={columns}
              rows={rows}
              rowKey={(r) => r.name}
              rowLabel={(r) => r.name}
              empty={<Empty title="No secrets yet">Add one below when a provider needs a token or password. Until a provider's settings name it, a secret is not used by anything.</Empty>}
            />
            {rows.some((r) => r.users !== null && r.users.length > 0 && r.state !== "missing") && <Explain>A secret that is still used cannot be deleted: core refuses it. Remove it from the provider or proxy settings first.</Explain>}
            {rows.some((r) => r.edges.length > 0) && <Explain>A new value shows as in use on an edge only once the edge reports using it. Until then the edge keeps using the value it had.</Explain>}
          </>
        )}
        <OutcomeNote outcome={outcome} onDismiss={clear} />
        <Panel
          title={replacing ? "Replace a secret's value" : "Add a secret or set its value"}
          description="Storing a value under a name that exists replaces its value. Core uses the new value at its next request; each edge that needs it gets it encrypted to its own key and uses it once it has it."
        >
          <form className="max-w-md space-y-4" noValidate onSubmit={store} aria-label="Store a secret">
            <Field label="Name" help="Lower-case letters, digits, hyphens and underscores, up to 64. Providers refer to it as ${secret:name}." error={tried ? problems.name : null} required>
              {(c) => <Input {...c} className="font-mono" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value.trim())} />}
            </Field>
            <Field label="Value" help="It cannot be read back once it is stored." error={tried ? problems.value : null} required>
              {(c) => <Input {...c} ref={valueInput} type="password" autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />}
            </Field>
            <Button type="submit" disabled={busy}>
              {replacing ? "Replace value" : "Store secret"}
            </Button>
          </form>
        </Panel>
      </div>
      <ConfirmImpact
        open={deleting !== null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete the secret ${deleting?.name ?? ""}?`}
        effect="Its value is deleted and cannot be recovered from Picket."
        consumers={deleting?.users === null ? { state: "unknown", why: "the providers or proxies could not be read" } : { state: "known", items: [] }}
        none="No provider or proxy uses it."
        confirmLabel="Delete secret"
        destructive
        onConfirm={() => deleting && remove(deleting)}
      />
    </div>
  );
}
