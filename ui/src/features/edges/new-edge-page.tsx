import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { Empty, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { useEdgeMutation, useIdentity, usePendingEdges } from "@/api/queries";
import type { EdgeView, PendingEdge } from "@/api/types";
import { PLATFORM, label } from "@/lib/terms";
import { Choice } from "@/features/network/choice";
import { CopyValue } from "@/features/network/copy";
import { KEY_RE } from "./facts";
import type { NewEdgeSearch } from "./search";

type Platform = NonNullable<EdgeView["platform"]>;

const PLATFORMS: { value: Platform; label: string; help: string }[] = [
  { value: "unifi", label: label(PLATFORM, "unifi"), help: "A UniFi gateway (UCG-Fiber). Adds the UniFi options: the check of the gateway's port-53 redirect." },
  { value: "debian", label: label(PLATFORM, "debian"), help: "A Debian server or virtual machine on the network." },
];

const CRUMB = { label: "Edges", to: "/edges" } as const;

/** Core's own fingerprint: what the edge shows during setup, so the person there can compare it too. */
function CoreIdentity() {
  const identity = useIdentity();
  return (
    <Panel title="Core's identity" description="picket-edge setup shows core's fingerprint on the edge. It must be this one: if it differs, the edge is not talking to this core.">
      {identity.data ? <CopyValue value={identity.data.fingerprint} label="Copy core's fingerprint" /> : <p className="text-body text-muted-foreground">{identity.error ? "Core's fingerprint could not be read." : "Reading core's fingerprint…"}</p>}
    </Panel>
  );
}

interface ByKey {
  name: string;
  key: string;
  platform: Platform;
}

/** Adds an edge from the key its machine printed: the key is typed in, so it is already the one meant. */
function AddByKey() {
  const navigate = useNavigate();
  const guard = usePageDraftGuard();
  const add = useEdgeMutation((v: ByKey) => unwrap(client.POST("/api/ui/v1/edges", { body: { name: v.name.trim(), key: v.key.trim(), platform: v.platform } })));
  const form = useFormState<ByKey>({
    initial: { name: "", key: "", platform: "unifi" },
    validate: (v) => {
      const out: Record<string, string> = {};
      if (v.name.trim() === "") out.name = "Give the edge a name.";
      if (v.key.trim() === "") out.key = "Paste the fingerprint that picket-edge key prints on the edge.";
      else if (!KEY_RE.test(v.key.trim())) out.key = "Not a key fingerprint: SHA256: followed by 43 letters, digits, + or /.";
      return out;
    },
    save: async (v) => {
      const made = (await add.mutateAsync(v)) as { id?: string };
      guard.allowNext();
      if (made.id) void navigate({ to: "/edges/$edgeId", params: { edgeId: made.id } });
      else void navigate({ to: "/edges" });
    },
  });
  const v = form.values;
  return (
    <FormShell form={form} label="New edge" labels={{ name: "Name", key: "Key fingerprint", platform: "Platform" }} saveLabel="Add edge" savingLabel="Adding…" guard={guard}>
      <FormSection title="The edge">
        <Field label="Name" required help="How the edge is shown, for example the gateway's name." {...form.field("name")}>
          {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
        </Field>
        <Field
          label="Key fingerprint"
          required
          help={
            <>
              Run <Mono>picket-edge key</Mono> on the edge and paste what it prints. Core accepts only the machine that holds this key as this edge.
            </>
          }
          {...form.field("key")}
        >
          {(control) => <Input {...control} value={v.key} onChange={(e) => form.set("key", e.target.value)} autoComplete="off" spellCheck={false} placeholder="SHA256:…" className="max-w-xl font-mono" />}
        </Field>
        <Choice legend="Platform" options={PLATFORMS} value={v.platform} onChange={(p) => form.set("platform", p)} field={form.field("platform")} />
      </FormSection>
      <ImpactNote
        lines={[
          "The machine that holds this key can connect as this edge and gets the configuration: every profile, the client list and the lists.",
          "It answers no queries until a listener is assigned to it.",
        ]}
      />
    </FormShell>
  );
}

interface Approval {
  name: string;
  platform: Platform;
  compared: boolean;
}

/**
 * Approves a key that tried to connect. Only the key itself is known: the name and the address
 * came from whoever holds the key, so they are shown as claims and never fill the form by
 * themselves, and the form asks for the comparison that makes the key trustworthy.
 */
function Approve({ pending }: { pending: PendingEdge }) {
  const navigate = useNavigate();
  const guard = usePageDraftGuard();
  const approve = useEdgeMutation((v: Approval) =>
    unwrap(client.POST("/api/ui/v1/edges/pending/{fp}/approve", { params: { path: { fp: pending.key_path } }, body: { name: v.name.trim(), platform: v.platform } })),
  );
  const form = useFormState<Approval>({
    initial: { name: "", platform: "unifi", compared: false },
    validate: (v) => {
      const out: Record<string, string> = {};
      if (v.name.trim() === "") out.name = "Give the edge a name.";
      if (!v.compared) out.compared = "Compare the fingerprint with the edge first, then tick this.";
      return out;
    },
    save: async (v) => {
      const made = (await approve.mutateAsync(v)) as { id?: string };
      guard.allowNext();
      if (made.id) void navigate({ to: "/edges/$edgeId", params: { edgeId: made.id } });
      else void navigate({ to: "/edges" });
    },
  });
  const v = form.values;
  const compared = form.field("compared");
  return (
    <>
      <Panel title="The key that is waiting" description="Compare it, character by character, with what picket-edge key prints on the machine you installed. Approve it only when they are the same.">
        <Facts
          items={[
            ["Key fingerprint", <CopyValue value={pending.key} label="Copy the key fingerprint" />],
            [
              "Name it claims",
              pending.claimed_name ? (
                <span>
                  <SafeText>{pending.claimed_name}</SafeText> <span className="text-small text-muted-foreground">(not verified: whoever holds the key chose it)</span>
                </span>
              ) : (
                "None"
              ),
            ],
            [
              "Connected from",
              pending.addr ? (
                <span>
                  <SafeText mono>{pending.addr}</SafeText> <span className="text-small text-muted-foreground">(not verified: an address proves nothing about who connected)</span>
                </span>
              ) : (
                "Not known"
              ),
            ],
            ["First tried", <TimeAgo value={pending.first_seen} />],
            ["Last tried", <TimeAgo value={pending.last_seen} />],
          ]}
        />
      </Panel>
      <FormShell form={form} label="Approve the key" labels={{ name: "Name", platform: "Platform", compared: "Fingerprint compared" }} saveLabel="Approve and add the edge" savingLabel="Approving…" guard={guard}>
        <FormSection title="The edge it becomes">
          <Field
            label="Name"
            required
            help="How the edge is shown. Your choice: the name the key claims is not used unless you take it."
            after={
              pending.claimed_name ? (
                <Button type="button" variant="outline" size="sm" className="justify-self-start" onClick={() => form.set("name", pending.claimed_name ?? "")}>
                  Use the claimed name
                </Button>
              ) : undefined
            }
            {...form.field("name")}
          >
            {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
          </Field>
          <Choice legend="Platform" options={PLATFORMS} value={v.platform} onChange={(p) => form.set("platform", p)} field={form.field("platform")} />
          <div className="grid gap-1.5">
            <div className="flex items-start gap-2.5">
              <Checkbox id={compared.id} checked={v.compared} onCheckedChange={(c) => form.set("compared", c === true)} aria-invalid={compared.error ? true : undefined} aria-describedby={compared.error ? `${compared.id}-error` : undefined} className="mt-0.5" />
              <label htmlFor={compared.id} className="text-body">
                I compared the fingerprint above with <Mono>picket-edge key</Mono> on the edge, and they are the same.
              </label>
            </div>
            {compared.error && (
              <p id={`${compared.id}-error`} role="alert" className="text-small text-critical-foreground">
                {compared.error}
              </p>
            )}
          </div>
        </FormSection>
        <ImpactNote
          lines={[
            "Whoever holds this key can connect as this edge and gets the configuration: every profile, the client list and the lists.",
            "It answers no queries until a listener is assigned to it.",
          ]}
        />
      </FormShell>
    </>
  );
}

/**
 * `/new/edge`: add an edge by the key its machine printed, or, with `?pending=`, approve a key
 * that is waiting. A waiting key is approved only while it is in the list core serves now.
 */
export function NewEdgePage() {
  const search: NewEdgeSearch = useSearch({ strict: false });
  const pending = usePendingEdges();
  if (search.pending) {
    return (
      <div className="space-y-4">
        <PageHeader
          title="Approve a waiting key"
          crumbs={[{ ...CRUMB }, { label: "Waiting for approval", to: "/edges", search: { tab: "waiting" } }, { label: "Approve" }]}
          description="A machine running picket-edge tried to connect with this key. Approving it makes that machine an edge."
        />
        <QueryView query={pending} what="The keys waiting for approval" rows={5}>
          {(list) => {
            const found = list.find((p) => p.key_path === search.pending);
            if (!found) {
              return (
                <Empty
                  title="This key is not waiting any more."
                  action={
                    <Button asChild variant="outline" size="sm">
                      <Link to="/edges" search={{ tab: "waiting" }}>
                        See the keys that are waiting
                      </Link>
                    </Button>
                  }
                >
                  It was approved or forgotten, or it has not tried to connect since. Nothing can be approved from this link.
                </Empty>
              );
            }
            return <Approve key={found.key_path} pending={found} />;
          }}
        </QueryView>
        <CoreIdentity />
      </div>
    );
  }
  return (
    <div className="space-y-4">
      <PageHeader
        title="New edge"
        crumbs={[{ ...CRUMB }, { label: "New edge" }]}
        description="A network edge is a machine running picket-edge: the gateway of a network, or a server on it. It is known to core by its key."
      />
      <AddByKey />
      <CoreIdentity />
      {(pending.data?.length ?? 0) > 0 && (
        <p className="text-body text-muted-foreground">
          {pending.data?.length === 1 ? "A key that tried to connect is" : `${pending.data?.length} keys that tried to connect are`} waiting.{" "}
          <Link to="/edges" search={{ tab: "waiting" }} className="underline underline-offset-2">
            Review the waiting keys
          </Link>
        </p>
      )}
    </div>
  );
}
