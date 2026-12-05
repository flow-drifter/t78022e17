import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormSection, When } from "@/components/patterns/form";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { SettingField } from "@/components/patterns/setting-field";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Input } from "@/components/ui/input";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity } from "@/api/queries";
import type { UpstreamDef } from "@/api/types";
import { UPSTREAM_PROTOCOL, label, options } from "@/lib/terms";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { isIpAddress, isUnspecified, joinBind, parsePort } from "@/features/network/addresses";
import { Choice } from "@/features/network/choice";
import { IdField, idProblem, useNameAndId } from "@/features/network/id-field";
import { consumersFrom, groupUsers, isPlainUpstream, upstreamUsers } from "@/features/network/references";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { PUBLIC_ROOTS } from "@/features/trust-stores/certificates";
import { TrustStorePicker } from "@/features/trust-stores/trust-store-picker";

/** The key an upstream's change is followed under (features/rollout/follow.ts). */
export const upstreamFollowKey = (id: string) => `upstream:${id}`;
/** A change to the upstream objects as a whole (a delete) is followed under this. */
export const UPSTREAMS_FOLLOW = "upstreams:list";

type Protocol = NonNullable<UpstreamDef["protocol"]>;

/** What the form edits. The port is the text typed, so a half-typed one is still a draft. */
interface UpstreamValues {
  id: string;
  name: string;
  protocol: Protocol;
  ip: string;
  port: string;
  tls_host: string;
  path: string;
  operator: string;
  trust_store: string;
}

const LABELS: Record<string, string> = {
  id: "Id",
  name: "Name",
  protocol: "Protocol",
  ip: "IP address",
  port: "Port",
  tls_host: "TLS name",
  path: "DNS-over-HTTPS path",
  operator: "Operator",
  trust_store: "Trust store",
};

/** The port a protocol is usually served on. */
const DEFAULT_PORT: Record<Protocol, string> = { dot: "853", doh: "443", udp: "53", tcp: "53" };

const valuesOf = (u: UpstreamDef | undefined): UpstreamValues => ({
  id: u?.id ?? "",
  name: u?.name ?? "",
  protocol: u?.protocol ?? "dot",
  ip: u ? (u.ip ?? "") : "",
  port: String(u?.port ?? 853),
  tls_host: u?.tls_host ?? "",
  path: u?.path ?? "",
  operator: u?.operator ?? "",
  trust_store: u?.trust_store ?? "",
});

function validate(v: UpstreamValues, isNew: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the upstream a name: groups list it by this.";
  if (isNew) {
    const id = idProblem(v.id);
    if (id) out.id = id;
  }
  if (!isIpAddress(v.ip.trim())) out.ip = "Write the resolver's IP address, such as 1.1.1.1 or 2606:4700:4700::1111. An upstream is never looked up by name.";
  else if (isUnspecified(v.ip.trim())) out.ip = "0.0.0.0 and :: are not a resolver's address.";
  if (parsePort(v.port) === null) out.port = "A port is a whole number from 1 to 65535.";
  if (!isPlainUpstream(v) && v.tls_host.trim() === "") out.tls_host = "DNS over TLS and DNS over HTTPS need the name on the upstream's certificate.";
  if (v.protocol === "doh" && v.path.trim() !== "" && !v.path.trim().startsWith("/")) out.path = "The path starts with /, such as /dns-query.";
  if (v.operator.trim() === "") out.operator = "Say who runs this resolver, such as cloudflare, quad9 or lan.";
  else if (!/^[A-Za-z0-9._-]{1,64}$/.test(v.operator.trim())) out.operator = "1 to 64 letters, digits, dots, underscores and hyphens.";
  return out;
}

function bodyOf(v: UpstreamValues, saved: UpstreamDef | undefined): UpstreamDef {
  const encrypted = !isPlainUpstream(v);
  return {
    ...(saved ?? {}),
    id: saved?.id ?? v.id,
    name: v.name.trim(),
    protocol: v.protocol,
    ip: v.ip.trim(),
    port: parsePort(v.port) ?? 0,
    // A value that does not apply to the protocol is not sent: core refuses a path on anything but DoH.
    tls_host: encrypted ? v.tls_host.trim() || null : null,
    path: v.protocol === "doh" ? v.path.trim() || null : null,
    operator: v.operator.trim() || null,
    // A trust store's id; only DoT and DoH check a certificate (core refuses one on udp or tcp).
    trust_store: encrypted && v.trust_store !== "" ? v.trust_store : null,
  };
}

/** Which groups and, through them, which profiles a change to this upstream reaches. */
function Impact({ draft, saved }: { draft: UpstreamValues; saved: UpstreamDef | undefined }) {
  const groups = useEntities("upstream-groups");
  const profiles = useEntities("profiles");
  const zones = useEntities("forward-zones");
  if (!groups.data || !profiles.data || !zones.data) return <ImpactNote title="What uses this upstream" lines={[]} unknown="Which groups and profiles use this upstream is not known yet." />;
  const mine = saved ? groups.data.filter((g) => (g.upstreams ?? []).includes(saved.id ?? "")) : [];
  const users = new Set(mine.flatMap((g) => groupUsers(g.id ?? "", profiles.data, zones.data).map((c) => `${c.kind.toLowerCase()} ${c.label}`)));
  return (
    <ImpactNote
      title="What uses this upstream"
      lines={[
        mine.length === 0
          ? saved
            ? "No upstream group lists it, so no query is sent to it. Add it to a group to use it."
            : "A new upstream answers nothing until an upstream group lists it."
          : `${mine.length === 1 ? "The group" : `${mine.length} groups:`} ${mine.map((g) => g.name || g.id).join(", ")} ${mine.length === 1 ? "sends" : "send"} queries to it${
              users.size > 0 ? `, for ${[...users].slice(0, 6).join(", ")}${users.size > 6 ? ` and ${users.size - 6} more` : ""}` : ", but no profile or forward zone uses those groups"
            }.`,
        isPlainUpstream(draft) && "Queries to it are not encrypted, so core accepts it only on a private or loopback address.",
        mine.length > 0 && "Edges use the change once they apply it; an offline edge follows when it reconnects. Answers cached from its groups are fetched again.",
      ]}
    />
  );
}

function UpstreamForm({ saved, onSaved, onDeleted }: { saved?: UpstreamDef; onSaved: (id: string) => void; onDeleted?: () => void }) {
  const groups = useEntities("upstream-groups");
  const edges = useEdgeStatuses();
  const save = useSaveEntity("upstreams");
  const remove = useDeleteEntity("upstreams");
  const guard = usePageDraftGuard();
  const start = React.useMemo(() => valuesOf(saved), [saved]);
  const form = useFormState<UpstreamValues, UpstreamDef | undefined>({
    initial: start,
    source: saved,
    validate: (v) => validate(v, !saved),
    save: async (v, { overwrite, base }) => {
      const body = bodyOf(v, saved);
      const key = upstreamFollowKey(body.id ?? "");
      followConfigChange(key, saved ? "Upstream saved" : "Upstream created", edges);
      try {
        const outcome = await save.mutateAsync(saved ? { id: saved.id ?? "", body, base: overwrite ? undefined : base } : { body });
        followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects);
      } catch (e) {
        endFollow(key);
        throw e;
      }
      guard.allowNext();
      onSaved(body.id ?? "");
    },
  });
  const v = form.values;
  const names = useNameAndId(form.set);
  const encrypted = !isPlainUpstream(v);
  const del = useDelete({
    what: "upstream",
    name: saved?.name || saved?.id || "",
    consumers: consumersFrom([groups], () => upstreamUsers(saved?.id ?? "", groups.data ?? [])),
    effect: "No query is sent to it any more.",
    none: "No upstream group lists it, so nothing changes for any device.",
    run: () => {
      followConfigChange(UPSTREAMS_FOLLOW, `Upstream ${saved?.name || saved?.id} deleted`, edges);
      return remove.mutateAsync(saved?.id ?? "").catch((e: unknown) => {
        endFollow(UPSTREAMS_FOLLOW);
        throw e;
      });
    },
    onDeleted: () => {
      guard.allowNext();
      onDeleted?.();
    },
  });
  return (
    <>
      <FormShell form={form} label={saved ? "Edit upstream" : "New upstream"} labels={LABELS} saveLabel={saved ? "Save upstream" : "Create upstream"} guard={guard} actions={saved && del.button}>
        <FormSection title="Basics">
          <Field label="Name" required help="How the upstream is listed in its groups." {...form.field("name")}>
            {(control) => <Input {...control} value={v.name} onChange={(e) => (saved ? form.set("name", e.target.value) : names.setName(e.target.value))} autoComplete="off" className="max-w-md" />}
          </Field>
          {!saved && <IdField value={v.id} onChange={names.setId} field={form.field("id")} />}
          <Choice
            legend="Protocol"
            help="How edges reach this resolver. A group holds either encrypted or plain upstreams, never both."
            options={options(UPSTREAM_PROTOCOL).map((o) => ({ value: o.value as Protocol, label: o.label, help: o.help }))}
            value={v.protocol}
            onChange={(p) => {
              // The port follows the protocol while it is still the one the previous protocol suggested.
              if (v.port === DEFAULT_PORT[v.protocol]) form.set("port", DEFAULT_PORT[p]);
              form.set("protocol", p);
            }}
            field={form.field("protocol")}
          />
          <div className="grid max-w-xl gap-4 sm:grid-cols-[minmax(0,1fr)_8rem]">
            <Field
              label="IP address"
              required
              help={
                encrypted
                  ? "The resolver's address. An upstream is reached by address and never looked up by name, so resolving never depends on itself."
                  : "The resolver's address on your own network: core accepts a plain upstream only on a private or loopback address."
              }
              {...form.field("ip")}
            >
              {(control) => <Input {...control} value={v.ip} onChange={(e) => form.set("ip", e.target.value)} autoComplete="off" spellCheck={false} placeholder={encrypted ? "1.1.1.1" : "192.168.1.2"} className="font-mono" />}
            </Field>
            <Field label="Port" required {...form.field("port")}>
              {(control) => <Input {...control} value={v.port} onChange={(e) => form.set("port", e.target.value)} inputMode="numeric" autoComplete="off" className="max-w-32 font-mono" />}
            </Field>
          </div>
          <When applies={encrypted}>
            <Field label="TLS name" required help="The name on the upstream's certificate, such as one.one.one.one. The edge refuses the upstream when its certificate does not carry this name." {...form.field("tls_host")}>
              {(control) => <Input {...control} value={v.tls_host} onChange={(e) => form.set("tls_host", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-md font-mono" />}
            </Field>
          </When>
          <When applies={v.protocol === "doh"}>
            <SettingField
              label="DNS-over-HTTPS path"
              help="The path the resolver serves queries on."
              provenance={v.path.trim() === "" ? { source: "default" } : { source: "override", inherited: "/dns-query" }}
              onReset={() => form.set("path", "")}
              {...form.field("path")}
            >
              {(control) => <Input {...control} value={v.path} onChange={(e) => form.set("path", e.target.value)} placeholder="/dns-query" autoComplete="off" spellCheck={false} className="max-w-md font-mono" />}
            </SettingField>
          </When>
          <Field
            label="Operator"
            required
            help="Who runs this resolver, in one word: cloudflare, quad9, lan. Core uses it to keep the cross-check independent: it refuses a cross-check upstream run by the same operator as an upstream that forwards queries."
            {...form.field("operator")}
          >
            {(control) => <Input {...control} value={v.operator} onChange={(e) => form.set("operator", e.target.value)} autoComplete="off" spellCheck={false} className="max-w-md" />}
          </Field>
        </FormSection>
        <When applies={encrypted}>
          <FormSection title="Advanced" advanced description="Which certificate authorities the edge accepts for this upstream." notes={v.trust_store !== "" ? [{ label: "Trust store", value: "set here" }] : []} errors={form.field("trust_store").error ? 1 : 0}>
            <SettingField
              label="Trust store"
              help="The certificate authorities that vouch for this resolver's certificate. Choose a trust store only for a resolver whose certificate comes from your own authority: its certificates are then the only ones trusted."
              provenance={v.trust_store === "" ? { source: "default" } : { source: "override", inherited: PUBLIC_ROOTS }}
              onReset={() => form.set("trust_store", "")}
              effective={v.trust_store === "" ? `${PUBLIC_ROOTS} are trusted.` : undefined}
              {...form.field("trust_store")}
            >
              {(control) => (
                <TrustStorePicker
                  {...control}
                  value={v.trust_store || null}
                  onChange={(id) => form.set("trust_store", id ?? "")}
                  purpose="The certificate authorities whose certificates the edges accept for this resolver, in place of the public ones."
                />
              )}
            </SettingField>
          </FormSection>
        </When>
        <Impact draft={v} saved={saved} />
      </FormShell>
      {del.dialogs}
    </>
  );
}

const CRUMB = { label: "Upstreams", to: "/upstreams" } as const;

export function NewUpstreamPage() {
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader title="New upstream" crumbs={[CRUMB, { label: "New upstream" }]} description="An upstream is one resolver the edges ask, reached by IP address. It answers nothing until an upstream group lists it." />
      <UpstreamForm onSaved={(id) => void navigate({ to: "/upstreams/$upstreamId", params: { upstreamId: id } })} />
    </div>
  );
}

export function UpstreamPage() {
  const { upstreamId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const upstream = useEntity("upstreams", upstreamId);
  const groups = useEntities("upstream-groups");
  const u = upstream.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Upstream <SafeText>{u?.name || upstreamId}</SafeText>
          </span>
        }
        crumbs={[CRUMB, { label: <SafeText>{u?.name || upstreamId}</SafeText> }]}
        badges={
          u && (
            <PairBadges label="This upstream">
              <PairBadge k="Protocol">{label(UPSTREAM_PROTOCOL, u.protocol)}</PairBadge>
              <PairBadge k="Address" mono>
                {joinBind(u.ip ?? "", u.port ?? 0)}
              </PairBadge>
              {u.operator && <PairBadge k="Operator">{u.operator}</PairBadge>}
              <PairBadge k="Id" mono>
                {u.id ?? upstreamId}
              </PairBadge>
            </PairBadges>
          )
        }
        description="One resolver the edges ask, reached by IP address. Queries go to it through the upstream groups that list it."
      />
      <ConfigRollout followKey={upstreamFollowKey(upstreamId)} title="This upstream's way to the edges" />
      <Panel title="Upstream groups that list it">
        <UsedBy
          label="Upstream groups that list it"
          consumers={consumersFrom([groups], () => upstreamUsers(upstreamId, groups.data ?? []))}
          none={
            <>
              No upstream group lists it, so no query is sent to it. Add it to a group on{" "}
              <Link to="/upstreams" className="underline underline-offset-2">
                Upstreams
              </Link>
              .
            </>
          }
        />
      </Panel>
      <QueryView query={upstream} what="The upstream" rows={6}>
        {(saved) => <UpstreamForm key={saved.id} saved={saved} onSaved={() => undefined} onDeleted={() => void navigate({ to: "/upstreams" })} />}
      </QueryView>
    </div>
  );
}
