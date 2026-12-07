import { QueryPreviewTrigger } from "@/features/preview/query-preview";
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Field } from "@/components/patterns/field";
import { FormShell, useFormState } from "@/components/patterns/form-shell";
import { ConfirmImpact, ImpactNote, type Consumers } from "@/components/patterns/impact";
import { AddressListInput, MacListInput, isAddressOrRange } from "@/components/patterns/inputs";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { LoadingState, QueryView } from "@/components/patterns/states";
import { TagInput } from "@/components/patterns/tag-input";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity, useSettings } from "@/api/queries";
import type { ClientDef, SeenDevice } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { endFollow, extractEffects, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { CLIENTS_FOLLOW, useSeenDevices } from "./devices-page";
import { PRIVATE_MAC_TEXT, deviceLabel, isHyperVMac, isPrivateMac, newClientOf, normalizeMac } from "./mac";
import { clientEntryFor, devicesOf, inRange } from "./protection";
import type { NewClientSearch } from "./search";

/** The key a client entry's change is followed under (features/rollout/follow.ts). */
export const clientFollowKey = (name: string) => `client:${name}`;

/** What the form edits: a client entry with every list present. */
interface ClientValues {
  name: string;
  macs: string[];
  source_ips: string[];
  profile: string | null;
  tags: string[];
}

const LABELS: Record<string, string> = { name: "Name", macs: "MAC addresses", source_ips: "Source ranges", profile: "Profile", tags: "Tags" };

const valuesOf = (c: Partial<ClientDef> | undefined): ClientValues => ({ name: c?.name ?? "", macs: c?.macs ?? [], source_ips: c?.source_ips ?? [], profile: c?.profile ?? null, tags: c?.tags ?? [] });

/** The one name core refuses for a client entry (its `reserved_id`). */
const RESERVED_CLIENT_NAME = "order";

function validate(v: ClientValues): Record<string, string> {
  const out: Record<string, string> = {};
  if (v.name.trim() === "") out.name = "Give the entry a name. Rules and the query list show devices by it.";
  // config/validate.rs RESERVED_IDS (`reserved_id`): the API keeps /clients/order for the list's order.
  else if (v.name.trim() === RESERVED_CLIENT_NAME) out.name = `An entry cannot be named ${RESERVED_CLIENT_NAME}: core keeps that name for the order of the list. Choose another.`;
  const badMacs = v.macs.filter((m) => !normalizeMac(m));
  if (badMacs.length > 0) out.macs = `Not a MAC address: ${badMacs.map(escapeControl).join(", ")}. Write it as aa:bb:cc:dd:ee:ff.`;
  const badRanges = v.source_ips.filter((r) => !isAddressOrRange(r));
  if (badRanges.length > 0) out.source_ips = `Not an address or an address range: ${badRanges.map(escapeControl).join(", ")}. Write 192.168.1.20 or 192.168.1.0/24.`;
  return out;
}

/** The seen devices a draft entry would name, by its MACs and source ranges alone. */
export function devicesNamedBy(draft: Pick<ClientDef, "macs" | "source_ips">, devices: SeenDevice[]): SeenDevice[] {
  const macs = new Set((draft.macs ?? []).map((m) => normalizeMac(m)).filter(Boolean));
  return devices.filter((d) => {
    const own = d.mac ? normalizeMac(d.mac) : normalizeMac(d.key);
    return (own !== null && macs.has(own)) || (draft.source_ips ?? []).some((r) => d.addresses.some((a) => inRange(a, r)));
  });
}

/** Who the entry reaches and what changes for them, with the form's current values (DESIGN §6.9). */
function Impact({ draft, saved }: { draft: ClientValues; saved: ClientDef | undefined }) {
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const settings = useSettings();
  if (!devices.data || !clients.data) return <ImpactNote title="Who this entry reaches" lines={[]} unknown="Which seen devices this entry names is not known yet." />;
  const named = devicesNamedBy(draft, devices.data.items);
  // An entry higher in the list that already names a device keeps it.
  const others = clients.data.filter((c) => c.name !== (saved?.name ?? draft.name));
  const taken = named.filter((d) => {
    const e = clientEntryFor(d, others);
    return e !== null && (saved === undefined || (e.entry.position ?? 0) < (saved.position ?? 0));
  });
  const reached = named.filter((d) => !taken.includes(d));
  const def = settings.data?.settings.default_profile ?? null;
  const profile = draft.profile ?? def;
  const profileChanged = saved !== undefined && (saved.profile ?? null) !== (draft.profile ?? null);
  const previewDevice = reached[0]?.key ?? draft.macs[0] ?? draft.source_ips.find((ip) => !ip.includes("/"));
  const draftName = draft.name.trim();
  const clientBody: ClientDef = {
    ...(saved ?? {}),
    name: draftName,
    macs: draft.macs,
    source_ips: draft.source_ips,
    profile: draft.profile,
    tags: draft.tags,
  };
  return (
    <ImpactNote
      title="Who this entry reaches"
      lines={[
        draft.macs.length === 0 && draft.source_ips.length === 0
          ? "It lists no MAC address and no source range, so it names no device."
          : reached.length === 0
            ? "It names no device seen in the retained query log. It still applies to a device that matches later."
            : `It names ${reached.length} seen ${reached.length === 1 ? "device" : "devices"}: ${reached
                .slice(0, 6)
                .map(deviceLabel)
                .join(", ")}${reached.length > 6 ? ` and ${reached.length - 6} more` : ""}.`,
        taken.length > 0 && `${taken.length} matching ${taken.length === 1 ? "device is" : "devices are"} already named by an entry higher in the list, which wins: ${taken.slice(0, 4).map(deviceLabel).join(", ")}.`,
        `${profile ? (draft.profile ? `Their queries get the profile ${draft.profile}.` : `It assigns no profile, so they get the default profile (${def}).`) : "It assigns no profile and no default profile is set, so their queries are refused."}${
          profileChanged ? ` Before this change: ${saved.profile ?? (def ? `the default (${def})` : "no profile")}.` : ""
        }`,
        "Edges use it once they apply the change; an offline edge follows when it reconnects.",
      ]}
      action={
        draftName ? (
          <QueryPreviewTrigger
            device={previewDevice}
            proposedChange={
              saved
                ? { kind: "client", op: "put", id: saved.name ?? draftName, body: clientBody }
                : { kind: "client", op: "create", body: clientBody }
            }
          />
        ) : undefined
      }
    />
  );
}

/**
 * The client entry form, on the shared form patterns (DESIGN §6.8): typed inputs for MAC
 * addresses and source ranges, the impact before saving, problems by field and in a summary, the
 * choice when the entry changed elsewhere, and a guard on unsaved changes.
 */
function ClientForm({ saved, initial, onSaved, onDeleted }: { saved?: ClientDef; initial?: Partial<ClientDef>; onSaved: (name: string) => void; onDeleted?: () => void }) {
  const profiles = useEntities("profiles");
  const clients = useEntities("clients");
  const devices = useSeenDevices();
  const settings = useSettings();
  const edges = useEdgeStatuses();
  const save = useSaveEntity("clients");
  const remove = useDeleteEntity("clients");
  const removal = useOutcome();
  const guard = usePageDraftGuard();
  const [confirming, setConfirming] = React.useState(false);
  const defaultProfile = settings.data?.settings.default_profile ?? null;
  const start = React.useMemo(() => valuesOf(saved ?? initial), [saved, initial]);
  const form = useFormState<ClientValues, ClientDef | undefined>({
    initial: start,
    source: saved,
    validate,
    save: async (v, { overwrite, base }) => {
      const body: ClientDef = { ...(saved ?? {}), ...v, name: v.name.trim(), macs: v.macs.map((m) => normalizeMac(m) ?? m) };
      const key = clientFollowKey(body.name ?? "");
      // What each edge is served now, to tell the configuration this save produces from it.
      const followId = followConfigChange(key, saved ? "Client entry saved" : "Client entry created", edges);
      try {
        const outcome = await save.mutateAsync(saved ? { id: saved.name ?? "", body, base: overwrite ? undefined : base } : { body });
        followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects, followId);
      } catch (e) {
        endFollow(key, followId);
        throw e;
      }
      // The navigation a save makes is not a draft being dropped.
      guard.allowNext();
      onSaved(body.name ?? "");
    },
  });
  const v = form.values;
  const names = saved && devices.data && clients.data ? devicesOf(saved, devices.data.items, clients.data) : null;
  const consumers: Consumers =
    names === null
      ? devices.error || clients.error
        ? { state: "unknown", why: "the seen devices could not be read" }
        : { state: "loading" }
      : {
          state: "known",
          items: names.map((d) => ({
            kind: "Device",
            label: deviceLabel(d),
            to: "/devices/$deviceKey" as const,
            params: { deviceKey: d.key },
            effect: saved?.profile ? (defaultProfile ? `goes from profile ${saved.profile} to the default profile (${defaultProfile})` : `loses profile ${saved.profile}: its queries will be refused`) : "is no longer named",
          })),
        };
  return (
    <>
      <FormShell
        form={form}
        label={saved ? "Edit client" : "New client"}
        labels={LABELS}
        saveLabel={saved ? "Save client" : "Create client"}
        guard={guard}
        actions={
          saved && (
            <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setConfirming(true)} disabled={removal.busy}>
              <Trash2Icon /> Delete client
            </Button>
          )
        }
      >
        <Field label="Name" required help="How this entry appears in the query list and on devices. Rules can match it with $client." {...form.field("name")}>
          {(control) => <Input {...control} value={v.name} onChange={(e) => form.set("name", e.target.value)} autoComplete="off" className="max-w-md" />}
        </Field>
        <Field
          label="MAC addresses"
          help="Every hardware address the device uses. A MAC address follows the device when its IP address changes; it is only visible to an edge on the same network segment."
          {...form.field("macs")}
          after={
            <>
              {v.macs.some(isPrivateMac) && <p className="text-small text-attention-foreground">{PRIVATE_MAC_TEXT}</p>}
              {v.macs.some(isHyperVMac) && <p className="text-small text-muted-foreground">00:15:5d is Hyper-V&apos;s prefix: a virtual adapter of the host or a VM.</p>}
            </>
          }
        >
          {(control) => <MacListInput {...control} value={v.macs} onChange={(x) => form.set("macs", x)} />}
        </Field>
        <Field label="Source ranges" help="Addresses or address ranges (CIDR) the queries come from. Use these when the edge cannot see the device's MAC address." {...form.field("source_ips")}>
          {(control) => <AddressListInput {...control} value={v.source_ips} onChange={(x) => form.set("source_ips", x)} />}
        </Field>
        <Field label="Profile" help="The protection these devices get. With none, the entry only names its devices and they get the default profile." {...form.field("profile")}>
          {(control) => (
            <IdSelect
              {...control}
              className="w-full max-w-md"
              value={v.profile}
              onChange={(x) => form.set("profile", x)}
              nullable
              noneLabel={defaultProfile ? `None: only names its devices (they get the default, ${defaultProfile})` : "None: only names its devices"}
              options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.name ? `${p.name} (${p.id})` : p.id }))}
            />
          )}
        </Field>
        <Field label="Tags" help="Labels for groups of clients, such as kids or iot. Rules can match them with $ctag." {...form.field("tags")}>
          {(control) => <TagInput id={control.id} aria-describedby={control["aria-describedby"]} invalid={control["aria-invalid"]} value={v.tags} onChange={(x) => form.set("tags", x)} placeholder="kids" />}
        </Field>
        <Impact draft={v} saved={saved} />
      </FormShell>
      <OutcomeNote outcome={removal.outcome} onDismiss={removal.clear} className="mt-3" />
      {saved && (
        <ConfirmImpact
          open={confirming}
          onOpenChange={setConfirming}
          title={`Delete the client entry ${saved.name}?`}
          effect="The devices it names follow the default profile once edges apply the change. Rules that match the client's name or tags stop matching them."
          consumers={consumers}
          none="No device seen in the retained query log is named by this entry."
          confirmLabel="Delete client"
          destructive
          onConfirm={() => {
            const followId = followConfigChange(CLIENTS_FOLLOW, `Client entry ${saved.name} deleted`, edges);
            void removal.run({ doing: "Deleting the client entry…", done: "Client entry deleted", failed: "The client entry was not deleted" }, () => remove.mutateAsync(saved.name ?? "")).then((ok) => {
              if (ok === undefined) {
                endFollow(CLIENTS_FOLLOW, followId);
                return;
              }
              followEffects(CLIENTS_FOLLOW, extractEffects(ok), followId);
              guard.allowNext();
              onDeleted?.();
            });
          }}
        />
      )}
    </>
  );
}

export function NewClientPage() {
  const search: NewClientSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const devices = useSeenDevices();
  const from = search.device ? devices.data?.items.find((d) => d.key === search.device) : undefined;
  // The form starts from the seen device once it is known; a device that is not found starts empty.
  const waiting = !!search.device && devices.data === undefined && !devices.error;
  const profile = search.profile;
  const initial = React.useMemo(() => (from ? { ...newClientOf(from), ...(profile ? { profile } : {}) } : profile ? { profile } : undefined), [from, profile]);
  return (
    <div className="space-y-4">
      <PageHeader
        title="New client"
        crumbs={[{ label: "Devices", to: "/devices" }, { label: "Clients", to: "/devices", search: { tab: "clients" } }, { label: "New client" }]}
        description="A client entry names one or more devices by MAC address or source range. It can give them a profile, and its name and tags can be matched by $client and $ctag rules."
      />
      {from && (
        <Explain>
          Started from the seen device <SafeText>{deviceLabel(from)}</SafeText>:{" "}
          {from.mac ? "pinned by its MAC address, which follows the device when its address changes." : "pinned by its source addresses, because the edges did not identify it by a MAC address of its own."}
        </Explain>
      )}
      {search.device && devices.data && !from && <Explain>The device {escapeControl(search.device)} is not in the retained query log any more, so the form starts empty.</Explain>}
      <Panel>{waiting ? <LoadingState rows={4} /> : <ClientForm initial={initial} onSaved={(name) => void navigate({ to: "/clients/$clientName", params: { clientName: name } })} />}</Panel>
    </div>
  );
}

export function ClientPage() {
  const { clientName = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const entry = useEntity("clients", clientName);
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Client <SafeText>{clientName}</SafeText>
          </span>
        }
        crumbs={[{ label: "Devices", to: "/devices" }, { label: "Clients", to: "/devices", search: { tab: "clients" } }, { label: <SafeText>{clientName}</SafeText> }]}
        description="Names its devices by MAC address or source range, and can give them a profile. $client rules match its name, $ctag rules its tags."
      />
      <ConfigRollout followKey={clientFollowKey(clientName)} title="This entry's way to the edges" />
      <Panel>
        <QueryView query={entry} what="The client entry" rows={5}>
          {(saved) => (
            <ClientForm
              key={saved.name}
              saved={saved}
              // A rename moves the page to the entry's new address.
              onSaved={(name) => name !== clientName && void navigate({ to: "/clients/$clientName", params: { clientName: name }, replace: true })}
              onDeleted={() => void navigate({ to: "/devices", search: { tab: "clients" } })}
            />
          )}
        </QueryView>
      </Panel>
      <p className="text-small text-muted-foreground">
        <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
          All clients and their order
        </Link>
      </p>
    </div>
  );
}
