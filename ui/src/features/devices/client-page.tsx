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
import { endFollow, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { CLIENTS_FOLLOW, useSeenDevices } from "./devices-page";
import { PRIVATE_MAC_TEXT, deviceLabel, isHyperVMac, isPrivateMac, newClientOf, normalizeMac } from "./mac";
import { deviceMac, evaluateClientDraft, evaluateEntryChange, inRange, parseIp, type DraftNamedDevice, type SelectionOutcome } from "./protection";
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

/** The seen devices a draft entry would match by its valid MACs and source ranges alone. */
export function devicesNamedBy(draft: Pick<ClientDef, "macs" | "source_ips">, devices: SeenDevice[]): SeenDevice[] {
  const macs = new Set((draft.macs ?? []).map((m) => normalizeMac(m)).filter(Boolean));
  return devices.filter((d) => {
    const own = deviceMac(d);
    if (own !== null && macs.has(own)) return true;
    const addrs = d.addresses.length > 0 ? d.addresses : parseIp(d.key) ? [d.key] : [];
    return (draft.source_ips ?? []).some((r) => addrs.some((a) => inRange(a, r)));
  });
}

function formatDeviceList(devices: SeenDevice[], limit: number): string {
  const shown = devices.slice(0, limit).map(deviceLabel).join(", ");
  return devices.length > limit ? `${shown} and ${devices.length - limit} more` : shown;
}

function outcomeKey(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `client:${o.profileId ?? ""}:${o.profileClient.entry.name ?? ""}`;
  if (o.source === "default" && o.profileId) return `default:${o.profileId}`;
  return "none";
}

function describeOutcome(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `profile ${o.profileId} (from ${o.profileClient.entry.name})`;
  if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
  return "no profile (queries refused)";
}

function summarizeOutcomes(items: DraftNamedDevice[]): string {
  const groups = new Map<string, { outcome: SelectionOutcome; devices: SeenDevice[] }>();
  for (const item of items) {
    const k = outcomeKey(item.outcome);
    const existing = groups.get(k);
    if (existing) existing.devices.push(item.device);
    else groups.set(k, { outcome: item.outcome, devices: [item.device] });
  }
  return [...groups.values()]
    .map(({ outcome, devices }) => `${formatDeviceList(devices, 4)} ${devices.length === 1 ? "gets" : "get"} ${describeOutcome(outcome)}`)
    .join("; ");
}

/** Who the entry reaches and what changes for them, with the form's current values (DESIGN §6.9). */
function Impact({ draft, saved }: { draft: ClientValues; saved: ClientDef | undefined }) {
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  if (!devices.data || !clients.data) return <ImpactNote title="Who this entry reaches" lines={[]} unknown="Which seen devices this entry names is not known yet." />;
  const def = settings.data?.settings.default_profile ?? null;
  const draftName = draft.name.trim();
  const clientBody: ClientDef = {
    ...(saved ?? {}),
    name: draftName,
    macs: draft.macs.map((m) => normalizeMac(m) ?? m),
    source_ips: draft.source_ips,
    profile: draft.profile,
    tags: draft.tags,
  };
  const impact = evaluateClientDraft(clientBody, saved, clients.data, devices.data.items, def, {
    profiles: profiles.data,
    networks: networks.data,
  });
  const profileChanged = saved !== undefined && (saved.profile ?? null) !== (draft.profile ?? null);
  const beforeLabel = (() => {
    if (!profileChanged) return "";
    if (saved.profile) return ` Before this change: ${saved.profile}.`;
    const beforeLabels = new Set(
      impact.named
        .map((x) => x.before)
        .filter((b): b is SelectionOutcome => b !== null)
        .map((b) =>
          b.source === "client" && b.profileClient
            ? `${b.profileId} (from ${b.profileClient.entry.name})`
            : b.source === "default" && b.profileId
              ? `the default (${b.profileId})`
              : "no profile",
        ),
    );
    if (beforeLabels.size === 1) return ` Before this change: ${[...beforeLabels][0]}.`;
    return ` Before this change: ${def ? `the default (${def})` : "no profile"}.`;
  })();

  const namingLine =
    draft.macs.length === 0 && draft.source_ips.length === 0
      ? "It lists no MAC address and no source range, so it names no device."
      : impact.validMatchers === 0
        ? "None of its MAC addresses or source ranges is complete and valid yet, so it names no device."
        : impact.named.length > 0
          ? `It names ${impact.named.length} seen ${impact.named.length === 1 ? "device" : "devices"}: ${formatDeviceList(
              impact.named.map((x) => x.device),
              6,
            )}.`
          : impact.profileOnly.length > 0
            ? "It names no device seen in the retained query log."
            : "It names no device seen in the retained query log. It still applies to a device that matches later.";

  const profileOnlyLine =
    impact.profileOnly.length > 0 &&
    `It ${impact.named.length > 0 ? "also " : ""}gives profile ${draft.profile} to ${impact.profileOnly.length} seen ${impact.profileOnly.length === 1 ? "device" : "devices"} named by another entry with no usable profile: ${formatDeviceList(
      impact.profileOnly.map((x) => x.device),
      6,
    )}.`;

  const shadowedLine = (() => {
    if (impact.shadowed.length === 0) return false;
    const n = impact.shadowed.length;
    const be = n === 1 ? "device is" : "devices are";
    const list = formatDeviceList(
      impact.shadowed.map((x) => x.device),
      4,
    );
    const reasons = new Set(impact.shadowed.map((x) => x.reason));
    if (reasons.size === 1) {
      const only = [...reasons][0];
      if (only === "mac") return `${n} matching ${be} matched by another entry's MAC address, which takes precedence: ${list}.`;
      if (only === "more_specific_range") return `${n} matching ${be} matched by another entry's more specific source range, which takes precedence: ${list}.`;
      return `${n} matching ${be} already matched earlier in the list, which wins: ${list}.`;
    }
    return `${n} matching ${be} matched by a higher-precedence entry, which wins: ${list}.`;
  })();

  const profileLine = (() => {
    if (draft.profile) {
      const fellThrough = impact.named.filter((x) => x.outcome.profileClient?.index !== impact.draftIndex);
      if (fellThrough.length === 0) return `Their queries get the profile ${draft.profile}.${beforeLabel}`;
      if (fellThrough.length === impact.named.length) {
        const only = fellThrough.length === 1 ? fellThrough[0] : undefined;
        return `Profile ${draft.profile} does not apply to ${only ? deviceLabel(only.device) : "those devices"}, so ${only ? "it falls" : "they fall"} through: ${summarizeOutcomes(fellThrough)}.${beforeLabel}`;
      }
      return `Their queries get the profile ${draft.profile} where admitted; ${fellThrough.length} fall through: ${summarizeOutcomes(fellThrough)}.${beforeLabel}`;
    }
    const fallsToClientOrRefused = impact.named.some((x) => x.outcome.source === "client" || (def !== null && x.outcome.source === "none"));
    if (fallsToClientOrRefused) {
      return `It assigns no profile, so their queries fall through: ${summarizeOutcomes(impact.named)}.${beforeLabel}`;
    }
    return `${def ? `It assigns no profile, so they get the default profile (${def}).` : "It assigns no profile and no default profile is set, so their queries are refused."}${beforeLabel}`;
  })();

  const reachedDevices = [...impact.named.map((x) => x.device), ...impact.profileOnly.map((x) => x.device)];
  const previewDevice =
    reachedDevices[0]?.key ??
    draft.macs.map((m) => normalizeMac(m)).find((m): m is string => m !== null) ??
    draft.source_ips.find((ip) => !ip.includes("/") && parseIp(ip) !== null);

  return (
    <ImpactNote
      title="Who this entry reaches"
      lines={[namingLine, profileOnlyLine, shadowedLine, profileLine, "Edges use it once they apply the change; an offline edge follows when it reconnects."]}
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
  const networks = useEntities("networks");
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
      followConfigChange(key, saved ? "Client entry saved" : "Client entry created", edges);
      try {
        const outcome = await save.mutateAsync(saved ? { id: saved.name ?? "", body, base: overwrite ? undefined : base } : { body });
        followEffects(key, (outcome as { effects?: Parameters<typeof followEffects>[1] }).effects);
      } catch (e) {
        endFollow(key);
        throw e;
      }
      // The navigation a save makes is not a draft being dropped.
      guard.allowNext();
      onSaved(body.name ?? "");
    },
  });
  const v = form.values;
  const deleteChanges =
    saved && devices.data && clients.data
      ? evaluateEntryChange(saved, null, clients.data, devices.data.items, defaultProfile, {
          profiles: profiles.data,
          networks: networks.data,
        })
      : null;
  const consumers: Consumers =
    deleteChanges === null
      ? devices.error || clients.error
        ? { state: "unknown", why: "the seen devices could not be read" }
        : { state: "loading" }
      : {
          state: "known",
          items: deleteChanges.map(({ device: d, before, after }) => {
            const supplied = before.profileClient?.entry.name === saved?.name;
            let effect: string;
            if (supplied) {
              if (after.source === "client" && after.profileClient) {
                effect =
                  after.profileId === before.profileId
                    ? `gets profile ${after.profileId} from ${after.profileClient.entry.name} instead`
                    : `goes from profile ${before.profileId} to profile ${after.profileId} (from ${after.profileClient.entry.name})`;
              } else if (after.source === "default" && after.profileId) {
                effect = `goes from profile ${before.profileId} to the default profile (${after.profileId})`;
              } else {
                effect = `loses profile ${before.profileId}: its queries will be refused`;
              }
            } else {
              effect = after.naming ? `is named by ${after.naming.entry.name} instead` : "is no longer named";
            }
            return {
              kind: "Device",
              label: deviceLabel(d),
              to: "/devices/$deviceKey" as const,
              params: { deviceKey: d.key },
              effect,
            };
          }),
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
            followConfigChange(CLIENTS_FOLLOW, `Client entry ${saved.name} deleted`, edges);
            void removal.run({ doing: "Deleting the client entry…", done: "Client entry deleted", failed: "The client entry was not deleted" }, () => remove.mutateAsync(saved.name ?? "")).then((ok) => {
              if (ok === undefined) {
                endFollow(CLIENTS_FOLLOW);
                return;
              }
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
