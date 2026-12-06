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
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useDeleteEntity, useEntities, useEntity, useSaveEntity, useSettings } from "@/api/queries";
import type { ClientDef, SeenDevice } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { CLIENTS_FOLLOW, isDeviceListPartial, useSeenDevices } from "./devices-page";
import { PRIVATE_MAC_TEXT, deviceLabel, isHyperVMac, isPrivateMac, newClientOf, normalizeMac } from "./mac";
import {
  compileClients,
  deviceEvalSlots,
  deviceKnownMacs,
  evaluateClientDraft,
  evaluateEntryChange,
  inRange,
  outcomeChanged,
  parseIp,
  type DraftLostSlot,
  type EntryDeviceChange,
  type ProfileStatus,
  type SelectionOutcome,
  type UnknownCause,
} from "./protection";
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
    if (deviceKnownMacs(d).some((m) => macs.has(m))) return true;
    const addrs = d.addresses.length > 0 ? d.addresses : parseIp(d.key) ? [d.key] : [];
    return (draft.source_ips ?? []).some((r) => addrs.some((a) => inRange(a, r)));
  });
}

function formatList(labels: string[], limit: number): string {
  const shown = labels.slice(0, limit).join(", ");
  return labels.length > limit ? `${shown} and ${labels.length - limit} more` : shown;
}

function unknownCauseText(cause: UnknownCause | undefined): string {
  if (cause === "settings") return "the default profile is not known yet";
  if (cause === "networks") return "networks are not known yet";
  if (cause === "address") return "the device's source address is not known yet";
  if (cause === "mac") return "the device's MAC address is not known yet";
  return "profiles are not known yet";
}

function outcomeKey(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `client:${o.profileId ?? ""}:${o.profileClient.entry.name ?? ""}`;
  if (o.source === "default" && o.profileId) return `default:${o.profileId}`;
  if (o.source === "unknown") return `unknown:${o.unknownCause ?? ""}:${o.unknownProfile ?? ""}`;
  return "none";
}

function describeOutcome(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `profile ${o.profileId} (from ${o.profileClient.entry.name})`;
  if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
  if (o.source === "unknown") {
    if (o.unknownCause === "mac") {
      return o.unknownProfile
        ? `an unknown profile (the device's MAC address is not known yet; could get ${o.unknownProfile})`
        : "an unknown profile (the device's MAC address is not known yet)";
    }
    return o.unknownProfile
      ? `an unknown profile (whether ${o.unknownProfile} admits it is not known yet: ${unknownCauseText(o.unknownCause)})`
      : `an unknown fallback profile (${unknownCauseText(o.unknownCause)})`;
  }
  return "no profile (queries refused)";
}

function describeDefaultFallback(status: ProfileStatus, def: string | null | undefined): string {
  if (status.kind === "unknown") {
    return def
      ? `an unknown default fallback (whether ${def} admits it is not known yet: ${unknownCauseText(status.cause)})`
      : `an unknown default fallback (${unknownCauseText(status.cause)})`;
  }
  if (status.kind === "denies_all") return `no profile (the default ${def} admits no sources)`;
  if (status.kind === "missing") return `no profile (the default ${def} does not exist)`;
  if (status.kind === "conditional") return `the default (${def}) when its admitted sources allow them (otherwise no profile)`;
  if (status.kind === "admitted_all" && def) return `the default (${def})`;
  return "no profile";
}

function describeShortBefore(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `${o.profileId} (from ${o.profileClient.entry.name})`;
  if (o.source === "default" && o.profileId) return `the default (${o.profileId})`;
  if (o.source === "unknown") return `unknown (${unknownCauseText(o.unknownCause)})`;
  return "no profile";
}

interface LabeledOutcome {
  label: string;
  outcome: SelectionOutcome;
}

function summarizeLabeledOutcomes(items: LabeledOutcome[]): string {
  const groups = new Map<string, { outcome: SelectionOutcome; labels: string[] }>();
  for (const item of items) {
    const k = outcomeKey(item.outcome);
    const existing = groups.get(k);
    if (existing) existing.labels.push(item.label);
    else groups.set(k, { outcome: item.outcome, labels: [item.label] });
  }
  return [...groups.values()]
    .map(({ outcome, labels }) => `${formatList(labels, 4)} ${labels.length === 1 ? "gets" : "get"} ${describeOutcome(outcome)}`)
    .join("; ");
}

function describeBeforeSimple(o: SelectionOutcome, ownEntryName?: string): string {
  if (o.source === "client" && o.profileClient) {
    return ownEntryName && o.profileClient.entry.name === ownEntryName
      ? `profile ${o.profileId}`
      : `profile ${o.profileId} (from ${o.profileClient.entry.name})`;
  }
  if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
  if (o.source === "unknown") return `an unknown profile (${unknownCauseText(o.unknownCause)})`;
  return "no profile";
}

function describeEffectiveTransition(before: SelectionOutcome, after: SelectionOutcome, ownEntryName?: string): string {
  if (before.source === "unknown") {
    return `protection was not known yet (${unknownCauseText(before.unknownCause)}), now gets ${describeOutcome(after)}`;
  }
  if (after.source === "unknown") {
    return `leaves ${describeBeforeSimple(before, ownEntryName)} (${describeOutcome(after)})`;
  }
  if (
    before.source === "client" &&
    after.source === "client" &&
    before.profileId === after.profileId &&
    before.profileClient?.entry.name !== after.profileClient?.entry.name
  ) {
    return `keeps profile ${after.profileId} (from ${after.profileClient?.entry.name} instead of ${before.profileClient?.entry.name})`;
  }
  if (after.source === "none") {
    return `loses ${describeBeforeSimple(before, ownEntryName)}: queries will be refused`;
  }
  return `goes from ${describeBeforeSimple(before, ownEntryName)} to ${describeOutcome(after)}`;
}

function pluralizeEffect(effect: string, count: number): string {
  if (count === 1) return effect;
  return effect.replace(/^(goes|loses|leaves|keeps|is) /, (_, v: string) =>
    v === "is" ? "are " : `${v === "goes" ? "go" : v.slice(0, -1)} `,
  );
}

function describeLostEffect(slot: DraftLostSlot, ownEntryName?: string): string {
  if (slot.leftProfile) {
    if (slot.before.source === "unknown") {
      return `leaves this entry (now gets ${describeOutcome(slot.after)})`;
    }
    if (slot.after.source === "unknown") {
      return `loses ${describeBeforeSimple(slot.before, ownEntryName)} (${describeOutcome(slot.after)})`;
    }
    if (slot.after.source === "none") {
      return `loses ${describeBeforeSimple(slot.before, ownEntryName)}: queries will be refused`;
    }
    return `goes from ${describeBeforeSimple(slot.before, ownEntryName)} to ${describeOutcome(slot.after)}`;
  }
  if (outcomeChanged(slot.before, slot.after)) {
    return describeEffectiveTransition(slot.before, slot.after, ownEntryName);
  }
  return slot.after.naming ? `is named by ${slot.after.naming.entry.name} instead` : "is no longer named by this entry";
}

function describeAddrDelete(before: SelectionOutcome, after: SelectionOutcome, savedName: string | undefined): string {
  if (outcomeChanged(before, after)) {
    if (before.source === "client" && after.source === "none" && before.profileClient?.entry.name === savedName) {
      return `loses profile ${before.profileId}: its queries will be refused`;
    }
    if (before.source === "client" && after.source === "unknown" && before.profileClient?.entry.name === savedName) {
      return `loses profile ${before.profileId} (${describeOutcome(after)})`;
    }
    if (before.source === "client" && after.source === "client" && before.profileId === after.profileId && before.profileClient?.entry.name === savedName && after.profileClient) {
      return `gets profile ${after.profileId} from ${after.profileClient.entry.name} instead`;
    }
    return describeEffectiveTransition(before, after, savedName);
  }
  if (before.source === "unknown") {
    return `effect is not known yet (${unknownCauseText(before.unknownCause)})`;
  }
  return after.naming ? `is named by ${after.naming.entry.name} instead` : "is no longer named";
}

function describeDeleteSummary(
  deleteChanges: EntryDeviceChange[] | null,
  defaultProfile: string | null | undefined,
  partial: boolean,
  loadedCount: number,
): string {
  const rulesSentence = "Rules that match the client's name or tags stop matching them.";
  const partialSuffix = partial ? ` Only the first ${loadedCount} seen devices were loaded, so more devices in the retained log may also change.` : "";
  const fallbackWord =
    defaultProfile === undefined
      ? "the default profile"
      : defaultProfile
        ? `the default profile (${defaultProfile})`
        : "no profile (queries refused)";
  if (!deleteChanges || deleteChanges.length === 0) {
    return `Once edges apply the change, any matching device falls back to another matching client entry (such as a broader source range) or ${fallbackWord}. ${rulesSentence}${partialSuffix}`;
  }
  let hasClient = false;
  let hasDefault = false;
  let hasRefused = false;
  let hasUnknown = false;
  let hasNamingOnly = false;
  for (const ch of deleteChanges) {
    for (const a of ch.addresses) {
      if (outcomeChanged(a.before, a.after)) {
        if (a.after.source === "client") hasClient = true;
        else if (a.after.source === "default") hasDefault = true;
        else if (a.after.source === "none") hasRefused = true;
        else hasUnknown = true;
      } else if (a.before.source === "unknown" || a.after.source === "unknown") {
        hasUnknown = true;
      } else {
        hasNamingOnly = true;
      }
    }
  }
  const dests: string[] = [];
  if (hasClient) dests.push("another matching client entry");
  if (hasDefault) dests.push(defaultProfile ? `the default profile (${defaultProfile})` : "the default profile");
  if (hasRefused) dests.push("no profile (queries refused)");
  if (hasUnknown) dests.push("an unknown fallback profile");
  if (dests.length === 0 && hasNamingOnly) {
    return `Affected seen devices keep their current profile once edges apply the change; only client naming changes. ${rulesSentence}${partialSuffix}`;
  }
  const joined = dests.length <= 2 ? dests.join(" or ") : `${dests.slice(0, -1).join(", ")}, or ${dests[dests.length - 1]}`;
  return `Once edges apply the change, affected devices move to ${joined}. ${rulesSentence}${partialSuffix}`;
}

/** Who the entry reaches and what changes for them, with the form's current values (DESIGN §6.9). */
function Impact({ draft, saved }: { draft: ClientValues; saved: ClientDef | undefined }) {
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  // Distinguish unread/failed settings (`undefined`) from loaded settings with no default (`null`).
  const def = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const draftName = draft.name.trim();
  const clientBody: ClientDef = React.useMemo(
    () => ({
      ...(saved ?? {}),
      name: draftName,
      macs: draft.macs.map((m) => normalizeMac(m) ?? m),
      source_ips: draft.source_ips,
      profile: draft.profile,
      tags: draft.tags,
    }),
    [saved, draftName, draft.macs, draft.source_ips, draft.profile, draft.tags],
  );
  const deviceItems = devices.data?.items;
  const beforeCompiled = React.useMemo(() => (clients.data ? compileClients(clients.data) : null), [clients.data]);
  const impact = React.useMemo(() => {
    if (!deviceItems || !clients.data) return null;
    return evaluateClientDraft(clientBody, saved, clients.data, deviceItems, def, {
      profiles: profiles.data,
      networks: networks.data,
    });
  }, [clientBody, saved, clients.data, deviceItems, def, profiles.data, networks.data]);

  const referencedByProfiles = React.useMemo(() => {
    const targetName = saved?.name ?? draftName;
    if (!targetName || !profiles.data) return [];
    return profiles.data.filter((p) => (p.admitted_sources ?? []).some((r) => "client" in r && r.client === targetName));
  }, [saved, draftName, profiles.data]);

  if (!devices.data || !clients.data || !impact) {
    return <ImpactNote title="Who this entry reaches" lines={[]} unknown="Which seen devices this entry names is not known yet." />;
  }

  const partial = isDeviceListPartial(devices.data);
  const loadedCount = devices.data.items.length;
  const atLeast = partial ? "at least " : "";

  // Track devices spanning multiple buckets or matching only a strict subset of their canonical IPs
  // so dual-stack labels disambiguate partial reach/loss deterministically.
  const bucketCount = new Map<string, number>();
  const totalSlotsByKey = new Map<string, number>();
  const recordDevice = (d: SeenDevice) => {
    bucketCount.set(d.key, (bucketCount.get(d.key) ?? 0) + 1);
    if (!totalSlotsByKey.has(d.key)) totalSlotsByKey.set(d.key, deviceEvalSlots(d, beforeCompiled ?? undefined).slots.length);
  };
  for (const x of impact.named) recordDevice(x.device);
  for (const x of impact.profileOnly) recordDevice(x.device);
  for (const x of impact.lost) recordDevice(x.device);
  for (const x of impact.indirect) recordDevice(x.device);
  for (const x of impact.shadowed) recordDevice(x.device);
  for (const x of impact.unknown) recordDevice(x.device);

  const isSplitDevice = (d: SeenDevice, slotCount: number, force = false): boolean =>
    force || (bucketCount.get(d.key) ?? 0) > 1 || ((totalSlotsByKey.get(d.key) ?? 0) > 1 && slotCount < (totalSlotsByKey.get(d.key) ?? 0));

  const labelFor = (d: SeenDevice, address: string | null, split: boolean): string =>
    address !== null && split ? `${deviceLabel(d)} (${address})` : deviceLabel(d);

  const namedSlots: LabeledOutcome[] = [];
  for (const item of impact.named) {
    const distinctOutcomes = new Set(item.addresses.map((a) => outcomeKey(a.outcome))).size;
    const split = isSplitDevice(item.device, item.addresses.length, distinctOutcomes > 1);
    if (!split) {
      const first = item.addresses[0];
      if (first) namedSlots.push({ label: deviceLabel(item.device), outcome: first.outcome });
    } else {
      for (const a of item.addresses) {
        namedSlots.push({ label: labelFor(item.device, a.address, true), outcome: a.outcome });
      }
    }
  }

  const profileChanged = saved !== undefined && (saved.profile ?? null) !== (draft.profile ?? null);
  const beforeLabel = (() => {
    if (!profileChanged) return "";
    // Derive previous assignment from actual before-edit effective outcomes of affected slots,
    // rather than blindly repeating `saved.profile` or collapsing heterogeneous dual-stack outcomes.
    const beforeSource = [...impact.named, ...impact.profileOnly, ...impact.unknown];
    const beforeEntries: { label: string; text: string }[] = [];
    for (const item of beforeSource) {
      const valid = item.addresses.filter((a): a is typeof a & { before: SelectionOutcome } => a.before !== null);
      if (valid.length === 0) continue;
      const texts = valid.map((a) => ({ address: a.address, text: describeShortBefore(a.before) }));
      const distinct = new Set(texts.map((t) => t.text)).size;
      const split = isSplitDevice(item.device, valid.length, distinct > 1);
      if (!split && texts[0]) {
        beforeEntries.push({ label: deviceLabel(item.device), text: texts[0].text });
      } else {
        for (const t of texts) beforeEntries.push({ label: labelFor(item.device, t.address, true), text: t.text });
      }
    }
    if (beforeEntries.length > 0) {
      const distinctTexts = new Set(beforeEntries.map((e) => e.text));
      if (distinctTexts.size === 1) return ` Before this change: ${[...distinctTexts][0]}.`;
      const grouped = new Map<string, string[]>();
      for (const e of beforeEntries) {
        const list = grouped.get(e.text);
        if (list) list.push(e.label);
        else grouped.set(e.text, [e.label]);
      }
      const summary = [...grouped.entries()].map(([text, labels]) => `${formatList(labels, 4)} had ${text}`).join("; ");
      return ` Before this change: ${summary}.`;
    }
    if (saved.profile) {
      if (impact.savedOwnedMatchers === 0) return " Before this change: shadowed earlier in the list.";
      if (impact.savedProfileStatus.kind === "denies_all") return ` Before this change: ${saved.profile} (admits no sources; fell through).`;
      if (impact.savedProfileStatus.kind === "missing") return ` Before this change: ${saved.profile} (does not exist; fell through).`;
      if (impact.savedProfileStatus.kind === "unknown") return ` Before this change: ${saved.profile} (admission not known yet).`;
      if (impact.savedReachability.profile === "unreachable") {
        return !impact.savedReachability.canName
          ? " Before this change: covered by more specific source ranges."
          : ` Before this change: ${saved.profile} (did not admit any reachable address or MAC; fell through).`;
      }
      if (impact.savedReachability.profile === "unknown") {
        return ` Before this change: ${saved.profile} (reachability not known yet).`;
      }
      return ` Before this change: ${saved.profile}.`;
    }
    if (impact.savedOwnedMatchers > 0 && !impact.savedReachability.canName) {
      return " Before this change: covered by more specific source ranges.";
    }
    const prevDefault = describeDefaultFallback(impact.savedDefaultProfileStatus, def);
    if (impact.savedPossibleRangeFallthrough.clients.length > 0) {
      const fallthroughNames = formatList(impact.savedPossibleRangeFallthrough.clients, 3);
      const unknownSuffix = impact.savedPossibleRangeFallthrough.hasUnknown ? " (whose admission is not known yet)" : "";
      return ` Before this change: fell through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or ${prevDefault}.`;
    }
    return ` Before this change: ${prevDefault}.`;
  })();

  const namedDisplayLabels = impact.named.flatMap((x) => {
    const split = isSplitDevice(x.device, x.addresses.length);
    return split ? x.addresses.map((a) => labelFor(x.device, a.address, true)) : [deviceLabel(x.device)];
  });

  const hasPossibleMacNaming = impact.unknown.some((x) => x.addresses.some((a) => a.namingUncertainByMac === true));
  const coveredForNaming = !impact.permanentlyShadowed && impact.validMatchers > 0 && !impact.reachability.canName;

  const namingLine =
    draft.macs.length === 0 && draft.source_ips.length === 0
      ? "It lists no MAC address and no source range, so it names no device."
      : impact.validMatchers === 0
        ? "None of its MAC addresses or source ranges is complete and valid yet, so it names no device."
        : impact.permanentlyShadowed
          ? "Every MAC address and source range on this entry is already owned earlier in the list, so it cannot name devices directly unless the list order or earlier entries change."
          : coveredForNaming
            ? impact.reachability.profile === "reachable"
              ? "More specific source ranges already cover every address on this entry, so it cannot name devices directly; it can still supply its profile by fallthrough."
              : impact.reachability.profile === "unknown"
                ? "More specific source ranges already cover every address on this entry, so it cannot name devices directly; whether it can supply its profile by fallthrough is not known yet."
                : "More specific source ranges already cover every address on this entry, so it cannot name devices directly unless those entries change."
            : impact.named.length > 0
              ? `It names ${atLeast}${impact.named.length} seen ${impact.named.length === 1 ? "device" : "devices"}: ${formatList(namedDisplayLabels, 6)}.`
              : hasPossibleMacNaming
                ? partial
                  ? impact.profileOnly.length > 0
                    ? `Whether it names any of the first ${loadedCount} seen devices loaded depends on unknown MAC addresses (more exist in the retained query log).`
                    : `Whether it names any of the first ${loadedCount} seen devices loaded depends on unknown MAC addresses (more exist in the retained query log). It still applies to any other matching device.`
                  : impact.profileOnly.length > 0
                    ? "Whether it names any seen device depends on unknown MAC addresses."
                    : "Whether it names any seen device depends on unknown MAC addresses. It still applies to any other matching device."
                : partial
                  ? impact.profileOnly.length > 0
                    ? `It names none of the first ${loadedCount} seen devices loaded (more exist in the retained query log).`
                    : `It names none of the first ${loadedCount} seen devices loaded (more exist in the retained query log). It still applies to any other matching device.`
                  : impact.profileOnly.length > 0
                    ? "It names no device seen in the retained query log."
                    : "It names no device seen in the retained query log. It still applies to a device that matches later.";

  let knownProfileOnlyDevices = 0;
  const knownProfileOnlyLabels: string[] = [];
  const unknownProfileOnly: LabeledOutcome[] = [];
  for (const item of impact.profileOnly) {
    const knownAddrs = item.addresses.filter((a) => a.outcome.source === "client");
    const unkAddrs = item.addresses.filter((a) => a.outcome.source === "unknown");
    const split = isSplitDevice(item.device, item.addresses.length, knownAddrs.length > 0 && unkAddrs.length > 0);
    if (knownAddrs.length > 0) {
      knownProfileOnlyDevices += 1;
      if (split) for (const a of knownAddrs) knownProfileOnlyLabels.push(labelFor(item.device, a.address, true));
      else knownProfileOnlyLabels.push(deviceLabel(item.device));
    }
    for (const a of unkAddrs) {
      unknownProfileOnly.push({ label: labelFor(item.device, a.address, split), outcome: a.outcome });
    }
  }

  const profileOnlyLine =
    knownProfileOnlyDevices > 0 &&
    `It ${impact.named.length > 0 ? "also " : ""}gives profile ${draft.profile} to ${atLeast}${knownProfileOnlyDevices} seen ${knownProfileOnlyDevices === 1 ? "device" : "devices"} named by another entry with no usable profile: ${formatList(knownProfileOnlyLabels, 6)}.`;

  const unknownProfileOnlyLine =
    unknownProfileOnly.length > 0 &&
    `Whether profile ${draft.profile} applies by fallthrough is not known yet: ${summarizeLabeledOutcomes(unknownProfileOnly)}.`;

  const lostLine = (() => {
    if (impact.lost.length === 0) return false;
    const groups = new Map<string, { effect: string; labels: string[] }>();
    for (const item of impact.lost) {
      const effects = item.addresses.map((a) => ({ a, effect: describeLostEffect(a, saved?.name) }));
      const distinct = new Set(effects.map((e) => e.effect)).size;
      const split = isSplitDevice(item.device, item.addresses.length, distinct > 1);
      if (!split && effects[0]) {
        const eff = effects[0].effect;
        const g = groups.get(eff);
        if (g) g.labels.push(deviceLabel(item.device));
        else groups.set(eff, { effect: eff, labels: [deviceLabel(item.device)] });
      } else {
        for (const { a, effect } of effects) {
          const lbl = labelFor(item.device, a.address, true);
          const g = groups.get(effect);
          if (g) g.labels.push(lbl);
          else groups.set(effect, { effect, labels: [lbl] });
        }
      }
    }
    const summary = [...groups.values()]
      .map(({ effect, labels }) => `${formatList(labels, 4)} ${pluralizeEffect(effect, labels.length)}`)
      .join("; ");
    const n = impact.lost.length;
    return `${partial ? "At least " : ""}${n} seen ${n === 1 ? "device leaves" : "devices leave"} this entry: ${summary}.`;
  })();

  const indirectLine = (() => {
    if (impact.indirect.length === 0) return false;
    const groups = new Map<string, { effect: string; labels: string[] }>();
    for (const item of impact.indirect) {
      const effects = item.addresses.map((a) => ({ a, effect: describeEffectiveTransition(a.before, a.after) }));
      const distinct = new Set(effects.map((e) => e.effect)).size;
      const split = isSplitDevice(item.device, item.addresses.length, distinct > 1);
      if (!split && effects[0]) {
        const eff = effects[0].effect;
        const g = groups.get(eff);
        if (g) g.labels.push(deviceLabel(item.device));
        else groups.set(eff, { effect: eff, labels: [deviceLabel(item.device)] });
      } else {
        for (const { a, effect } of effects) {
          const lbl = labelFor(item.device, a.address, true);
          const g = groups.get(effect);
          if (g) g.labels.push(lbl);
          else groups.set(effect, { effect, labels: [lbl] });
        }
      }
    }
    const summary = [...groups.values()]
      .map(({ effect, labels }) => `${formatList(labels, 4)} ${pluralizeEffect(effect, labels.length)}`)
      .join("; ");
    const n = impact.indirect.length;
    return `${partial ? "At least " : ""}${n} other seen ${n === 1 ? "device changes" : "devices change"} protection through profile admission: ${summary}.`;
  })();

  const shadowedLine = (() => {
    if (impact.shadowed.length === 0) return false;
    const allSlots = impact.shadowed.flatMap((x) => {
      const distinctReasons = new Set(x.addresses.map((a) => a.reason)).size;
      const distinctOutcomes = new Set(x.addresses.map((a) => outcomeKey(a.outcome))).size;
      const split = isSplitDevice(x.device, x.addresses.length, distinctReasons > 1 || distinctOutcomes > 1);
      return split
        ? x.addresses.map((a) => ({ label: labelFor(x.device, a.address, true), reason: a.reason, outcome: a.outcome }))
        : x.addresses[0]
          ? [{ label: deviceLabel(x.device), reason: x.addresses[0].reason, outcome: x.addresses[0].outcome }]
          : [];
    });
    const n = impact.shadowed.length;
    const be = n === 1 ? "device is" : "devices are";
    const list = formatList(
      allSlots.map((s) => s.label),
      4,
    );
    const reasons = new Set(allSlots.map((s) => s.reason));
    const head =
      reasons.size === 1
        ? (() => {
            const only = [...reasons][0];
            if (only === "mac") return `${partial ? "At least " : ""}${n} matching ${be} matched by another entry's MAC address, which takes precedence: ${list}.`;
            if (only === "more_specific_range") return `${partial ? "At least " : ""}${n} matching ${be} matched by another entry's more specific source range, which takes precedence: ${list}.`;
            return `${partial ? "At least " : ""}${n} matching ${be} already matched earlier in the list, which wins: ${list}.`;
          })()
        : `${partial ? "At least " : ""}${n} matching ${be} matched by a higher-precedence entry, which wins: ${list}.`;
    const outcomes = summarizeLabeledOutcomes(allSlots.map((s) => ({ label: s.label, outcome: s.outcome })));
    return outcomes ? `${head} Shadowed effective protection: ${outcomes}.` : head;
  })();

  const unknownLine = (() => {
    if (impact.unknown.length === 0) return false;
    const describeUnknownEntry = (
      outcome: SelectionOutcome,
      namingUncertainByMac?: boolean,
      alwaysProfiledByDraft?: boolean,
    ): { key: string; text: string } => {
      if (namingUncertainByMac && outcome.source !== "unknown") {
        if (alwaysProfiledByDraft && outcome.profileId) {
          return {
            key: `mac-naming-draft:${outcome.profileId}`,
            text: `profile ${outcome.profileId} from this entry either way (whether this entry names it depends on the device's MAC address, which is not known yet)`,
          };
        }
        if (outcome.profileId) {
          return {
            key: `mac-naming-same:${outcome.profileId}`,
            text: `profile ${outcome.profileId} either way (whether this entry names it depends on the device's MAC address, which is not known yet)`,
          };
        }
        return {
          key: "mac-naming-none",
          text: "no profile (queries refused) either way (whether this entry names it depends on the device's MAC address, which is not known yet)",
        };
      }
      return { key: outcomeKey(outcome), text: describeOutcome(outcome) };
    };

    const allGuaranteedByDraft = impact.unknown.every((x) =>
      x.addresses.every((a) => a.namingUncertainByMac === true && a.alwaysProfiledByDraft === true && a.outcome.source !== "unknown"),
    );
    const groups = new Map<string, { text: string; labels: string[] }>();
    for (const x of impact.unknown) {
      const slotEntries = x.addresses.map((a) => ({
        address: a.address,
        ...describeUnknownEntry(a.outcome, a.namingUncertainByMac, a.alwaysProfiledByDraft),
      }));
      const distinct = new Set(slotEntries.map((e) => e.key)).size;
      const split = isSplitDevice(x.device, x.addresses.length, distinct > 1);
      if (!split && slotEntries[0]) {
        const first = slotEntries[0];
        const g = groups.get(first.key);
        if (g) g.labels.push(deviceLabel(x.device));
        else groups.set(first.key, { text: first.text, labels: [deviceLabel(x.device)] });
      } else {
        for (const e of slotEntries) {
          const lbl = labelFor(x.device, e.address, true);
          const g = groups.get(e.key);
          if (g) g.labels.push(lbl);
          else groups.set(e.key, { text: e.text, labels: [lbl] });
        }
      }
    }
    const summary = [...groups.values()]
      .map(({ text, labels }) => `${formatList(labels, 4)} ${labels.length === 1 ? "gets" : "get"} ${text}`)
      .join("; ");
    const verb = allGuaranteedByDraft ? "names" : "reaches";
    return `Whether this entry ${verb} ${atLeast}${impact.unknown.length} matching ${impact.unknown.length === 1 ? "device" : "devices"} is not known yet: ${summary}.`;
  })();

  const profileLine = (() => {
    if (impact.permanentlyShadowed) {
      if (referencedByProfiles.length > 0) {
        const refNames = formatList(
          referencedByProfiles.map((p) => p.name || p.id || ""),
          4,
        );
        const refVerb = referencedByProfiles.length === 1 ? "references" : "reference";
        return draft.profile
          ? `Because earlier entries own all of its MACs and source ranges, its own profile assignment does not take effect directly; its MACs and source ranges still affect profile admission because ${refNames} ${refVerb} this client in admitted sources.`
          : `Because earlier entries own all of its MACs and source ranges, it cannot name devices directly, but its MACs and source ranges still affect profile admission because ${refNames} ${refVerb} this client in admitted sources.`;
      }
      if (profiles.data === undefined) {
        return draft.profile
          ? "Because earlier entries own all of its MACs and source ranges, its own profile assignment does not take effect directly; whether any profile references this client in admitted sources is not known yet."
          : "Because earlier entries own all of its MACs and source ranges, it cannot name devices directly; whether any profile references this client in admitted sources is not known yet.";
      }
      return draft.profile
        ? "Because earlier entries own all of its MACs and source ranges, its own profile assignment does not take effect directly, and no profile currently references this client in admitted sources."
        : "Because earlier entries own all of its MACs and source ranges, it cannot name devices directly, and no profile currently references this client in admitted sources (it can still affect profile admission if a profile references it later).";
    }
    if (draft.profile) {
      if (namedSlots.length === 0) {
        if (impact.draftProfileStatus.kind === "denies_all") {
          return `Profile ${draft.profile} admits no sources, so queries fall through instead of using it.${beforeLabel}`;
        }
        if (impact.draftProfileStatus.kind === "missing") {
          return `Profile ${draft.profile} does not exist, so queries fall through instead of using it.${beforeLabel}`;
        }
        if (impact.reachability.profile === "unreachable") {
          if (coveredForNaming) {
            if (referencedByProfiles.length > 0) {
              const refNames = formatList(
                referencedByProfiles.map((p) => p.name || p.id || ""),
                4,
              );
              const refVerb = referencedByProfiles.length === 1 ? "references" : "reference";
              return `More specific entries already handle every address it covers, so profile ${draft.profile} cannot take effect through this entry; its source ranges still affect profile admission because ${refNames} ${refVerb} this client in admitted sources.${beforeLabel}`;
            }
            return `More specific entries already handle every address it covers, so profile ${draft.profile} cannot take effect through this entry unless those entries change.${beforeLabel}`;
          }
          return `Profile ${draft.profile} does not admit any reachable address or MAC on this entry, so queries fall through instead of using it.${beforeLabel}`;
        }
        if (impact.draftProfileStatus.kind === "unknown") {
          return `Whether profile ${draft.profile} applies is not known yet (${unknownCauseText(impact.draftProfileStatus.cause)}).${beforeLabel}`;
        }
        if (impact.reachability.profile === "unknown") {
          return coveredForNaming
            ? `Whether profile ${draft.profile} can take effect by fallthrough is not known yet (${unknownCauseText(impact.reachability.profileUnknownCause ?? "networks")}).${beforeLabel}`
            : `Whether profile ${draft.profile} applies is not known yet (${unknownCauseText(impact.reachability.profileUnknownCause ?? "networks")}).${beforeLabel}`;
        }
        if (coveredForNaming) {
          return impact.draftProfileStatus.kind === "conditional"
            ? `Queries that fall through narrower entries get the profile ${draft.profile} when its admitted sources allow them; otherwise they fall through further.${beforeLabel}`
            : `Queries that fall through narrower entries get the profile ${draft.profile}.${beforeLabel}`;
        }
        if (impact.draftProfileStatus.kind === "conditional") {
          return `Devices this entry reaches get the profile ${draft.profile} when its admitted sources allow them; otherwise queries fall through.${beforeLabel}`;
        }
        if (impact.shadowed.length > 0) {
          return `Other devices this entry reaches get the profile ${draft.profile}.${beforeLabel}`;
        }
        if (impact.unknown.some((device) => device.addresses.some((a) => a.outcome.source === "unknown"))) {
          return `Devices this entry reaches get the profile ${draft.profile}.${beforeLabel}`;
        }
        return `Their queries get the profile ${draft.profile}.${beforeLabel}`;
      }
      const unknownNamed = namedSlots.filter((x) => x.outcome.source === "unknown" && x.outcome.unknownClientIndex === impact.draftIndex);
      const appliedNamed = namedSlots.filter((x) => x.outcome.profileClient?.index === impact.draftIndex);
      const fellThrough = namedSlots.filter(
        (x) => x.outcome.profileClient?.index !== impact.draftIndex && !(x.outcome.source === "unknown" && x.outcome.unknownClientIndex === impact.draftIndex),
      );
      if (unknownNamed.length === 0 && fellThrough.length === 0) {
        return `Their queries get the profile ${draft.profile}.${beforeLabel}`;
      }
      if (appliedNamed.length === 0 && fellThrough.length === 0 && unknownNamed.length > 0) {
        return `Whether profile ${draft.profile} applies is not known yet: ${summarizeLabeledOutcomes(unknownNamed)}.${beforeLabel}`;
      }
      if (appliedNamed.length === 0 && unknownNamed.length === 0) {
        const only = fellThrough.length === 1 ? fellThrough[0] : undefined;
        return `Profile ${draft.profile} does not apply to ${only ? only.label : "those devices"}, so ${only ? "it falls" : "they fall"} through: ${summarizeLabeledOutcomes(fellThrough)}.${beforeLabel}`;
      }
      return `Effective protection for named devices: ${summarizeLabeledOutcomes(namedSlots)}.${beforeLabel}`;
    }
    if (namedSlots.length === 0) {
      if (coveredForNaming) {
        if (referencedByProfiles.length > 0) {
          const refNames = formatList(
            referencedByProfiles.map((p) => p.name || p.id || ""),
            4,
          );
          const refVerb = referencedByProfiles.length === 1 ? "references" : "reference";
          return `It assigns no profile and cannot name devices directly, but its source ranges still affect profile admission because ${refNames} ${refVerb} this client in admitted sources.${beforeLabel}`;
        }
        return `It assigns no profile and cannot name devices directly while more specific source ranges cover all of its addresses.${beforeLabel}`;
      }
      const rangeFallthrough = impact.possibleRangeFallthrough;
      if (rangeFallthrough.clients.length > 0) {
        const fallthroughNames = formatList(rangeFallthrough.clients, 4);
        const unknownSuffix = rangeFallthrough.hasUnknown ? " (whose admission is not known yet)" : "";
        if (impact.defaultProfileStatus.kind === "unknown") {
          return `It assigns no profile; matching queries may fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix}, and default fallback protection is not known yet (${unknownCauseText(impact.defaultProfileStatus.cause)}).${beforeLabel}`;
        }
        if (impact.defaultProfileStatus.kind === "denies_all") {
          return `It assigns no profile; matching queries fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or, if none applies, are refused because the default profile (${def}) admits no sources.${beforeLabel}`;
        }
        if (impact.defaultProfileStatus.kind === "missing") {
          return `It assigns no profile; matching queries fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or, if none applies, are refused because the default profile (${def}) does not exist.${beforeLabel}`;
        }
        if (impact.defaultProfileStatus.kind === "conditional") {
          return `It assigns no profile; matching queries fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or the default profile (${def}) when its admitted sources allow them (otherwise refused).${beforeLabel}`;
        }
        if (def === null) {
          return `It assigns no profile; matching queries fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or, if none applies, are refused because no default profile is set.${beforeLabel}`;
        }
        return `It assigns no profile; matching queries fall through to another matching source range (such as ${fallthroughNames})${unknownSuffix} or the default profile (${def}).${beforeLabel}`;
      }
      if (impact.defaultProfileStatus.kind === "unknown") {
        return `It assigns no profile; fallback protection is not known yet (${unknownCauseText(impact.defaultProfileStatus.cause)}).${beforeLabel}`;
      }
      if (impact.defaultProfileStatus.kind === "denies_all") {
        return `It assigns no profile; the default profile (${def}) admits no sources, so queries are refused unless a source range matches.${beforeLabel}`;
      }
      if (impact.defaultProfileStatus.kind === "missing") {
        return `It assigns no profile; the default profile (${def}) does not exist, so queries are refused unless a source range matches.${beforeLabel}`;
      }
      if (impact.defaultProfileStatus.kind === "conditional") {
        return `It assigns no profile; devices it reaches fall through to any matching source range or the default profile (${def}) when its admitted sources allow them (otherwise refused).${beforeLabel}`;
      }
      if (impact.shadowed.length > 0) {
        return `It assigns no profile; other devices it reaches fall through to any matching source range or ${def ? `the default profile (${def})` : "no profile (queries refused)"}.${beforeLabel}`;
      }
      return `${def ? `It assigns no profile, so they get the default profile (${def}).` : "It assigns no profile and no default profile is set, so their queries are refused."}${beforeLabel}`;
    }
    const allDefault = def !== undefined && def !== null && namedSlots.every((x) => x.outcome.source === "default");
    if (allDefault) {
      return `It assigns no profile, so they get the default profile (${def}).${beforeLabel}`;
    }
    const allRefusedNoDefault = def === null && namedSlots.every((x) => x.outcome.source === "none");
    if (allRefusedNoDefault) {
      return `It assigns no profile and no default profile is set, so their queries are refused.${beforeLabel}`;
    }
    const hasUnknown = namedSlots.some((x) => x.outcome.source === "unknown");
    const hasClientFallback = namedSlots.some((x) => x.outcome.source === "client");
    if (hasUnknown && !hasClientFallback) {
      return `It assigns no profile; fallback protection is not known yet: ${summarizeLabeledOutcomes(namedSlots)}.${beforeLabel}`;
    }
    return `It assigns no profile, so their queries fall through: ${summarizeLabeledOutcomes(namedSlots)}.${beforeLabel}`;
  })();

  const reachedDevices = [...impact.named.map((x) => x.device), ...impact.profileOnly.map((x) => x.device)];
  const previewDevice =
    reachedDevices[0]?.key ??
    draft.macs.map((m) => normalizeMac(m)).find((m): m is string => m !== null) ??
    draft.source_ips.find((ip) => !ip.includes("/") && parseIp(ip) !== null);

  return (
    <ImpactNote
      title="Who this entry reaches"
      lines={[
        namingLine,
        profileOnlyLine,
        unknownProfileOnlyLine,
        lostLine,
        indirectLine,
        shadowedLine,
        unknownLine,
        profileLine,
        partial && `Only the first ${loadedCount} seen devices were loaded from core (more exist in the retained query log), so counts are at least and other seen devices may also match or change.`,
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
  const defaultProfile = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const start = React.useMemo(() => valuesOf(saved ?? initial), [saved, initial]);
  const form = useFormState<ClientValues, ClientDef | undefined>({
    initial: start,
    source: saved,
    validate,
    save: async (v, { overwrite, base }) => {
      const body: ClientDef = { ...(saved ?? {}), ...v, name: saved?.name ?? v.name.trim(), macs: v.macs.map((m) => normalizeMac(m) ?? m) };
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
  const partialDevices = isDeviceListPartial(devices.data);
  const loadedDevicesCount = devices.data?.items.length ?? 0;
  const referencingProfiles = React.useMemo(
    () =>
      saved?.name && profiles.data
        ? profiles.data.filter((p) => (p.admitted_sources ?? []).some((r) => "client" in r && r.client === saved.name))
        : [],
    [saved, profiles.data],
  );
  // Defer delete-impact evaluation until the confirmation dialog is actually opened.
  const deletePreview = React.useMemo((): { consumers: Consumers; effect: string } => {
    if (!confirming || !saved) {
      return {
        consumers: { state: "loading" },
        effect: describeDeleteSummary(null, defaultProfile, partialDevices, loadedDevicesCount),
      };
    }
    if (devices.error || clients.error || profiles.error) {
      return {
        consumers: { state: "unknown", why: profiles.error ? "the profiles could not be read" : "the seen devices could not be read" },
        effect: describeDeleteSummary(null, defaultProfile, partialDevices, loadedDevicesCount),
      };
    }
    if (!devices.data || !clients.data || !profiles.data) {
      return {
        consumers: { state: "loading" },
        effect: describeDeleteSummary(null, defaultProfile, partialDevices, loadedDevicesCount),
      };
    }
    const compiledForDelete = compileClients(clients.data);
    const deleteChanges = evaluateEntryChange(saved, null, clients.data, devices.data.items, defaultProfile, {
      profiles: profiles.data,
      networks: networks.data,
    });
    const incomplete = partialDevices
      ? `Only the first ${loadedDevicesCount} seen devices were loaded from core, so more devices in the retained log may also be affected.`
      : undefined;
    return {
      effect: describeDeleteSummary(deleteChanges, defaultProfile, partialDevices, loadedDevicesCount),
      consumers: {
        state: "known",
        incomplete,
        items: deleteChanges.map(({ device: d, addresses }) => {
          const totalSlots = deviceEvalSlots(d, compiledForDelete).slots.length;
          const effects = addresses.map((a) => ({ address: a.address, text: describeAddrDelete(a.before, a.after, saved.name) }));
          const distinct = new Set(effects.map((e) => e.text));
          const partialSlotSubset = totalSlots > 1 && addresses.length < totalSlots;
          const effect =
            distinct.size === 1 && !partialSlotSubset
              ? (effects[0]?.text ?? "is no longer named")
              : effects.map((e) => (e.address ? `${e.address}: ${e.text}` : e.text)).join("; ");
          return {
            kind: "Device",
            label: deviceLabel(d),
            to: "/devices/$deviceKey" as const,
            params: { deviceKey: d.key },
            effect,
          };
        }),
      },
    };
  }, [confirming, saved, devices.data, devices.error, clients.data, clients.error, defaultProfile, profiles.data, profiles.error, networks.data, partialDevices, loadedDevicesCount]);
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
        <Field
          label="Name"
          required={!saved}
          help={
            saved
              ? "How this entry appears in the query list and on devices. Rules can match it with $client. A client's name cannot be changed after it is created; create a new entry instead."
              : "How this entry appears in the query list and on devices. Rules can match it with $client."
          }
          {...form.field("name")}
        >
          {(control) => (
            <Input
              {...control}
              value={saved ? (saved.name ?? "") : v.name}
              disabled={Boolean(saved)}
              onChange={(e) => form.set("name", e.target.value)}
              autoComplete="off"
              className="max-w-md"
            />
          )}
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
        <Field label="Profile" help="The protection these devices get. With none, the entry only names its devices and queries fall through to matching source ranges or the default profile (when its admitted sources allow them)." {...form.field("profile")}>
          {(control) => (
            <IdSelect
              {...control}
              className="w-full max-w-md"
              value={v.profile}
              onChange={(x) => form.set("profile", x)}
              nullable
              noneLabel={defaultProfile ? `None: only names its devices (falls through to matching ranges or the default, ${defaultProfile})` : "None: only names its devices"}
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
      {saved &&
        (referencingProfiles.length > 0 ? (
          <AlertDialog open={confirming} onOpenChange={setConfirming}>
            <AlertDialogContent data-slot="in-use">
              <AlertDialogHeader>
                <AlertDialogTitle>The client entry {saved.name} is in use and cannot be deleted yet</AlertDialogTitle>
                <AlertDialogDescription asChild>
                  <div className="space-y-2 text-body text-foreground">
                    <p>Core refuses to delete a client entry that profiles still name in their admitted sources. Remove it from these profiles first, then delete it:</p>
                    <ul className="max-h-56 space-y-1 overflow-y-auto" aria-label="Referencing profiles">
                      {referencingProfiles.map((p) => (
                        <li key={p.id ?? p.name ?? ""} className="flex flex-wrap items-baseline gap-x-1.5">
                          <span className="text-small text-muted-foreground">Profile</span>
                          <Link to="/profiles/$profileId" params={{ profileId: p.id ?? "" }} className="font-medium underline underline-offset-2">
                            <SafeText>{p.name || p.id || ""}</SafeText>
                          </Link>
                          <span className="text-small">admits it in its admitted sources</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Close</AlertDialogCancel>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        ) : (
          <ConfirmImpact
            open={confirming}
            onOpenChange={setConfirming}
            title={`Delete the client entry ${saved.name}?`}
            effect={deletePreview.effect}
            consumers={deletePreview.consumers}
            none={
              partialDevices
                ? `None of the first ${loadedDevicesCount} seen devices loaded is affected by this entry.`
                : "No device seen in the retained query log is affected by this entry."
            }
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
        ))}
    </>
  );
}

export function NewClientPage() {
  const search: NewClientSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const devices = useSeenDevices();
  const from = search.device ? devices.data?.items.find((d) => d.key === search.device) : undefined;
  // Wait only for the first load of seen devices; once a read fails (`errorUpdateCount > 0`),
  // keep the form mounted so child `useSeenDevices()` calls cannot flip back to loading in a loop.
  const waiting = !!search.device && devices.data === undefined && !devices.error && devices.errorUpdateCount === 0;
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
      {search.device && devices.data && !from && (
        <Explain>
          {isDeviceListPartial(devices.data)
            ? `The device ${escapeControl(search.device)} was not in the first ${devices.data.items.length} seen devices loaded from core (more exist in the retained query log), so the form starts empty.`
            : `The device ${escapeControl(search.device)} is not in the retained query log any more, so the form starts empty.`}
        </Explain>
      )}
      {search.device && !devices.data && (devices.error || devices.errorUpdateCount > 0) && (
        <Explain>
          The seen devices could not be read from core, so details for {escapeControl(search.device)} could not be prefilled and the form starts empty.
        </Explain>
      )}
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
              onSaved={() => undefined}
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
