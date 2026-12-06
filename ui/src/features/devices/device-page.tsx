import { QueryPreview, QueryPreviewTrigger } from "@/features/preview/query-preview";
import * as React from "react";
import { Link, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { UserPlusIcon } from "lucide-react";
import { Field } from "@/components/patterns/field";
import { ImpactNote } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { IdSelect } from "@/components/patterns/select";
import { LoadingState, RefetchError } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { AttentionCallout } from "@/components/patterns/attention";
import { Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ModeBadge } from "@/components/patterns/status";
import { Button } from "@/components/ui/button";
import { useEntities, useModifyEntity, useSettings } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { ClientDef, ProfileDef, SeenDevice } from "@/api/types";
import { formatNumber, formatRelative, formatSeconds } from "@/lib/format";
import { parseIpExact } from "@/lib/net";
import { LOOKUP_TIMING, PROFILE_REASON, QUERY_LOG, label } from "@/lib/terms";
import type { components } from "@/api/schema";
import { endFollow } from "@/features/rollout/follow";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { Activity } from "./activity";
import { isDeviceListPartial, useSeenDevices } from "./devices-page";
import { DeviceMacs, MacBadges, deviceLabel, normalizeMac, normalizeMacKey } from "./mac";
import {
  CompiledAdmissions,
  canonicalDeviceIps,
  compileClients,
  deviceMac,
  evaluateAt,
  evaluateEntryChangeWithSubject,
  lastIpOf,
  mayCarryUnconfiguredMac,
  namingForCompiled,
  outcomeChanged,
  protectionOf,
  rangeMatchesForIp,
  resolveDeviceIdentityNaming,
  type DeviceIdentityNaming,
  type Protection,
  type SelectionOutcome,
} from "./protection";

/**
 * What a profile does, in the terms an operator chose it for. `device`: the device whose page
 * shows it, carried into a trial's link so the trial's page can mark that device and say that a
 * trial covers the whole profile.
 */
export function ProfileSummary({ profile, device }: { profile: ProfileDef; device?: string }) {
  const lookups = profile.lookup_providers ?? [];
  return (
    <div className="space-y-2" data-slot="profile-summary">
      <PairBadges label="What this profile does">
        {(profile.block ?? []).map((b) => (
          <PairBadge key={`b-${b}`} k="Blocks" to="/bundles/$bundleId" params={{ bundleId: b }} mono>
            {b}
          </PairBadge>
        ))}
        {(profile.allow ?? []).map((b) => (
          <PairBadge key={`a-${b}`} k="Allows" to="/bundles/$bundleId" params={{ bundleId: b }} mono>
            {b}
          </PairBadge>
        ))}
        {lookups.map((l) => (
          <PairBadge key={`l-${l.provider}`} k={`Lookup ${label(LOOKUP_TIMING, l.timing).toLowerCase()}`} to="/lookup-providers/$providerId" params={{ providerId: l.provider ?? "" }} mono>
            {l.provider}
          </PairBadge>
        ))}
        <PairBadge k="Query log">{label(QUERY_LOG, profile.query_log ?? "all")}</PairBadge>
        <PairBadge k="Temporary allows">{profile.temporary_allows?.self_service ? "Self-service" : "Off"}</PairBadge>
      </PairBadges>
      {(profile.block ?? []).length === 0 && lookups.every((l) => l.timing !== "before_answer") && (
        <p className="text-small text-attention-foreground">This profile has no block bundle and no lookup that runs before answering, so it blocks nothing.</p>
      )}
      {(profile.trial_bundles ?? []).length > 0 && (
        <PairBadges label="On trial">
          <ModeBadge mode="observing" />
          {(profile.trial_bundles ?? []).map((b) => (
            <PairBadge key={`t-${b}`} k="Trial" to="/profiles/$profileId/trials/$bundleId" params={{ profileId: profile.id ?? "", bundleId: b }} search={device ? { device } : undefined} mono>
              {b}
            </PairBadge>
          ))}
        </PairBadges>
      )}
    </div>
  );
}

function ProfileLink({ id }: { id: string }) {
  return (
    <Link to="/profiles/$profileId" params={{ profileId: id }} className="font-semibold underline underline-offset-2">
      <SafeText mono>{id}</SafeText>
    </Link>
  );
}

function ClientLink({ name }: { name: string }) {
  return (
    <Link to="/clients/$clientName" params={{ clientName: name }} className="font-semibold underline underline-offset-2">
      <SafeText>{name}</SafeText>
    </Link>
  );
}

const MATCHED_BY = { mac: "which lists its MAC address", source_range: "whose source range contains its address" } as const;

function formatIdentityLabels(labels: readonly string[]): string {
  const shown = labels.slice(0, 3);
  const hidden = labels.length - shown.length;
  return hidden > 0 ? `${shown.join(", ")} and ${hidden} more` : shown.join(", ");
}

function IdentityClientEntry({
  naming,
  loading,
  error,
}: {
  naming: DeviceIdentityNaming | null;
  loading: boolean;
  error: boolean;
}) {
  if (error) return <>Could not be read</>;
  if (loading || !naming) return <>Reading…</>;
  if (naming.kind === "none") return <>None</>;
  if (naming.kind === "single") return <ClientLink name={naming.entry.name ?? ""} />;
  const prefix =
    naming.by === "mac"
      ? "Depends on MAC address: "
      : naming.by === "address"
        ? "Depends on source address: "
        : "Depends on MAC and source address: ";
  return (
    <span>
      {prefix}
      {naming.entries.map((item, idx) => (
        <React.Fragment key={item.entry ? `c:${item.entry.name ?? idx}` : "none"}>
          {idx > 0 && "; "}
          {item.entry ? <ClientLink name={item.entry.name ?? ""} /> : "none"} (
          <SafeText mono>{formatIdentityLabels(item.labels)}</SafeText>)
        </React.Fragment>
      ))}
    </span>
  );
}

/** Which profile, and why (DESIGN §4), by the configuration as it is now. */
function Why({
  p,
  profiles,
  defaultProfile,
  noAddress,
  prediction,
  passedOverRangeEntries,
}: {
  p: Protection;
  profiles: readonly ProfileDef[];
  defaultProfile: string | null | undefined;
  noAddress: boolean;
  prediction: SelectionOutcome | null;
  passedOverRangeEntries: readonly ClientDef[];
}) {
  const profileIds = React.useMemo(() => new Set(profiles.map((x) => x.id ?? "")), [profiles]);
  const describeAssignedReason = (entry: ClientDef) => {
    const assigned = entry.profile ?? null;
    if (!assigned) return <>names this device but assigns no profile</>;
    if (!profileIds.has(assigned)) {
      return (
        <>
          names this device and assigns the profile <SafeText mono>{assigned}</SafeText>, which does not exist
        </>
      );
    }
    return (
      <>
        names this device and assigns the profile <ProfileLink id={assigned} />, which does not admit this device
      </>
    );
  };
  const describePassedRange = (entry: ClientDef) => {
    const assigned = entry.profile ?? "";
    if (!profileIds.has(assigned)) {
      return (
        <>
          <ClientLink name={entry.name ?? ""} /> assigns <SafeText mono>{assigned}</SafeText>, which does not exist
        </>
      );
    }
    return (
      <>
        <ClientLink name={entry.name ?? ""} /> assigns <ProfileLink id={assigned} />, which does not admit this device
      </>
    );
  };
  const renderPassedRangesClause = () => {
    if (passedOverRangeEntries.length === 0) return null;
    const shown = passedOverRangeEntries.slice(0, 3);
    const hidden = passedOverRangeEntries.length - shown.length;
    return (
      <>
        , and matching source {passedOverRangeEntries.length === 1 ? "range" : "ranges"}{" "}
        {shown.map((entry, idx) => (
          <React.Fragment key={entry.name ?? idx}>
            {idx > 0 && "; "}
            {describePassedRange(entry)}
          </React.Fragment>
        ))}
        {hidden > 0 && ` (and ${hidden} more)`}
      </>
    );
  };

  if (p.source === "client" && p.entry && p.profileId)
    return (
      <p className="text-body">
        By the current configuration it gets the profile <ProfileLink id={p.profileId} /> because the client entry <ClientLink name={p.entry.name ?? ""} />, {MATCHED_BY[p.matchedBy ?? "mac"]}, assigns it.
      </p>
    );
  if (p.source === "default" && p.profileId)
    return (
      <p className="text-body">
        By the current configuration it gets the profile <ProfileLink id={p.profileId} /> because it is the default profile
        {p.entry ? (
          <>
            : the client entry <ClientLink name={p.entry.name ?? ""} /> {describeAssignedReason(p.entry)}
            {renderPassedRangesClause()}.
          </>
        ) : (
          ": no client entry names this device."
        )}
      </p>
    );
  if (!noAddress && prediction?.unknownCause === "mac") {
    return (
      <p className="text-body text-muted-foreground">
        The profile for this address depends on the device's MAC address, which was not recorded.
      </p>
    );
  }
  // Use the shared future-query prediction (`evaluateAt`) rather than a per-view heuristic:
  // when core returned `configured: none` without a seen IP, do not promise future refusal if the
  // device's entry, any matching source range, or the default could still supply a profile.
  if (noAddress && prediction !== null && prediction.source !== "none") {
    return (
      <p className="text-body text-muted-foreground">
        {prediction.unknownCause === "mac"
          ? "No profile is confirmed by the current configuration without a seen source address or MAC. Once this device sends queries, the edge matches its client entry, source ranges, or the default profile."
          : "No profile is confirmed by the current configuration without a seen source address. Once this device sends queries from an IP address, the edge matches its client entry, source ranges, or the default profile."}
      </p>
    );
  }
  if (p.entry?.profile || defaultProfile || passedOverRangeEntries.length > 0) {
    const defaultClause = defaultProfile ? (
      profileIds.has(defaultProfile) ? (
        <>
          and the default profile <ProfileLink id={defaultProfile} /> does not admit this device
        </>
      ) : (
        <>
          and the default profile <SafeText mono>{defaultProfile}</SafeText> does not exist
        </>
      )
    ) : (
      <>and no default profile is set</>
    );
    return (
      <p className="text-body text-critical-foreground">
        No profile applies by the current configuration:{" "}
        {p.entry ? (
          <>
            the client entry <ClientLink name={p.entry.name ?? ""} /> {describeAssignedReason(p.entry)}
            {renderPassedRangesClause()}
          </>
        ) : (
          <>no client entry names this device</>
        )}
        , {defaultClause}. Its queries are refused.
      </p>
    );
  }
  return (
    <p className="text-body text-critical-foreground">
      No profile applies: {p.entry ? "its client entry assigns none" : "no client entry names this device"} and no default profile is set. Its queries are refused.
    </p>
  );
}

type ProtectionAnswer = components["schemas"]["Protection"];

/** What core says of a device (`GET /devices/{key}/protection`, API-NEEDS A-4): by the configuration now, and by its records. */
function useProtection(key: string) {
  return useQuery({
    queryKey: ["devices", key, "protection"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices/{key}/protection", { params: { path: { key } }, signal })),
  });
}

/**
 * The profiles the device's logged queries got, and how the edge chose each (DESIGN §4), beside
 * what the configuration gives a plain request. A difference is stated with its cause where the
 * record says it (a listener endpoint). Other comparisons do not establish that configuration
 * changed, since a device can send from more than one address.
 */
function Observed({ answer, p }: { answer: ProtectionAnswer; p: Protection }) {
  if (answer.observed.length === 0) return <Explain>No logged query from this device is retained in the last {formatSeconds((Date.parse(answer.range.to) - Date.parse(answer.range.from)) / 1000)}, so there is nothing to compare the configuration with.</Explain>;
  return (
    <div data-slot="observed" className="space-y-1">
      <h3 className="text-body font-semibold">What its queries got</h3>
      <ul className="space-y-1 text-body">
        {answer.observed.map((o, i) => {
          const way = o.selected ?? "not_recorded";
          const differs = (o.profile ?? null) !== p.profileId;
          return (
            <li key={i} className={differs ? "rounded-md border border-attention/50 bg-attention-surface p-2" : undefined}>
              <SafeText mono>{o.profile ?? "no profile"}</SafeText>: {formatNumber(o.queries)} {o.queries === 1 ? "query" : "queries"}, last {formatRelative(o.last_seen)}, on <SafeText>{o.edge}</SafeText> through <SafeText mono>{o.listener}</SafeText>. How: {label(PROFILE_REASON, way).toLowerCase()}.
              {differs && (
                <span className="block text-small">
                  {way === "listener_endpoint"
                    ? "That differs from the configuration because the device sent these queries to a listener endpoint that names its own profile."
                    : way === "not_recorded"
                      ? "That differs from the configuration; the records do not say how the profile was chosen."
                      : "These queries used a different profile from the current preview. Selection can vary by source address or MAC."}
                </span>
              )}
            </li>
          );
        })}
      </ul>
      {!answer.complete && <p className="text-small text-muted-foreground">Only the newest 1,000 groups of records were read; older ones are left out.</p>}
    </div>
  );
}

/** The key a device's profile change is followed under: its client entry's (features/devices/client-page.tsx). */
const followKey = (entry: string) => `client:${entry}`;

function ChangeProfile({
  device,
  p,
  clients,
  profiles,
  devices,
  partial,
}: {
  device: SeenDevice;
  p: Protection;
  clients: ClientDef[];
  profiles: ProfileDef[];
  devices: SeenDevice[];
  partial: boolean;
}) {
  const [choice, setChoice] = React.useState<string | null | undefined>(undefined);
  const save = useModifyEntity("clients");
  const statuses = useEdgeStatuses();
  const action = useOutcome();
  const settings = useSettings();
  const networks = useEntities("networks");
  const defaultProfile = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const options = profiles.map((x) => ({ value: x.id ?? "", label: x.name ? `${x.name} (${x.id})` : x.id }));
  const entry = p.entry;
  const current = entry?.profile ?? null;
  const next = choice === undefined ? current : choice;
  const changed = entry !== null && choice !== undefined && choice !== current;
  const evaluation = React.useMemo(() => {
    if (!changed) return null;
    return evaluateEntryChangeWithSubject(
      entry,
      { ...entry, profile: next },
      clients,
      devices,
      defaultProfile,
      { profiles, networks: networks.data },
      device,
    );
  }, [changed, entry, next, clients, devices, defaultProfile, profiles, networks.data, device]);

  if (!entry) {
    return (
      <div className="space-y-2">
        <Explain>
          No client entry names this device, so it falls back to the default profile (when its admitted sources allow it). To give it its own profile, add a client entry for it; changing the default profile instead affects other devices without an entry whose source it admits (
          <Link to="/devices" search={{ tab: "clients" }} className="underline underline-offset-2">
            Clients
          </Link>
          ).
        </Explain>
        <Button asChild variant="outline">
          <Link to="/new/client" search={{ device: device.key }}>
            <UserPlusIcon /> Add a client entry for this device
          </Link>
        </Button>
      </div>
    );
  }
  const otherChanges = (evaluation?.changes ?? []).filter((c) => c.device.key !== device.key);
  const otherNamedCount = evaluation?.otherNamedCount ?? 0;
  const allOthersNamedByEntry = otherChanges.every((c) => c.addresses.every((a) => a.before.naming?.entry.name === entry.name));
  const anyOtherUnknown = otherChanges.some((c) => c.addresses.some((a) => a.before.source === "unknown" || a.after.source === "unknown"));
  const allOthersUnknown =
    otherChanges.length > 0 && otherChanges.every((c) => c.addresses.every((a) => a.before.source === "unknown" || a.after.source === "unknown"));
  const ownSlots = evaluation?.subject ?? [];

  const describeDeviceOutcome = (o: SelectionOutcome, isBefore: boolean): string => {
    if (o.source === "client" && o.profileClient) {
      return o.profileClient.entry.name !== entry.name ? `profile ${o.profileId} (from ${o.profileClient.entry.name})` : `profile ${o.profileId}`;
    }
    if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
    if (o.source === "unknown") {
      if (o.unknownCause === "address") {
        return o.unknownProfile
          ? `an unknown outcome (whether ${o.unknownProfile} admits this device depends on its source address, which is not known yet)`
          : "an unknown fallback profile (the device's source address is not known yet, so a matching source range may apply)";
      }
      if (o.unknownCause === "mac") {
        return o.unknownProfile
          ? `an unknown outcome (whether ${o.unknownProfile} admits this device depends on its MAC address, which is not known yet)`
          : "an unknown fallback profile (the device's MAC address is not known yet)";
      }
      return o.unknownProfile
        ? `an unknown outcome (whether ${o.unknownProfile} admits this device is not known yet)`
        : "an unknown fallback profile (not known yet)";
    }
    return isBefore ? "no profile (its queries are refused)" : "no profile: its queries will be refused";
  };

  const formatOwnSlots = (slots: { address: string | null; text: string }[]): string => {
    const distinct = new Set(slots.map((x) => x.text));
    if (distinct.size <= 1) return slots[0]?.text ?? "no profile: its queries will be refused";
    return slots.map((x) => (x.address ? `${x.address} → ${x.text}` : x.text)).join("; ");
  };

  const ownLine = (() => {
    if (ownSlots.length === 0) return "";
    const anyChanged = ownSlots.some((s) => outcomeChanged(s.before, s.after));
    const afterSummary = formatOwnSlots(ownSlots.map((s) => ({ address: s.address, text: describeDeviceOutcome(s.after, !anyChanged) })));
    if (!anyChanged) {
      const nextUnused =
        next !== null &&
        ownSlots.every(
          (s) => s.after.profileClient?.entry.name !== entry.name && !(s.after.source === "unknown" && s.after.unknownProfile === next),
        );
      if (nextUnused) {
        return `Profile ${next} does not apply to this device, so its protection does not change: it stays on ${afterSummary}.`;
      }
      return `This device's protection does not change: it stays on ${afterSummary}.`;
    }
    const beforeSummary = formatOwnSlots(ownSlots.map((s) => ({ address: s.address, text: describeDeviceOutcome(s.before, true) })));
    return `This device goes from ${beforeSummary} to ${afterSummary}.`;
  })();

  const otherLabels = otherChanges.map((c) => {
    const totalIps = canonicalDeviceIps(c.device).length;
    if (totalIps > 1 && c.addresses.length < totalIps) {
      const addrs = c.addresses.map((a) => a.address).filter((a): a is string => a !== null);
      if (addrs.length > 0) return `${deviceLabel(c.device)} (${addrs.join(", ")})`;
    }
    return deviceLabel(c.device);
  });

  const submit = () => {
    const key = followKey(entry.name ?? "");
    followConfigChange(key, next ? `Profile ${next} assigned` : "Profile assignment removed", statuses);
    void action
      .run({ doing: "Saving the profile…", done: next ? `Profile ${next} assigned to the client entry ${entry.name}` : `The client entry ${entry.name} assigns no profile now`, failed: "The profile was not changed" }, () =>
        save.mutateAsync({ id: entry.name ?? "", change: (c) => ({ ...c, profile: next }) }),
      )
      .then((ok) => (ok === undefined ? endFollow(key) : setChoice(undefined)));
  };
  return (
    <div className="space-y-3">
      <Field label={`Profile assigned by the client entry ${entry.name}`} id="device-profile" className="max-w-xl">
        {(control) => (
          <IdSelect
            {...control}
            value={next}
            nullable
            noneLabel={
              defaultProfile === undefined
                ? "None: use the default profile"
                : defaultProfile
                  ? `None: use the default profile (${defaultProfile})`
                  : "None: only names its devices (no default profile is set)"
            }
            options={options}
            onChange={(v) => {
              setChoice(v);
              action.clear();
            }}
            disabled={action.busy}
          />
        )}
      </Field>
      {changed && (
        <>
          <ImpactNote
            title="What this change does"
            lines={[
              ownLine,
              otherChanges.length === 0
                ? otherNamedCount > 0
                  ? partial
                    ? `No other loaded device changes protection (the entry ${entry.name} also names at least ${otherNamedCount} other seen ${otherNamedCount === 1 ? "device" : "devices"} among the first ${devices.length} loaded; more exist in the retained log).`
                    : `No other seen device changes protection (the entry ${entry.name} also names ${otherNamedCount} other seen ${otherNamedCount === 1 ? "device" : "devices"}, whose protection stays the same).`
                  : partial
                    ? `The entry ${entry.name} names no other device among the first ${devices.length} seen devices loaded (more exist in the retained log).`
                    : `The entry ${entry.name} names no other seen device.`
                : allOthersUnknown
                  ? `The entry ${entry.name} may also ${allOthersNamedByEntry ? "name" : "affect"} ${partial ? "at least " : ""}${otherChanges.length} other seen ${otherChanges.length === 1 ? "device" : "devices"} (admission is not fully known yet): ${otherLabels
                      .slice(0, 5)
                      .join(", ")}${otherLabels.length > 5 ? ` and ${otherLabels.length - 5} more` : ""}.`
                  : `The entry ${entry.name} also ${allOthersNamedByEntry ? "names" : "affects"} ${partial ? "at least " : ""}${otherChanges.length} other seen ${otherChanges.length === 1 ? "device" : "devices"}${anyOtherUnknown ? " (admission for some is not fully known yet)" : ", which change with it"}: ${otherLabels
                      .slice(0, 5)
                      .join(", ")}${otherLabels.length > 5 ? ` and ${otherLabels.length - 5} more` : ""}.`,
              partial && `Only the first ${devices.length} seen devices were loaded from core, so more devices in the retained log may also change.`,
              "Edges use the new profile once they apply the change; an offline edge keeps the old one until it reconnects. Answers already cached on devices are not recalled.",
            ]}
            action={<QueryPreviewTrigger key={device.key} device={device.key} edge={device.edge ?? undefined} proposedChange={{ kind: "client", op: "put", id: entry.name ?? "", body: { ...entry, profile: next } }} />}
          />
          <div className="flex flex-wrap gap-2">
            <Button disabled={action.busy} onClick={submit}>
              {action.busy ? "Saving…" : "Save change"}
            </Button>
            <Button variant="ghost" onClick={() => setChoice(undefined)} disabled={action.busy}>
              Cancel
            </Button>
          </div>
        </>
      )}
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
      {!changed && <ConfigRollout followKey={followKey(entry.name ?? "")} title="The change's way to the edges" />}
    </div>
  );
}

export function DevicePage() {
  const { deviceKey = "" } = useParams({ strict: false });
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  const seen = devices.data?.items.find((d) => d.key === deviceKey);
  const prot = useProtection(deviceKey);
  // A device not in the retained log mirrors core's `identity`: a MAC key is its MAC, and a client
  // name carries that entry's first configured MAC so both owner resolution and ChangeProfile see it.
  const device: SeenDevice = React.useMemo(() => {
    if (seen) return seen;
    const keyMac = normalizeMacKey(deviceKey);
    const namedClient = !keyMac && clients.data ? clients.data.find((x) => x.name === deviceKey) : undefined;
    const firstMac = namedClient?.macs?.[0] ? normalizeMac(namedClient.macs[0]) : null;
    const mac = keyMac ?? firstMac;
    return {
      key: deviceKey,
      addresses: [],
      macs: mac ? [mac] : [],
      queries: 0,
      blocked: 0,
      mac,
      configured: prot.data?.configured ?? { reason: "none" },
    };
  }, [seen, deviceKey, clients.data, prot.data?.configured]);
  const ready = clients.data !== undefined && profiles.data !== undefined && settings.data !== undefined && devices.data !== undefined;
  const failed = clients.error ?? profiles.error ?? settings.error ?? devices.error ?? prot.error;
  const compiledClients = React.useMemo(() => (clients.data ? compileClients(clients.data) : null), [clients.data]);
  const namingEntry = React.useMemo((): { entry: ClientDef; matchedBy: "mac" | "source_range" } | null => {
    if (!compiledClients) return null;
    // Resolve the actual current owner by MAC / observed IP rather than trusting a retained
    // Protection.client name whose original source range may have moved away.
    return namingForCompiled(device, compiledClients);
  }, [compiledClients, device]);
  const p = ready && prot.data ? protectionOf(prot.data.configured, seen?.client ?? null, clients.data, profiles.data, namingEntry) : null;
  const identityNaming = React.useMemo((): DeviceIdentityNaming | null => {
    if (!seen || !compiledClients) return null;
    const configuredClient = p?.source === "client" && p.entry && p.matchedBy ? { entry: p.entry, matchedBy: p.matchedBy } : null;
    return resolveDeviceIdentityNaming(seen, compiledClients, configuredClient);
  }, [seen, compiledClients, p]);
  const passedOverRangeEntries = React.useMemo((): ClientDef[] => {
    if (!compiledClients || !p || p.source === "client") return [];
    const ip = lastIpOf(device);
    if (!ip) return [];
    const out: ClientDef[] = [];
    const seenNames = new Set<string>();
    if (p.entry?.name) seenNames.add(p.entry.name);
    for (const match of rangeMatchesForIp(compiledClients, ip)) {
      const entry = compiledClients.clients[match.index];
      if (!entry?.profile) continue;
      const key = entry.name ?? "";
      if (seenNames.has(key)) continue;
      seenNames.add(key);
      out.push(entry);
    }
    return out;
  }, [compiledClients, p, device]);
  const partial = isDeviceListPartial(devices.data);
  const noAddress = device.addresses.length === 0 && parseIpExact(device.key) === null;
  const defaultProfile = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const prediction = React.useMemo(() => {
    if (!compiledClients || !ready) return null;
    const admissions = new CompiledAdmissions(compiledClients, {
      profiles: profiles.data,
      networks: networks.data,
    });
    return evaluateAt(compiledClients, admissions, deviceMac(device), lastIpOf(device), defaultProfile, {
      allowUnconfiguredMac: mayCarryUnconfiguredMac(device),
    });
  }, [compiledClients, ready, profiles.data, networks.data, device, defaultProfile]);
  const name = deviceLabel(device);
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{name}</SafeText>}
        crumbs={[{ label: "Devices", to: "/devices" }, { label: <SafeText>{name}</SafeText> }]}
        badges={
          <PairBadges label="Device">
            <PairBadge k="Key" mono>
              {device.key}
            </PairBadge>
            {device.edge && (
              <PairBadge k="Edge" to="/edges/$edgeId" params={{ edgeId: device.edge }}>
                {device.edge}
              </PairBadge>
            )}
            {seen?.last_seen && <PairBadge k="Last seen">{formatRelative(seen.last_seen)}</PairBadge>}
            {normalizeMacKey(device.key) && <MacBadges mac={device.key} />}
          </PairBadges>
        }
      />
      {devices.data && !seen && (
        <AttentionCallout
          item={{
            tone: "info",
            title: partial ? "Not in the loaded seen-device list" : "Not in the retained query log",
            effect: partial
              ? `Only the first ${devices.data.items.length} seen devices were loaded from core, so this device may still have retained activity that was not loaded. Its protection below follows from the client list as it is now.`
              : "No logged query from this device is retained, so its addresses and last activity are not known. Its protection below follows from the client list as it is now.",
          }}
        />
      )}
      <Panel title="Protection" description="Which profile this device's queries get, and why.">
        {failed ? (
          <RefetchError error={failed} onRetry={() => void Promise.all([clients.refetch(), profiles.refetch(), settings.refetch(), devices.refetch(), prot.refetch()])} />
        ) : !p ? (
          <LoadingState rows={3} />
        ) : (
          <div className="space-y-4">
            <div className="space-y-2">
              <Why
                p={p}
                profiles={profiles.data ?? []}
                defaultProfile={defaultProfile}
                noAddress={noAddress}
                prediction={prediction}
                passedOverRangeEntries={passedOverRangeEntries}
              />
              {prot.data && <Observed answer={prot.data} p={p} />}
              {p.profile ? <ProfileSummary profile={p.profile} device={device.key} /> : p.profileId ? <p className="text-small text-critical-foreground">The profile {p.profileId} does not exist.</p> : null}
              <Explain>A listener endpoint that names a profile (a DNS-over-HTTPS path or a DNS-over-TLS name) takes precedence for queries sent to it; what its queries got says where that happened.</Explain>
            </div>
            <div className="border-t pt-3">
              <h3 className="mb-2 text-body font-semibold">Change the profile</h3>
              <ChangeProfile device={device} p={p} clients={clients.data ?? []} profiles={profiles.data ?? []} devices={devices.data?.items ?? []} partial={partial} />
            </div>
          </div>
        )}
      </Panel>
      {seen && (
        <Panel title="Identity" description="How the edges tell this device from others.">
          <Facts
            items={[
              ["MAC addresses", <DeviceMacs device={seen} />],
              ["Source addresses", seen.addresses.length ? <SafeText mono>{seen.addresses.join(", ")}</SafeText> : "—"],
              ["Client entry", <IdentityClientEntry naming={identityNaming} loading={clients.isPending} error={Boolean(clients.error)} />],
              ["Seen by", seen.edge ? <SafeText>{seen.edge}</SafeText> : "—"],
            ]}
          />
        </Panel>
      )}
      <QueryPreview key={device.key} device={device.key} edge={device.edge ?? ""} />
      <section aria-label="Activity" className="space-y-3">
        <h2 className="text-section font-semibold">Activity</h2>
        <Activity subject={{ device: deviceKey }} what="The device's activity" />
      </section>
    </div>
  );
}
