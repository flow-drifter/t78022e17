// Who a change to a profile reaches, said before it is saved (DESIGN §6.9). One builder for the
// two ways a profile changes: the staged changes of its form, and Enforce on a trial's page.
import { ImpactNote, type Consumers } from "@/components/patterns/impact";
import type { ProfileDef } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { deviceLabel } from "@/features/devices/mac";
import { QueryPreviewTrigger } from "@/features/preview/query-preview";
import { useProfileUsage } from "@/features/unifi/usage";
import { SafeText } from "@/components/patterns/text";
import { useReach } from "./data";
import { bodyOf, changeLines, type ProfileValues, type Reach } from "./model";

/** When core's count of the devices that choose the profile by an endpoint could not be read. */
export const ENDPOINT_CAVEAT = "Devices that choose this profile by its DoH URL or DoT name could not be counted.";

/** The devices that chose the profile by its DoH URL or DoT name, as core counts them from their records (API-NEEDS A-4). */
export function endpointLine(e: { devices: number; complete: boolean } | null | undefined): string {
  if (!e) return ENDPOINT_CAVEAT;
  const atLeast = e.complete ? "" : "at least ";
  if (e.devices === 0) return "No device chose it by its DoH URL or DoT name in the last 24 hours of logged queries.";
  return `${atLeast}${count(e.devices, "device")} chose it by its DoH URL or DoT name in the last 24 hours of logged queries.`.replace(/^./, (c) => c.toUpperCase());
}

const count = (n: number, one: string, many = `${one}s`) => `${formatNumber(n)} ${n === 1 ? one : many}`;

/** Who gets the profile by the client list and the default, in sentences. */
export function reachLines(r: Reach): string[] {
  const how =
    r.isDefault && r.entries.length > 0
      ? `It is the default profile, and ${count(r.entries.length, "client entry assigns", "client entries assign")} it.`
      : r.isDefault
        ? "It is the default profile: every device gets it unless a client entry gives it another profile."
        : r.entries.length > 0
          ? `${count(r.entries.length, "client entry assigns", "client entries assign")} it.`
          : "No client entry assigns it, and it is not the default profile.";
  const devices = r.devices.length === 0 ? "No device seen in the retained query log gets it that way." : `${count(r.devices.length, "seen device gets", "seen devices get")} it that way.`;
  return [`${how} ${devices}`, endpointLine(r.endpoint)];
}

/** The objects a change to the profile reaches, for a confirmation: the client entries that assign it, then the seen devices that get it. */
export function reachConsumers(r: Reach | null, failed: boolean, effect: string): Consumers {
  if (!r) return failed ? { state: "unknown", why: "the client list or the seen devices could not be read" } : { state: "loading" };
  return {
    state: "known",
    items: [
      ...r.entries.map((c) => ({ kind: "Client entry", label: c.name ?? "", to: "/clients/$clientName" as const, params: { clientName: c.name ?? "" } })),
      ...r.devices.map((d) => ({ kind: "Device", label: deviceLabel(d), to: "/devices/$deviceKey" as const, params: { deviceKey: d.key }, effect })),
    ],
  };
}

/** What saving the form's staged changes does, and for whom. */
export function ProfileImpact({
  profileId,
  saved,
  savedProfile,
  draft,
  creating,
}: {
  profileId: string;
  saved: ProfileValues;
  savedProfile?: ProfileDef;
  draft: ProfileValues;
  creating: boolean;
}) {
  const { reach, failed } = useReach(profileId);
  const usage = useProfileUsage();
  const bindings = usage.data?.find((row) => row.profile === profileId)?.bindings;
  if (creating) {
    const newId = draft.id.trim();
    return (
      <ImpactNote
        title="What creating this profile does"
        lines={[
          "Assign the new profile in Networks to grant access on a connected site.",
          draft.trial_bundles.length > 0 && "Its trials start counting once devices get it and their queries are logged.",
          "Edges learn the profile once they apply the change; an offline edge follows when it reconnects.",
        ]}
        action={
          newId ? (
            <QueryPreviewTrigger
              profile={newId}
              proposedChange={{ kind: "profile", op: "create", body: bodyOf(draft) }}
            />
          ) : undefined
        }
      />
    );
  }
  const changes = changeLines(saved, draft);
  // What changes is known from the form alone; who it reaches is said as not known while it is.
  const who = reach ? reachLines(reach) : [failed ? "Who gets this profile could not be read, so who this change reaches is not known." : "Who gets this profile is still being read."];
  return (
    <ImpactNote
      title="What saving changes"
      lines={[
        ...changes,
        usage.isError && "Assignments could not be verified.",
        !!bindings?.length && <>Shared assignments affected · <SafeText>{bindings.map((b) => [b.edge, b.site, b.name || b.object].join(" / ")).join(", ")}</SafeText></>,
        ...who.map((line) => "Standalone edges · " + line),
        "Edges use the change once they apply it. Offline edges follow when they reconnect.",
      ]}
      action={
        <QueryPreviewTrigger
          profile={profileId}
          proposedChange={{ kind: "profile", op: "put", id: profileId, body: bodyOf(draft, savedProfile) }}
        />
      }
    />
  );
}
