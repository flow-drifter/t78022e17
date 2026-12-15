// Who a change to a profile reaches, said before it is saved (DESIGN §6.9). One builder for the
// two ways a profile changes: the staged changes of its form, and Enforce on a trial's page.
import { ImpactNote, type Consumers } from "@/components/patterns/impact";
import type { ProfileMember, ProfileUsage } from "@/api/schema";
import type { ProfileDef } from "@/api/types";
import { formatNumber } from "@/lib/format";
import { QueryPreviewTrigger } from "@/features/preview/query-preview";
import { deviceCount, memberPage, useProfileUsage } from "@/features/unifi/usage";
import { SafeText } from "@/components/patterns/text";
import { useReach, type Reach } from "./data";
import { bodyOf, changeLines, type ProfileValues } from "./model";

const count = (n: number) => `${formatNumber(n)} ${n === 1 ? "device" : "devices"}`;

/** Who got the profile lately, as core counts it from the records, in one sentence. */
export function reachLine(r: Reach | null | undefined): string {
  if (r === undefined) return "Who got this profile lately is still being read.";
  if (r === null) return "Who got this profile lately could not be read.";
  const atLeast = r.complete ? "" : "At least ";
  if (r.devices === 0) return "No logged query got it in the last 24 hours.";
  const named = r.named > 0 ? `, ${formatNumber(r.named)} by its DoH URL or DoT name` : "";
  return `${atLeast}${count(r.devices)} got it in the last 24 hours of logged queries${named}.`;
}

/** The UniFi assignments that give the profile, for a confirmation. */
export function assignmentConsumers(usage: ReturnType<typeof useProfileUsage>, profileId: string, effect: string): Consumers {
  if (usage.error) return { state: "unknown", why: "the profile assignments could not be read" };
  if (!usage.data) return { state: "loading" };
  const row = usage.data.find((row) => row.profile === profileId);
  return {
    state: "known",
    items: [
      ...(row?.bindings ?? []).map((b) => ({ kind: "Network", label: b.name || b.object, to: "/networks" as const, search: { edge: b.edge }, effect })),
      ...members(row, () => effect),
    ],
  };
}

function members(usage: ProfileUsage | undefined, effect: (m: ProfileMember) => string) {
  return (usage?.members ?? []).map((m) => ({
    kind: m.kind === "device_tag" ? "UniFi device" : "Client", label: m.name || m.mac, to: memberPage(m), search: { edge: m.edge, q: m.mac }, effect: effect(m),
  }));
}

/** What deleting the profile does to each client and UniFi device that has it as its own. */
export function deletionConsumers(usage: ProfileUsage | undefined): Consumers {
  return {
    state: "known",
    items: members(usage, (m) => {
      if (m.role === "allow") return "can no longer ask for it over DoH or DoT";
      return m.kind === "device_tag" ? "has its DNS blocked, unless another Profile tag gives it one" : "goes back to its network’s profile unless another Profile group gives it one, or is blocked without either";
    }),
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
  const reach = useReach(profileId);
  const usage = useProfileUsage();
  const row = usage.data?.find((row) => row.profile === profileId);
  if (creating) {
    const newId = draft.id.trim();
    return (
      <ImpactNote
        title="What creating this profile does"
        lines={[
          "Picket creates its UniFi groups and tags on every connected edge. Give it to a network, client or UniFi device to use it.",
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
  return (
    <ImpactNote
      title="What saving changes"
      lines={[
        ...changes,
        usage.isError && "Assignments could not be verified.",
        !!row?.bindings.length && <>Networks affected · <SafeText>{row.bindings.map((b) => [b.edge, b.name || b.object].join(" / ")).join(", ")}</SafeText></>,
        !!row?.members.length && `Clients and UniFi devices with it as their own · ${formatNumber(deviceCount(row.members))}`,
        reachLine(reach),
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
