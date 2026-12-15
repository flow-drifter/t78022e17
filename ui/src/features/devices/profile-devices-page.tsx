import { useParams } from "@tanstack/react-router";
import { SafeText } from "@/components/patterns/text";
import { PageHeader, Panel } from "@/components/patterns/page";
import { formatCompact } from "@/lib/format";
import { Activity } from "./activity";
import { DeviceLink } from "./link";
import { sourceAddressOf } from "./mac";
import { ProfileAssignments } from "@/features/unifi/usage";

/** Who gets a profile, and what they asked for (DESIGN §5 `/profiles/$profileId/devices`). */
export function ProfileDevicesPage() {
  const { profileId = "" } = useParams({ strict: false });
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Devices of profile <SafeText mono>{profileId}</SafeText>
          </span>
        }
        crumbs={[{ label: "Profiles", to: "/profiles" }, { label: <SafeText mono>{profileId}</SafeText>, to: "/profiles/$profileId", params: { profileId } }, { label: "Devices" }]}
        description="Compare current assignments with recorded requests."
      />
      <ProfileAssignments profile={profileId} />
      <section aria-label="Activity" className="space-y-3">
        <h2 className="text-section font-semibold">Activity</h2>
        <Activity subject={{ profile: profileId }} what="The profile's device view">
          {(s, search) => (
            <Panel title="Devices in this range" description="The devices whose queries got this profile in this time range (the busiest 100).">
              {s.devices.length === 0 ? (
                <p className="text-small text-muted-foreground">None in this time range.</p>
              ) : (
                <ul className="space-y-1 text-body">
                  {s.devices.map((d) => (
                    <li key={d.key} className="flex justify-between gap-2">
                      <DeviceLink id={d.id} address={sourceAddressOf(d.key)} search={{ range: search.range, edge: search.edge }} className="font-mono text-small underline underline-offset-2">
                        <SafeText>{d.key}</SafeText>
                      </DeviceLink>
                      <span className="text-small text-muted-foreground">
                        {formatCompact(d.queries)} queries, {formatCompact(d.blocked)} blocked
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          )}
        </Activity>
      </section>
    </div>
  );
}
