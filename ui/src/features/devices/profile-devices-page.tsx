import { Link, useParams } from "@tanstack/react-router";
import { SafeText } from "@/components/patterns/text";
import { Explain, PageHeader, Panel } from "@/components/patterns/page";
import { useEntities, useSettings } from "@/api/queries";
import { formatCompact } from "@/lib/format";
import { Activity } from "./activity";
import { isDeviceListPartial, useSeenDevices } from "./devices-page";
import { deviceLabel } from "./mac";
import { devicesUsingProfile } from "./protection";

/** Who gets a profile, and what they asked for (DESIGN §5 `/profiles/$profileId/devices`). */
export function ProfileDevicesPage() {
  const { profileId = "" } = useParams({ strict: false });
  const clients = useEntities("clients");
  const settings = useSettings();
  const devices = useSeenDevices();
  const def = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const entries = (clients.data ?? []).filter((c) => c.profile === profileId);
  const using = devices.data && clients.data && settings.data ? devicesUsingProfile(profileId, devices.data.items) : null;
  const partial = isDeviceListPartial(devices.data);
  const inventoryFailed = Boolean(devices.error || clients.error || settings.error);
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Devices of profile <SafeText mono>{profileId}</SafeText>
          </span>
        }
        crumbs={[{ label: "Profiles", to: "/profiles" }, { label: <SafeText mono>{profileId}</SafeText>, to: "/profiles/$profileId", params: { profileId } }, { label: "Devices" }]}
        description="Which devices get this profile, through a client entry or as the default, and what they asked for."
      />
      <Panel title="Who gets this profile" description="From the client list and the default profile as they are now. A listener endpoint that names this profile adds the devices that use it; those show under Activity.">
        <div className="space-y-2 text-body">
          <p>
            {settings.error
              ? "Whether this is the default profile could not be read."
              : def === undefined
                ? "Whether this is the default profile is not known yet."
                : def === profileId
                  ? "It is the default profile: devices no client entry gives a profile get it when its admitted sources allow them."
                  : "It is not the default profile."}{" "}
            {clients.error
              ? "Which client entries assign it could not be read."
              : clients.data === undefined
                ? ""
                : entries.length === 0
                  ? "No client entry assigns it."
                  : `${entries.length} client ${entries.length === 1 ? "entry assigns" : "entries assign"} it: `}
            {entries.map((c, i) => (
              <span key={c.name}>
                {i > 0 && ", "}
                <Link to="/clients/$clientName" params={{ clientName: c.name ?? "" }} className="underline underline-offset-2">
                  <SafeText>{c.name}</SafeText>
                </Link>
              </span>
            ))}
            {entries.length > 0 && "."}
          </p>
          {using === null ? (
            <Explain>
              {inventoryFailed
                ? devices.error
                  ? "Seen devices could not be read from core, so which devices get this profile is not known."
                  : "Which seen devices get this profile could not be read."
                : "Which seen devices get it is not known yet."}
            </Explain>
          ) : using.length === 0 ? (
            <Explain>
              {partial && devices.data
                ? `None of the first ${devices.data.items.length} seen devices loaded from core gets it (more exist in the retained query log).`
                : "No device seen in the retained query log gets it."}
            </Explain>
          ) : (
            <>
              <ul className="flex flex-wrap gap-x-4 gap-y-1" aria-label="Seen devices that get this profile">
                {using.map((d) => (
                  <li key={d.key}>
                    <Link to="/devices/$deviceKey" params={{ deviceKey: d.key }} className="underline underline-offset-2">
                      <SafeText>{deviceLabel(d)}</SafeText>
                    </Link>
                  </li>
                ))}
              </ul>
              {partial && devices.data && (
                <Explain>
                  Only the first {devices.data.items.length} seen devices were loaded from core, so more devices in the retained query log may also get this profile.
                </Explain>
              )}
            </>
          )}
        </div>
      </Panel>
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
                      <Link to="/devices/$deviceKey" params={{ deviceKey: d.key }} search={{ range: search.range, edge: search.edge }} className="font-mono text-small underline underline-offset-2">
                        <SafeText>{d.key}</SafeText>
                      </Link>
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
