import type { DeviceContext } from "@/api/schema";
import { Facts, Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { formatTime } from "@/lib/format";
import { DeviceIcon } from "./device-icon";
import { assignmentReason } from "./reasons";

const gaps = new Map([
  ["truncated", "The controller returned only part of the history."],
  ["unsupported", "The controller did not provide port history."],
  ["ports_unsupported", "This controller does not provide a wired port timeline."],
  ["ports_forbidden", "The controller denied access to wired port history."],
  ["ports_unrecognised", "Picket could not verify the format or completeness of the wired port history."],
  ["backfill_bound", "This query predates the history available for recovery."],
  ["not_observed", "No observation covers the query time."],
  ["no_assignment", "The query did not record an assignment. Its site cannot be verified."],
  ["assignment_unknown", "The recorded assignment is no longer available to identify the site."],
  ["no_identity", "No device could be identified reliably."],
  ["address_reused", "More than one device used the source address."],
  ["clock_ambiguous", "The clocks cannot establish whether the move happened before this query."],
  ["disconnected", "The device had disconnected by the time of this query."],
  ["ctags_truncated", "Some policy tags may be missing. The original assignment could not confirm the complete list."],
  ["neighbours_truncated", "Only some devices sharing the port are shown."],
]);

/** Only use the event-time evidence returned with this record. A live name or port may have changed. */
export function DeviceHistory({ context: c, alert = false }: { context: DeviceContext; alert?: boolean }) {
  const reason = c.refusal ?? c.selected;
  const notes = [...(c.gap ? [c.gap] : []), ...c.flags];
  const text = (value?: string | null) => <SafeText>{value || "Unknown"}</SafeText>;
  const attachment = [c.switch_mac, c.port != null && `Port ${c.port}`, c.port_name].filter(Boolean).join(" · ");
  const clientKind = c.ap_mac ? "wireless" : "wired";
  return (
    <Panel title={alert ? "Device at the first matching query" : "Device location at query time"}
      description={alert ? "Saved with the alert. Later matches may involve another location." : "Location comes from observations available for this query time."}>
      <div className="space-y-3">
        <Facts items={[
          ["Query time", formatTime(c.at)],
          ["Edge and site", <>{text(c.edge)} · {text(c.site)}</>],
          ["Device", <span key="device" className="inline-flex items-center gap-2">
            {c.icon && <DeviceIcon id={c.icon} kind={c.device ? "infrastructure" : clientKind} />}
            {text(c.name)}
          </span>],
          ["Source address", text(c.source_addr)],
          ["MAC address", text(c.mac)],
          ["Identity", text(c.identity)],
          ["Location", text(c.location)],
          ["Overall confidence", text(c.confidence)],
          ["Location observed", c.located_at ? formatTime(c.located_at) : "Unknown"],
          [c.device ? "Device tag IDs" : "Membership IDs", c.membership_at ? text(c.membership.join(", ") || "None") : "Unknown"],
          ["Membership observed", c.membership_at ? formatTime(c.membership_at) : "Unknown"],
        ]} />
        {!!notes.length && <ul className="list-disc space-y-1 pl-5 text-small">
          {notes.map((note) => <li key={note}>{text(gaps.get(note) ?? note.replaceAll("_", " "))}</li>)}
        </ul>}
        {c.ap_mac && <Facts items={[["Access point", text(c.ap_mac)], ["Wi-Fi network", text(c.essid)]]} />}
        {attachment && <Facts items={[[c.ap_mac ? "Access point uplink" : "Switch and port", text(attachment)]]} />}
        {!!c.parents.length && <div>
          <h3 className="font-medium">Reported parents, nearest first</h3>
          <ol className="list-decimal pl-5">
            {c.parents.map((hop) => <li key={hop.mac}>
              {hop.name && <>{text(hop.name)} · </>}{text(hop.mac)}{hop.port != null && ` · Port ${hop.port}`}{hop.port_name && <> · {text(hop.port_name)}</>}
            </li>)}
          </ol>
        </div>}
        {!!c.neighbours.length && <div>
          <h3 className="font-medium">Other devices sharing the port at query time</h3>
          <ul className="list-disc pl-5">
            {c.neighbours.map((d) => <li key={d.mac}>
              {d.name && <>{text(d.name)} · </>}{text(d.mac)}{d.device && " · UniFi device"}
            </li>)}
          </ul>
        </div>}
        {alert && <Facts items={[
          ["Network ID", text(c.network)],
          ["Policy revision", text(c.assignment)],
          ["Profile", c.refusal ? "Refused" : text(c.profile)],
          ["Assignment reason", reason ? text(assignmentReason(reason)) : "Not recorded"],
          ["Policy tags ($ctag)", text(c.ctags.join(", ") || (c.flags.includes("ctags_truncated") ? "Unknown" : "None"))],
        ]} />}
      </div>
    </Panel>
  );
}
