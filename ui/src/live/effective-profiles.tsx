import { useSettings } from "@/api/queries/core";
import type { ProfileDef } from "@/api/types";
import { encryptedDns } from "@/features/network/edge-dns";
import { TouchHint } from "../../console/hint";
import { AlertIcon } from "../../console/primitives";
import type { Go } from "../../console/routes";
import type { ClientEffectiveSummary } from "./client-model";
import { ProfileNames } from "./profile-label";

/** Whether no profile can be asked for by name, as the gateways have no hostname for it. */
export function useEncryptedDnsOff(): boolean {
  const { data } = useSettings();
  return data !== undefined && encryptedDns(data.settings) === null;
}

export function EncryptedDnsOffHint({ go }: Readonly<{ go: Go }>) {
  return (
    <p>
      No profile can be requested by name while encrypted DNS is off. To allow it,{" "}
      <a className="text-link" {...go.link("admin", undefined, undefined, undefined, "encrypted-dns-hostname")}>
        set an encrypted DNS hostname
      </a>
      .
    </p>
  );
}

/** The profiles of a client or a UniFi device in its list. A sign says what comes of several default ones. */
export function EffectiveProfiles({
  effective,
  groupProfiles,
  profiles,
  kind,
}: Readonly<{
  effective: ClientEffectiveSummary;
  /** Those that its UniFi groups give it. */
  groupProfiles: readonly string[];
  profiles: readonly ProfileDef[];
  kind: "client" | "device";
}>) {
  const conflict = effective.hasGroupConflict;
  const ids = conflict && effective.profileIds.length === 0 ? groupProfiles : effective.profileIds;
  const names = ids.length > 0 ? <ProfileNames ids={ids} profiles={profiles} /> : effective.tableText;
  if (!conflict) return names;
  return (
    <span className="profile-names with-sign">
      <ConflictSign effective={effective} kind={kind} />
      {names}
    </span>
  );
}

function ConflictSign({ effective, kind }: Readonly<{ effective: ClientEffectiveSummary; kind: "client" | "device" }>) {
  const encryptedOff = useEncryptedDnsOff();
  let result = `Choose one in the ${kind}’s settings.`;
  if (effective.ordinaryRefusal) {
    const named = effective.namedOnly && !encryptedOff;
    result = "Ordinary DNS is refused." + (named ? " DoH and DoT that name one of its profiles still work." : "");
  }
  const hint = `Conflicting default profiles. ${result}`;
  return (
    <TouchHint hint={hint}>
      <button type="button" title="" aria-label={hint} className="state amber">
        <AlertIcon severity="warning" size={16} />
      </button>
    </TouchHint>
  );
}
