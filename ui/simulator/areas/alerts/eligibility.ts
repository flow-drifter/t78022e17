// Whether a temporary allow can lift a logged block, as the query's page says and Core checks again when it is asked for.
import { parseCoreDuration } from "../../../src/lib/duration";
import type { Core } from "../../core";
import type { Schemas } from "../../routes";
import { DAY } from "../../time";
import type { Query } from "../traffic/queries";

/** The most a gateway takes (crates/picket-api/src/edge_limits.rs). */
const LONGEST_S = (3 * DAY) / 1000;

function refusalOf(core: Core, q: Query): string | undefined {
  const profile = core.config.profiles.get(q.access.profile);
  const gateway = core.world.gateways.find((g) => g.id === q.edge);
  if (q.decision !== "block") return "the record is not a block with a block id: there is nothing to lift";
  if (!profile) return `profile "${q.access.profile ?? ""}" no longer exists`;
  if (!gateway?.controller) return "the gateway has no configured UniFi controller; temporary allows require an active UniFi assignment";
  if (!q.device) return "the blocked query has no verified device MAC address";
  if (q.device.id === gateway.device) return "the query is the gateway's own: a temporary allow is for a device behind it";
  if (core.areas.network.accessOf(q.device).profile !== profile.id) return `device "${q.device.mac}" is no longer authorised for profile "${profile.id ?? ""}"`;
  if (!parseCoreDuration(profile.temporary_allows?.max_duration ?? "1d")) {
    return `profile "${profile.id ?? ""}" doesn't permit temporary allows: the edge would revoke the allow at its next check`;
  }
  return undefined;
}

export function allowEligibility(core: Core, q: Query): Schemas["TemporaryAllowEligibility"] {
  const reason = refusalOf(core, q);
  if (reason) return { eligible: false, reason, governing_profiles: [], max_duration_s: null, limiting_profile: null, limiting_profile_name: null };
  const { id = "", name = "", temporary_allows } = core.config.profiles.get(q.access.profile) ?? {};
  const most = parseCoreDuration(temporary_allows?.max_duration ?? "1d") ?? 0;
  const limited = most < LONGEST_S;
  return {
    eligible: true, reason: null, governing_profiles: [{ id, name, max_duration_s: most }], max_duration_s: most,
    limiting_profile: limited ? id : null, limiting_profile_name: limited ? name : null,
  };
}
