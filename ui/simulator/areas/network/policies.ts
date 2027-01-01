// The networks' DNS redirects and destination policies, as `GET unifi/network-policies` lists them, and their saves.
import type { Core } from "../../core";
import { hash } from "../../ids";
import { found, notFound, Refusal, type Schemas } from "../../routes";
import { iso, MINUTE, SECOND } from "../../time";
import type { Network } from "../../world";
import { groupBy, isDefaultPolicy, samePolicy, type LeftRedirect } from "./unifi";

type Row = Schemas["PolicyRow"];
type PolicyDef = Schemas["NetworkPolicy"];
type Nat = Schemas["NatResult"];

const GUEST_ENFORCE =
  "Enforce can't work on a guest network in UniFi's Hotspot zone: UniFi checks a guest's sign-in only after its firewall policies, and Picket would let traffic through before that check. Use Monitor or Off, or move the network to another zone in UniFi. Guests have no internet access while a block covers the network.";
const LEFT = {
  remove_pending: "its network has no DNS profile any more: its edge removes it",
  released: "changed outside Picket: Picket no longer changes or removes it",
  unproven: "ownership has not been verified on the current controller",
} as const;

/** What can be wrong with a redirect, by the number of a network of the full sample. */
const RARE_NAT = new Map<number, Partial<Nat>>([
  [13, { state: "conflict", conflicts: ["an administrator's rule"], error: { code: "conflict", detail: "another port-53 rule covers the same network" } }],
  [14, { state: "missing" }],
  [15, { state: "accepted" }],
  [16, { state: "failed", error: { code: "timeout", detail: "the controller didn't answer within 10 s" } }],
  [17, { state: "no_target", target: null }],
  [18, { state: "unsupported", error: { code: "unsupported", detail: "the controller has no NAT rule endpoint" } }],
  [19, { state: "verified", drift: true }],
]);
/** The network whose redirect was gone for a while. */
const REPAIRED = 20;
const RARE_DESTINATION = new Map<number, Pick<Schemas["FamilyStatus"], "destination" | "destination_reason">>([
  [10, { destination: "no_block", destination_reason: "no UniFi policy blocks the network's destinations" }],
  [22, { destination: "partial", destination_reason: "the block covers new connections only" }],
  [23, { destination: "unavailable", destination_reason: "source set S: read:no_set" }],
]);

const vpnPurposes = new Set(["remote-user-vpn", "site-vpn", "vpn-client"]);
const isVpn = (n: Network) => vpnPurposes.has(n.purpose);
const unifiOf = (core: Core) => core.areas.network.unifi;

/** The number of a network among the full sample's many; -1 for one with a name of its own. */
function floorOf(core: Core, n: Network): number {
  if (core.sample !== "full") return -1;
  const number = /^Floor (\d+)/.exec(n.name)?.[1];
  return number === undefined ? -1 : Number(number);
}

const savedOf = (core: Core, edge: string): PolicyDef[] => core.config.edges.get(edge)?.unifi?.networks ?? [];

function target(core: Core, n: Network): string | null {
  const address = n.tunnel ? core.world.networks.find((x) => x.edge === n.edge && !isVpn(x))?.subnet : n.subnet;
  return address ? `${address.split("/")[0]}:${core.settings.edge_dns?.port ?? 53}` : null;
}

function natOf(core: Core, n: Network, generation: string): Nat {
  const rare = RARE_NAT.get(floorOf(core, n));
  const at = unifiOf(core).readAt(n.edge) ?? core.now();
  const repaired = floorOf(core, n) === REPAIRED ? {
    detected_at: iso(at - 50 * MINUTE), unprotected_from: iso(at - 52 * MINUTE), protected_at: iso(at - 49 * MINUTE), verified_at: iso(at - 49 * MINUTE),
    fully_verified: true, uninterrupted_protection: false, generation,
  } : null;
  return {
    key: hash(`nat:${n.edge}:${n.id}`), generation, network: n.id, family: "ipv4", state: "verified", at: Math.floor(at / SECOND), target: target(core, n),
    rule_id: hash(`rule:${n.id}`).slice(0, 24), rule_description: `PicketEdge:DNS:${n.name}:IPv4`, marker: null, conflicts: [], drift: false, error: null, repaired, ...rare,
  };
}

function statusOf(core: Core, n: Network, p: { policy: PolicyDef; redirect: boolean; generation: string }): Schemas["NetworkStatus"] {
  const floor = floorOf(core, n);
  const mode = p.policy.destination ?? "off";
  const destination = mode === "off" ? { destination: "off" as const, destination_reason: null } : (RARE_DESTINATION.get(floor) ?? { destination: "active" as const, destination_reason: null });
  const redirected = n.purpose === "guest" ? "redirect_after_sign_in" as const : "redirect" as const;
  const lost = RARE_NAT.get(floor)?.state === "missing";
  return {
    network: n.id, generation: p.generation, interface: n.tunnel?.interface ?? `br${n.vlan ?? 0}`, ingress_reason: null, redirect: p.redirect, destination: mode,
    families: (["ipv4", "ipv6"] as const).map((family) => {
      const v4 = family === "ipv4";
      const wanted = v4 ? redirected : "reject" as const;
      const dns = lost && v4 ? "missing" as const : wanted;
      return {
        family, ...destination, dns: p.redirect ? dns : "off" as const,
        dns_reason: lost && v4 ? "the redirect isn't proven to reach the current listener yet" : null, target: v4 && p.redirect ? target(core, n) : null,
      };
    }),
  };
}

const leftNat = (r: LeftRedirect): Nat => ({
  state: "cleanup_pending", key: hash(`nat:${r.edge}:${r.network}`), generation: r.generation, network: r.network, family: "ipv4", rule_id: r.rule, marker: r.marker,
  rule_description: null, at: Math.floor(r.at / SECOND), conflicts: [], drift: false, error: { code: r.why, detail: LEFT[r.why] }, repaired: null, target: null,
});

/** Why Core takes no policy for a network, except to turn off one it has. */
function unfit(core: Core, edge: string, n: Network | undefined, saved: boolean): Pick<Row, "editable" | "off_only" | "reason"> {
  const unifi = unifiOf(core);
  const offOnly = (why: string) => ({ editable: saved, off_only: saved, reason: saved ? `${why}: its policy can only be turned off` : why });
  if (!unifi.controllers.has(edge)) return { editable: false, off_only: false, reason: "the edge has no UniFi controller" };
  if (unifi.readAt(edge) === undefined) return offOnly("no complete read of the edge's controller yet");
  if (!n) return { editable: true, off_only: true, reason: "the network isn't in the edge's latest read: its policy can only be turned off" };
  if (n.disabled) return offOnly("the network is disabled in UniFi");
  if (isVpn(n)) return offOnly("Picket can't limit the destinations of a VPN network");
  return { editable: true, off_only: false, reason: null };
}

function rowOf(core: Core, edge: string, network: string): Row {
  const unifi = unifiOf(core);
  const n = unifi.network(edge, network);
  const generation = unifi.controllers.get(edge)?.generation ?? null;
  const policy: PolicyDef = {
    network, destination: "off", add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false,
    ...savedOf(core, edge).find((p) => p.network === network),
  };
  const own = unifi.ownBinding(edge, network);
  const redirect = own !== undefined && n !== undefined && (n.vpn !== undefined || !isVpn(n));
  const suspended = unifi.suspended(edge, policy);
  const since = Math.max(own?.updatedAt ?? 0, unifi.approvedAt(edge, network), unifi.controllers.get(edge)?.firstRead ?? 0);
  // What a gateway says counts only for the controller and the settings in force.
  const reported = n !== undefined && generation !== null && !n.disabled && unifi.readAt(edge) !== undefined && (since < core.startedAt || unifi.reached(edge, since));
  const inForce = suspended ? { network, destination: "off" as const } : policy;
  const said = reported && (redirect || !isDefaultPolicy(inForce));
  const nat = redirect && reported ? [natOf(core, n, generation)] : [];
  return {
    edge, generation, network, name: n?.name ?? null, policy, redirect, suspended, ...unfit(core, edge, n, !isDefaultPolicy(policy)),
    enforce_warning: n?.purpose === "guest" ? GUEST_ENFORCE : null,
    nat: [...nat, ...unifi.left.filter((r) => r.edge === edge && r.network === network).map(leftNat)],
    status: said ? statusOf(core, n, { policy: inForce, redirect, generation }) : null,
    status_at: said ? iso(core.lastSeen(edge) ?? core.now()) : null,
  };
}

/** Every network with its policy and redirect, and every redirect that is still to be removed. */
export function policyRows(core: Core, edge: string | undefined): Row[] {
  if (edge !== undefined && !core.config.edges.has(edge)) throw notFound("edge");
  const unifi = unifiOf(core);
  const rows: Row[] = [];
  const seen = new Set<string>();
  for (const id of core.config.edges.ids()) {
    if (edge !== undefined && id !== edge) continue;
    const listed = unifi.readAt(id) === undefined ? [] : core.world.networks.filter((n) => n.edge === id).map((n) => n.id);
    for (const network of new Set([...listed, ...savedOf(core, id).map((p) => p.network)])) {
      seen.add(`${id}/${network}`);
      rows.push(rowOf(core, id, network));
    }
  }
  const left = unifi.left.filter((r) => (edge === undefined || r.edge === edge) && !seen.has(`${r.edge}/${r.network}`));
  for (const [name, redirects] of groupBy(left, (r) => `${r.edge}/${r.network}`)) {
    const [owner = "", network = ""] = name.split("/");
    rows.push({
      edge: owner, generation: unifi.controllers.get(owner)?.generation ?? null, network, name: null, policy: { network, destination: "off" }, redirect: false,
      editable: false, off_only: false, enforce_warning: null, suspended: null, status: null, status_at: null, nat: redirects.map(leftNat),
      reason: "no edge redirects this network now; its edge removes the rules it can prove Picket's, and the rest need removing in UniFi and dismissing",
    });
  }
  return rows;
}

const conflict = (code: string, message: string) => new Refusal(409, code, message);

function checkPolicy(core: Core, { edge, generation, policy, base }: Schemas["NetworkPolicyBody"]) {
  const unifi = unifiOf(core);
  if (!core.config.edges.has(edge)) throw new Refusal(422, "invalid", `edge: no edge "${edge}"`);
  const controller = unifi.controllers.get(edge);
  if (!controller) throw conflict("no_controller", `edge "${edge}" has no UniFi controller`);
  if (controller.generation !== generation) throw conflict("controller_changed", "the controller changed since the policy was read: read it again");
  if (policy.confirm_before_answer && policy.add_entries === false) throw new Refusal(422, "invalid", "policy.confirm_before_answer: requires add_entries");
  if (!isDefaultPolicy(policy)) {
    if (unifi.readAt(edge) === undefined) throw conflict("no_snapshot", `no complete read of edge "${edge}"'s controller yet`);
    const n = unifi.network(edge, policy.network);
    if (!n) throw conflict("object_missing", `the edge's controller has no network "${policy.network}": its policy can only be turned off`);
    if (n.disabled) throw conflict("network_disabled", `network "${n.id}" is disabled or a WAN: it serves no clients`);
    if (isVpn(n)) throw conflict("network_routed", `network "${n.id}" is a VPN: Picket can't limit its destinations`);
  }
  const stored = savedOf(core, edge).find((p) => p.network === policy.network) ?? { network: policy.network };
  if (!samePolicy(stored, base)) throw conflict("intent_changed", "this network's policy changed since it was read: read it again and save on what it holds now");
}

export function savePolicy(core: Core, body: Schemas["NetworkPolicyBody"]): Row {
  checkPolicy(core, body);
  const { edge, generation, policy } = body;
  const unifi = unifiOf(core);
  const others = savedOf(core, edge).filter((p) => p.network !== policy.network);
  const networks = isDefaultPolicy(policy) ? others : [...others, policy];
  core.config.edges.save({ ...core.config.edges.intent(edge), id: edge, unifi: { networks } });
  unifi.approve(edge, generation, policy);
  core.rollout.publish();
  unifi.announce(edge);
  return rowOf(core, edge, policy.network);
}

export function dismissRedirect(core: Core, marker: string) {
  const unifi = unifiOf(core);
  const left = found(unifi.left.find((r) => r.marker === marker), "rule to clean up");
  if (left.why === "remove_pending") {
    throw conflict("still_owned", "Picket proves this rule its own under the controller in force: take the network's DNS profile away and its edge removes it (or delete it in UniFi)");
  }
  unifi.left = unifi.left.filter((r) => r !== left);
  core.areas.alerts.clear(`network_cleanup_failed:${left.edge}:${left.network}:ipv4`);
}
