// The routes of upstreams, upstream groups and forward zones.
import type { UpstreamDef, UpstreamGroupDef } from "../../../src/api/types";
import core from "../../../src/test/fixtures/core.json";
import { DEFAULTS, NetStore, viewOf } from "../../../src/test/net-model";
import { isIpAddress } from "../../../src/lib/ip";
import type { Core } from "../../core";
import { entityRoutes, type Hooks } from "../../entities";
import { found, invalid, type Routes, type Schemas } from "../../routes";

const DNS_NAME = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/i;
/** What stands for a local network here: the private ranges, and those kept for documentation. */
const LOCAL = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|::1$|f[cd]|2001:db8:)/i;

const isPlainDns = (u: UpstreamDef | undefined) => u?.protocol === "udp" || u?.protocol === "tcp";

/** Refuses a field that the definition doesn't have. */
function knownFields(kind: "upstream" | "group", entity: string, id: string, def: object, managed: readonly string[]) {
  const unknown = Object.keys(def).find((k) => !managed.includes(k) && !Object.hasOwn(DEFAULTS[kind], k));
  if (unknown) throw invalid(entity, id, unknown, `${kind}: unknown field "${unknown}"`);
}

function checkTransport(id: string, u: UpstreamDef) {
  const refuse = (field: string, code: string, message: string) => invalid("upstream", id, field, message, code);
  if (isPlainDns(u)) {
    if (!LOCAL.test(u.ip ?? "")) throw refuse("ip", "plain_public", "udp and tcp upstreams only go to private or loopback IPs");
  } else if (!DNS_NAME.test(u.tls_host ?? "")) {
    throw refuse("tls_host", "tls_host_missing", "DoT and DoH upstreams need a TLS host name");
  }
  if (u.path && u.protocol !== "doh") throw refuse("path", "path_not_doh", "only DoH upstreams have a path");
  if (u.path && !u.path.startsWith("/")) throw refuse("path", "bad_path", "the DoH path must start with / (default /dns-query)");
}

function checkUpstream(core: Core, next: UpstreamDef, before: UpstreamDef | undefined): UpstreamDef {
  const id = next.id ?? "";
  const refuse = (field: string, code: string, message: string) => invalid("upstream", id, field, message, code);
  if (before?.owner) throw refuse("id", "owned_member", `${id} is a member of a group's preset: change the group`);
  if (id.includes("--")) throw refuse("id", "bad_id", `"${id}": -- is kept for a group's own members`);
  knownFields("upstream", "upstream", id, next, ["id", "name", "preset", "owner", "proxy"]);
  const view = viewOf("upstream", next);
  if (view.preset_problem) throw refuse("preset", "bad_preset", view.preset_problem);
  const u = view.effective as UpstreamDef;
  if (!u.operator?.trim()) throw refuse("operator", "operator_missing", "set the operator who runs this upstream (cloudflare, quad9, lan, …)");
  if (!isIpAddress(u.ip ?? "") || u.ip === "0.0.0.0" || u.ip === "::") throw refuse("ip", "bad_ip", "an upstream needs an IP (it is never resolved)");
  if (!u.port) throw refuse("port", "range", "the port can't be 0");
  checkTransport(id, u);
  if (u.trust_store && !core.config["trust-stores"].has(u.trust_store)) throw refuse("trust_store", "unknown_trust_store", `trust store "${u.trust_store}" doesn't exist`);
  return next;
}

function checkGroup(core: Core, next: UpstreamGroupDef): UpstreamGroupDef {
  const id = next.id ?? "";
  const refuse = (field: string, code: string, message: string) => invalid("upstream_group", id, field, message, code);
  if (id.includes("--")) throw refuse("id", "bad_id", `"${id}": -- is kept for a group's own members`);
  knownFields("group", "upstream_group", id, next, ["id", "name", "preset", "members", "proxy", "system"]);
  const view = viewOf("group", next);
  if (view.preset_problem) throw refuse("preset", "bad_preset", view.preset_problem);
  const { upstreams } = core.config;
  for (const member of next.upstreams ?? []) {
    const u = upstreams.get(member);
    if (!u) throw refuse("upstreams", "unknown_upstream", `upstream "${member}" doesn't exist`);
    if (u.owner) throw refuse("upstreams", "owned_member", `${member} is a member of another group's preset`);
  }
  const all = (view.effective as UpstreamGroupDef).upstreams ?? [];
  if (all.length === 0) throw refuse("upstreams", "no_upstreams", "a group needs at least one upstream");
  // A member that the preset gives is encrypted.
  const plain = all.filter((member) => isPlainDns(upstreams.get(member)));
  if (plain.length > 0 && plain.length < all.length) throw refuse("upstreams", "mixed_protocols", "a group's upstreams are all plain (udp, tcp) or all encrypted (DoT, DoH)");
  if (next.proxy && !core.config.proxies.has(next.proxy)) throw refuse("proxy", "unknown_proxy", "The selected proxy does not exist.");
  if (next.proxy && plain.length > 0) throw refuse("proxy", "proxy_plain", "only DoT and DoH upstreams can go through a proxy");
  return next;
}

/** The saves of these change which checks can run, so their answers carry the configuration's warnings. */
export const warnings = (core: Core): Partial<Schemas["Outcome"]> => ({ warnings: core.areas.system.issues() });

const zoneHooks: Hooks<"forward-zones"> = {
  check: (core, next) => {
    const id = next.id ?? "";
    const zone = (next.zone ?? "").trim().toLowerCase().replace(/\.$/, "");
    const refuse = (field: string, code: string, message: string) => invalid("forward_zone", id, field, message, code);
    if (!DNS_NAME.test(zone)) throw refuse("zone", "bad_zone", "a zone is a DNS name, such as home.example or 2.0.192.in-addr.arpa");
    if (!core.config["upstream-groups"].has(next.group ?? "")) throw refuse("group", "unknown_upstream_group", `no upstream group "${next.group}"`);
    return { ...next, zone, fallback: next.fallback ?? "none" };
  },
  outcome: warnings,
};

/** A member that a preset gives has a view like any upstream, and says whose it is. */
function upstreamView(core: Core, id: string): Schemas["View"] {
  const own = core.config.upstreams.view(id);
  if (own) return own;
  const owner = core.config["upstream-groups"].intent(core.config.upstreams.get(id)?.owner ?? "");
  return found(owner && new NetStore([], [owner]).upstreamView(id), "upstream");
}

export const serverRoutes = {
  ...entityRoutes("upstreams", { check: checkUpstream, outcome: warnings }),
  ...entityRoutes("upstream-groups", {
    check: checkGroup,
    outcome: warnings,
    shown: (_core, group) => {
      // Only a view has every member that the preset offers.
      const entity = { ...group };
      Reflect.deleteProperty(entity, "preset_members");
      return entity;
    },
  }),
  ...entityRoutes("forward-zones", zoneHooks),
  "GET /upstreams/{id}/resolved": (core, { path }) => upstreamView(core, path.id),
  "GET /upstream-groups/{id}/resolved": (core, { path }) => found(core.config["upstream-groups"].view(path.id), "upstream group"),
  "POST /upstream-drafts/resolve": (core, { body }) => core.config.upstreams.draft(body),
  "POST /upstream-group-drafts/resolve": (core, { body }) => core.config["upstream-groups"].draft(body),
  "GET /upstream-presets": () => core["/upstream-presets"],
  "GET /upstream-group-presets": () => core["/upstream-group-presets"],
} satisfies Partial<Routes>;
