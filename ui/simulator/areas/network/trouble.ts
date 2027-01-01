// What each gateway of the samples reports of itself: what is wrong, its guard, and what it did lately.
import type { Core } from "../../core";
import { EDGE_ANNEX, EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, EDGE_WAREHOUSE, hash } from "../../ids";
import type { Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../../time";
import { BUNDLE, DEVICE, GROUP, PROFILE } from "../../world";

/** A condition as a gateway reports it, with the severity of its alert. */
export interface Condition {
  kind: string;
  key: string | null;
  since: string;
  detail: unknown;
  severity: "critical" | "warning";
}

export interface Trouble {
  conditions?: Condition[];
  guard?: Schemas["GuardStatus"];
  external?: Schemas["ExternalHealthEntry"][];
  accessPoints?: Record<string, Schemas["ApGuardResult"]>;
  events?: Schemas["EventView"][];
  update?: Schemas["UpdateRecord"];
  diagnostics?: Schemas["DiagLog"];
  /** Records it dropped, and what still waits to be sent. */
  logs?: { dropped: Record<string, number>; waiting: number };
  held?: Schemas["EdgeConfigHeld"];
  waiting?: Schemas["AssignmentWaiting"];
  /** The bundle it can't put into service. */
  failing?: { bundle: string; stage: string; reason: string };
  notLoaded?: Schemas["NotLoadedPart"][];
  clientsLeftOut?: number;
}

const unknownGuard: Schemas["GuardStatus"] = { state: "unknown", installed: null };
const HELD = "its bundles take 604 MiB of memory, more than its budget of 512 MiB";

function guard(core: Core, state: "ok" | "repaired" | "failed", more: Partial<Schemas["GuardStatus"]> = {}): Schemas["GuardStatus"] {
  return {
    state, installed: true, mode: "enforce", version: core.world.gateways[0]?.version ?? null, checked_at: iso(core.now() - MINUTE), repair_count: 0, repaired_issues: [],
    failures: [], last_repair_at: null, summary: "egress guard check passed", ...more,
  };
}

const external = (core: Core, name: string, status: Schemas["ExternalHealthStatus"], summary: string, ago = MINUTE): Schemas["ExternalHealthEntry"] =>
  ({ name, status, summary, version: name === "picket-unifi-guard" ? (core.world.gateways[0]?.version ?? null) : null, checked_at_unix: Math.floor((core.now() - ago) / SECOND), max_age_secs: 900 });

const at = (core: Core, ago: number) => iso(core.startedAt - ago);
const deployed = (core: Core, ago: number): Schemas["ApGuardResult"] =>
  ({ state: "deployed", at: at(core, ago), version: core.world.gateways[0]?.version, blake3: hash("access point guard"), error: null });

function home(core: Core): Trouble {
  const full = core.sample === "full";
  const condition = (ago: number, change: "opened" | "cleared", kind: string, key: string | null, detail: unknown = null): Schemas["EventView"] =>
    ({ at: at(core, ago), kind: "condition", detail: { change, kind, key, detail } });
  const rare: Schemas["EventView"][] = [
    { at: at(core, 3 * DAY), kind: "activation_failed", detail: { bundle: BUNDLE.block, head: hash("bundle:failed"), stage: "fetch", reason: "the download ended early" } },
    { at: at(core, 3 * DAY - MINUTE), kind: "activation_reverted", detail: { target: hash("config:failed"), reason: "the download ended early" } },
    { at: at(core, 4 * DAY), kind: "tls_version_refused", detail: { device: DEVICE.kidsConsole, listener: "dot", offered: "TLS 1.2" } },
    { at: at(core, 5 * DAY), kind: "panic", detail: { task: "upstream health", message: "overflow when subtracting durations" } },
  ];
  return {
    guard: guard(core, "ok"),
    external: [external(core, "picket-unifi-guard", "ok", "egress guard check passed"), ...(full ? [external(core, "resolver-reachable", "stale", "health check report is stale (max age 900s)", HOUR)] : [])],
    accessPoints: {
      [DEVICE.accessPoint]: deployed(core, 2 * DAY),
      ...(full ? { "02:00:00:03:00:1a": { state: "failed" as const, at: at(core, 3 * HOUR), version: core.world.gateways[0]?.version, error: "SSH connection refused" } } : {}),
    },
    events: [
      condition(6 * HOUR, "cleared", "upstream_down", GROUP.quad9),
      condition(6 * HOUR + 4 * MINUTE, "opened", "upstream_down", GROUP.quad9, "every server timed out"),
      { at: at(core, 26 * HOUR), kind: "rules_repaired", detail: { rules: 2, chain: "PICKET_DNS" } },
      { at: at(core, 2 * DAY), kind: "update_ok", detail: { version: core.world.gateways[0]?.version } },
      ...(full ? rare : []),
    ],
    update: { at: at(core, 2 * DAY), outcome: "ok", result_id: hash("update:home").slice(0, 16), stage: null, version: core.world.gateways[0]?.version },
    clientsLeftOut: full ? 12 : 0,
  };
}

function warehouse(core: Core): Trouble {
  const since = at(core, 5 * HOUR);
  const warning = (kind: string, key: string | null, detail: unknown = null): Condition => ({ kind, key, since, detail, severity: "warning" });
  return {
    conditions: [
      warning("ssd_unavailable", null, "unmounted"),
      warning("diag_off_ssd", null, { reason: "unmounted" }),
      warning("memory_low", null, 468_713_472),
      warning("cold_unchecked", BUNDLE.block),
      { kind: "fw_catch_all", key: "br0:ipv4", since, detail: "missing", severity: "critical" },
    ],
    guard: guard(core, "failed", { failures: ["ipv4: the DNS redirect of br0 is missing", "the boot script isn't installed"], summary: "egress guard check failed", repair_count: 4, last_repair_at: at(core, 3 * HOUR) }),
    external: [external(core, "picket-unifi-guard", "failed", "egress guard check failed")],
    events: [
      { at: at(core, 2 * HOUR), kind: "activation_failed", detail: { bundle: BUNDLE.block, head: hash("bundle:failed"), stage: "load", reason: "no usable SSD" } },
      { at: at(core, 5 * HOUR), kind: "update_failed", detail: { version: core.world.gateways[0]?.version, stage: "health", reason: "the new release didn't answer DNS" } },
    ],
    update: { at: at(core, 5 * HOUR), outcome: "failed", result_id: hash("update:warehouse").slice(0, 16), stage: "health", version: core.world.gateways[0]?.version },
    diagnostics: { destination: "journal", reason: "unmounted", lost: 3 },
    logs: { dropped: { evicted: 412 }, waiting: 6_400_000 },
    held: { reason: "over_budget", message: HELD },
    waiting: { profiles: [PROFILE.media], reason: HELD, previous_until: iso(core.now() + 9 * HOUR) },
    failing: { bundle: BUNDLE.block, stage: "load", reason: "no usable SSD" },
    notLoaded: [{ component: "bundle", id: BUNDLE.block, reason: "storage_unavailable" }],
  };
}

function annex(core: Core): Trouble {
  const since = at(core, 6 * HOUR);
  const refused = core.areas.network.unifi.controllers.get(EDGE_ANNEX)?.refusedSince !== undefined;
  return {
    conditions: !refused ? [] : [
      { kind: "unifi_assignment", key: "expired", since, detail: null, severity: "critical" },
      { kind: "unifi_controller", key: "unauthorized", since: at(core, 30 * HOUR), detail: "the controller answered 401 to the API key", severity: "warning" },
    ],
    guard: guard(core, "repaired", { repaired_issues: ["boot script restored"], repair_count: 1, last_repair_at: at(core, 5 * HOUR), summary: "egress guard repaired" }),
    external: [external(core, "picket-unifi-guard", "repaired", "egress guard repaired")],
  };
}

/** What the gateway reports that isn't in order, and its guard. */
export function troubleOf(core: Core, edge: string): Trouble {
  if (!core.gatewayOnline(edge)) return { guard: unknownGuard, ...(edge === EDGE_CABIN ? { logs: { dropped: {}, waiting: 0 } } : {}) };
  switch (edge) {
    case EDGE_HOME: return home(core);
    case EDGE_OFFICE: return { guard: { state: "not_installed", installed: false } };
    case EDGE_WAREHOUSE: return warehouse(core);
    case EDGE_ANNEX: return annex(core);
    default: return { guard: unknownGuard };
  }
}

/** What a gateway says is wrong now: of itself, and the clients and devices whose groups give them several profiles. */
export function conditionsOf(core: Core, edge: string): Condition[] {
  const conflicts = core.world.devices.filter((d) => d.edge === edge && d.profiles.length > 1 && core.areas.network.unifi.controllers.has(edge));
  return [
    ...(troubleOf(core, edge).conditions ?? []),
    ...conflicts.map((d): Condition => ({
      kind: "unifi_assignment_conflict", key: `${d.equipment ? "tag" : "group"}:${d.mac}`, since: at(core, 20 * HOUR), severity: "warning",
      detail: { profiles: d.profiles, profile_count: d.profiles.length },
    })),
  ];
}
