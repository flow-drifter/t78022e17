// The alerts whose cause holds now, worked out from what the other areas say. Core raises each while its cause lasts,
// again after a person resolved it, and resolves it once the cause is gone.
import type { Core } from "../../core";
import { hash } from "../../ids";
import { referencesOf } from "../../references";
import { DAY, HOUR, iso, MINUTE } from "../../time";
import type { NewAlert } from "../alerts";
import { troubleOf, type Condition } from "../network/trouble";

/** An alert and since when its cause holds. */
export interface Standing extends NewAlert {
  since: number;
}

const nameOf = (entity: { id?: string; name?: string } | undefined, id: string) => entity?.name ?? id;
const textOf = (value: unknown, field: string) => {
  const found: unknown = value && typeof value === "object" ? Reflect.get(value, field) : undefined;
  return typeof found === "string" ? found : undefined;
};

/** A condition in the words of Core's alerts, and what to do about it. */
function conditionText(core: Core, { kind, key, detail }: Condition): [what: string, steps?: string] {
  const [subject = "", family = ""] = (key ?? "").split(/:(.*)/);
  switch (kind) {
    case "ssd_unavailable": return ["the SSD is unavailable"];
    case "diag_off_ssd": return [`diagnostics can't be written to its SSD and go to the gateway's own storage (${textOf(detail, "reason") === "unmounted" ? "the SSD isn't mounted" : "the SSD can't be used"})`];
    case "memory_low": return ["memory is low"];
    case "cold_unchecked": return [
      `it can't check names against bundle ${nameOf(core.config.bundles.get(key), key ?? "")}, and REFUSES those that may be blocked (its SSD is unavailable)`,
      "Devices get SERVFAIL for these names and ask again, so that no blocked name gets through. Names that a list in memory blocks, that a rule allows or that the edge answers itself work as ever. If it lasts, see whether the edge reaches core and has free space. Until then, allow a name that must work.",
    ];
    case "fw_catch_all": return [
      `${subject} (${family === "ipv6" ? "IPv6" : "IPv4"})'s catch-all isn't a Block All policy with action Reject`,
      `Add a Block All policy with action Reject for every connection state as the catch-all of ${subject}'s zone → External chain in the UniFi Network app.`,
    ];
    case "unifi_assignment": return ["its UniFi assignment expired; it refuses DNS"];
    case "unifi_controller": return [`its UniFi controller refuses the API key, or there is none (${key ?? "unauthorized"}): set a new key; it refuses DNS until a complete read`];
    case "unifi_assignment_conflict": return [subject === "tag"
      ? `UniFi device ${family}'s tags map to several profiles; it is refused`
      : `client ${family}'s UniFi groups map to several profiles, none its network's; it is refused`];
    default: return [kind.replaceAll("_", " ") + (key ? ` (${key})` : "")];
  }
}

function ofGateways(core: Core): Standing[] {
  return core.config.edges.list().flatMap(({ id: edge = "", name = edge }): Standing[] => {
    const gateway = core.world.gateways.find((g) => g.id === edge);
    if (!gateway) return [];
    if (!core.gatewayOnline(edge)) {
      const seen = core.lastSeen(edge) ?? core.startedAt;
      return [{ kind: "edge_offline", severity: "warning", title: `Edge ${name} is offline`, dedupe_key: `edge_offline:${edge}`, edge, since: seen + 5 * MINUTE, details: { edge, last_seen: iso(seen) } }];
    }
    const conditions = core.areas.network.conditions(edge).map((c): Standing => {
      const [what, steps] = conditionText(core, c);
      const kind = `edge_${c.kind}`;
      return {
        kind, severity: c.severity, title: `Edge ${name}: ${what}`, dedupe_key: [kind, edge, c.key].filter(Boolean).join(":"), edge, since: Date.parse(c.since),
        ...(c.kind === "cold_unchecked" ? { bundle: c.key } : {}),
        details: { edge, condition: c.kind, key: c.key, since: c.since, detail: c.detail, ...(steps ? { steps } : {}) },
      };
    });
    if (troubleOf(core, edge).guard?.state !== "not_installed") return conditions;
    const since = Math.max(gateway.connectedAt ?? 0, core.startedAt - 30 * HOUR);
    return [...conditions, { kind: "guard_missing", severity: "warning", title: `Picket Guard is not installed on ${name}`, dedupe_key: `guard_missing:${edge}`, edge, since, details: { edge, state: "not_installed" } }];
  });
}

/** Redirects in UniFi that the gateway couldn't take away after their network lost its profile. Core no longer waits for a deleted one. */
const ofRedirects = (core: Core): Standing[] => core.areas.network.unifi.left.filter((r) => r.why !== "remove_pending" && core.config.edges.has(r.edge)).map((r) => {
  const name = nameOf(core.config.edges.get(r.edge), r.edge);
  return {
    kind: "network_cleanup_failed", severity: "warning", title: `${name} couldn't remove an obsolete IPV4 DNS redirect`, dedupe_key: `network_cleanup_failed:${r.edge}:${r.network}:ipv4`, edge: r.edge, since: r.at,
    details: {
      edge: r.edge, network: r.network, family: "ipv4", marker: r.marker, rule_id: r.rule, code: "forbidden", reason: "UniFi denied permission to remove the IPv4 redirect.",
      steps: [`Verify UniFi controller write permissions for ${name}.`, `Check IPV4 redirect cleanup on network ${nameOf(core.world.networks.find((n) => n.id === r.network), "Guest lab")} in UniFi Policy Table.`],
    },
  };
});

/** Certificates in trust stores that expired, or expire soon. */
function ofCertificates(core: Core): Standing[] {
  return core.config["trust-stores"].list().flatMap(({ id, name, certificates }) => (certificates ?? []).flatMap((c): Standing[] => {
    const left = Date.parse(c.not_after) - core.now();
    if (left > 30 * DAY) return [];
    const fingerprint = "SHA256:" + hash(`certificate:${c.subject}:${c.not_before}`);
    const [verb, severity] = left > 0 ? ["expires", "warning"] as const : ["expired", "critical"] as const;
    const kind = `trust_store_certificate_${left > 0 ? "expiring" : "expired"}`;
    return [{
      kind, severity, title: `Trust store ${name}: certificate ${c.subject} ${verb} on ${c.not_after.slice(0, 10)}`,
      dedupe_key: `${kind}:${id}:${fingerprint}`, since: core.startedAt - 9 * DAY,
      details: {
        trust_store: id, trust_store_name: name, subject: c.subject, issuer: c.issuer, not_after: c.not_after, fingerprint,
        used_by: referencesOf(core, "trust_store", id).used_by.map(({ kind: of, id: user, name: title }) => ({ kind: of, id: user, name: title })),
      },
    }];
  }));
}

function ofProviders(core: Core): Standing[] {
  return core.config["feed-providers"].list().flatMap(({ id = "", name = id, enabled }): Standing[] => {
    const failing = core.areas.lists.state.providers.get(id)?.failing;
    // Core waits for an hour of failures before it says so.
    if (!failing || enabled === false || core.now() - failing.since < HOUR) return [];
    return [{
      kind: "feed_provider_down", severity: "warning", title: `Feed provider ${name}: every check is failing`, dedupe_key: `feed_provider_down:${id}`, feed_provider: id, since: failing.since + HOUR,
      details: { since: iso(failing.since), last_error: failing.error, plugin_in_place_of: null },
    }];
  });
}

function ofFeeds(core: Core): Standing[] {
  const { state } = core.areas.lists;
  return core.config.feeds.list().flatMap(({ id = "", name = id, provider = null, file, enabled }): Standing[] => {
    const known = state.feeds.get(id);
    if (!known || enabled === false) return [];
    const { fault, pending, foundAt, kept } = known;
    const out: Standing[] = [];
    const about = { feed: id, feed_provider: provider };
    if (fault && core.now() - fault.since >= HOUR) {
      const file_gone = fault.error.includes("no longer has");
      out.push({ ...about, kind: "feed_down", severity: "warning", title: `Feed ${name}: every check is failing`, dedupe_key: `feed_down:${id}`, since: fault.since + HOUR, details: { since: iso(fault.since), last_error: fault.error, file_gone, provider } });
    }
    if (pending?.row.status === "held") {
      const { row } = pending;
      const replay = row.gate === "parser_scope";
      const kind = replay ? "feed_parser_replay" : "feed_held";
      const title = replay ? `Feed ${name}: reading its file again waits for approval` : `Feed ${name}: a run was held by an update gate`;
      out.push({
        ...about, feed_provider: null, kind, severity: "warning", title, dedupe_key: `${kind}:${id}`, since: Date.parse(row.downloaded_at ?? iso(core.startedAt)),
        details: { run: row.id, status: "held", gate: row.gate, reason: row.error, added: row.added, removed: row.removed, ...(replay && row.parse?.replay ? { changes: row.parse.replay } : {}) },
      });
    }
    // New feeds wait until somebody puts them into a bundle or decides to keep them out.
    if (foundAt !== undefined && !kept && provider && state.bundlesOf(id).length === 0) {
      out.push({ ...about, kind: "feed_added", severity: "info", title: `New feed ${name}: review it for bundles`, dedupe_key: `feed_added:${id}`, since: foundAt, details: { provider, file: file ?? null } });
    }
    return out;
  });
}

const ofBundles = (core: Core): Standing[] => core.config.bundles.list().flatMap(({ id = "", name = id }): Standing[] => {
  const failed = core.areas.lists.state.builds.get(id)?.failed;
  if (!failed) return [];
  return [{
    kind: "bundle_build_failed", severity: "warning", title: `Bundle ${name} failed to build; the previous build is retained`, dedupe_key: `bundle_build_failed:${id}`, bundle: id, since: failed.at,
    details: { bundle: id, error: failed.error, previous: "version" },
  }];
});

const ofPlugins = (core: Core): Standing[] => core.areas.system.plugins().flatMap(({ module, waiting, providers, kind, off, uploaded_at }): Standing[] => {
  if (!waiting || off || providers.length === 0) return [];
  const what = kind === "lookup" ? "lookup provider" : "feed provider";
  return [{
    kind: "plugin_missing", severity: "warning", title: `Plugin ${module} can't run: ${providers.length} ${what}${providers.length === 1 ? " waits" : "s wait"} for it`, dedupe_key: `plugin_missing:${module}`,
    since: Math.max(Date.parse(uploaded_at), core.startedAt - 30 * HOUR), details: { module, reason: waiting, count: providers.length, providers },
  }];
});

/** So many crashes in a row hold a plugin's lookups back. */
const CRASHES = 10;
const ofCrashing = (core: Core): Standing[] => core.areas.system.plugins().flatMap(({ module, name, process, providers }): Standing[] => {
  if (!process || process.crashes < CRASHES || providers.length === 0) return [];
  const wait = providers.length === 1 ? "1 lookup provider waits" : `${providers.length} lookup providers wait`;
  return [{
    kind: "plugin_crashing", severity: "warning", title: `Plugin ${name ?? module} has crashed ${process.crashes} times: ${wait} for it`, dedupe_key: `plugin_crashing:${module}`,
    since: core.startedAt - 2 * HOUR,
    details: {
      module, crashes: process.crashes, count: providers.length, providers: providers.map((p) => ({ id: p.id, name: p.name })), lookups_waiting: 1_240, asked_again_at: iso(core.startedAt + 4 * MINUTE),
      steps: [
        "After each crash Picket waits 5 minutes before it asks the plugin again. Until then new names aren't looked up with its providers.",
        "Look for the cause in the plugin's log in Diagnostics.",
        "Upload a version of the plugin that doesn't crash, or switch the plugin off until there is one.",
      ],
    },
  }];
});

const ofLookups = (core: Core): Standing[] => core.config["lookup-providers"].list().flatMap(({ id = "", name = id }): Standing[] => {
  const trouble = core.areas.dns.lookups.troubleOf(id);
  if (!trouble) return [];
  const retry = trouble.retryAt === null ? null : iso(trouble.retryAt);
  const open = trouble.state === "breaker_open";
  const since = core.startedAt - 25 * MINUTE;
  const down: Standing = {
    kind: "lookup_provider_down", severity: "warning", title: `Lookup provider ${name} is down`, dedupe_key: `lookup_provider_down:${id}`, since,
    details: {
      provider: id, breaker_open: open, breaker_open_on_core: open, breaker_open_on_edges: [], paused: !open, paused_on_core: !open, paused_on_edges: [],
      refused_on_core: trouble.state === "refused", refused_on_edges: [], paused_until: open ? null : retry, retry_at: retry, plugin_error: null,
    },
  };
  if (trouble.state !== "invalid_credentials") return [down];
  return [down, {
    kind: "lookup_provider_auth_failed", severity: "warning", title: `Lookup provider ${name} credentials failed`, dedupe_key: `lookup_provider_auth_failed:${id}`, since,
    details: { provider: id, failed_on_core: true, failed_on_edges: [], retry_at: retry },
  }];
});

export const standing = (core: Core): Standing[] =>
  [ofGateways, ofRedirects, ofCertificates, ofProviders, ofFeeds, ofBundles, ofPlugins, ofCrashing, ofLookups, (c: Core) => c.areas.lists.alerts()].flatMap((of) => of(core));
