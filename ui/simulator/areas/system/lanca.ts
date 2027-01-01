// The LAN CA: its root, a rotation to the next one, and what the gateways' DNS listeners serve. And the settings'
// routes, whose answers have both.
import type { Core } from "../../core";
import { EDGE_OFFICE, sorted } from "../../ids";
import { found, Refusal, type Routes, type Schemas } from "../../routes";
import { iso, SECOND } from "../../time";
import { LAN_ROOTS } from "./sample-certificates";

const REISSUE_MS = 4 * SECOND;
const ZONE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

export class LanCa {
  #rotations = 0;
  #createdAt: number;
  /** The root that each gateway's certificates come from. Without an entry it is the first one. */
  readonly #served = new Map<string, string>();

  constructor(installedAt: number) {
    this.#createdAt = installedAt;
  }

  get root() {
    return found(LAN_ROOTS[this.#rotations % LAN_ROOTS.length], "root");
  }

  rotate(core: Core) {
    const previous = this.root.fingerprint;
    this.#rotations += 1;
    this.#createdAt = core.now();
    const current = this.root.fingerprint;
    core.emit({ type: "lanca", data: { event: "rotated", previous, current, root: current } });
    core.after(REISSUE_MS, () => {
      const edges = core.config.edges.ids().filter((edge) => core.gatewayOnline(edge));
      for (const edge of edges) this.#served.set(edge, current);
      core.emit({ type: "lanca_served", data: { edges, edges_truncated: false, reports: edges.length } });
    });
  }

  view(core: Core): Schemas["LancaView"] {
    const { fingerprint, pem } = this.root;
    const listenerOf = (edge: string, listener: string): Pick<Schemas["ListenerCertView"], "state" | "root"> => {
      if (!core.gatewayOnline(edge)) return { state: "offline", root: null };
      if (core.sample === "full" && edge === EDGE_OFFICE && listener === "dot") return { state: "none", root: null };
      const root = this.#served.get(edge) ?? LAN_ROOTS[0]?.fingerprint ?? null;
      return { state: root === fingerprint ? "current" : "other_root", root };
    };
    return {
      fingerprint,
      pem,
      download: "/lanca/ca.crt",
      created_at: iso(this.#createdAt),
      clock_synced: true,
      web_tls: "managed",
      zones: core.settings.lanca?.zones ?? [],
      listeners: core.config.edges.list().flatMap(({ id = "", name }) =>
        ["doh", "dot"].map((listener) => ({ edge_id: id, edge_name: name ?? id, listener, ...listenerOf(id, listener) }))),
    };
  }
}

function settingsView(core: Core, effects: Schemas["Effects"] | null = null): Schemas["SettingsView"] {
  const { store, lanca, crosscheckConflicts } = core.areas.system;
  const { crosscheck } = store.current;
  const conflicts = crosscheck?.enabled && crosscheck.group ? crosscheckConflicts(crosscheck.group) : [];
  return {
    settings: store.current,
    stored: store.stored,
    version: store.version,
    lanca: lanca.view(core),
    effects,
    read_only: [],
    release_keys: ["RWQAAAAAAAAAAA5pMKK7EBOb2uv67gn1XqmH3z7rjtF8/4sRaQSD+CLV"],
    crosscheck_conflicts: conflicts,
    crosscheck_paused: conflicts.length > 0,
  };
}

/** Whether the root may be replaced, and the zones of the next one. */
function nextZones(core: Core, from: string, zones: readonly string[]): string[] {
  const { lanca, store } = core.areas.system;
  if (from !== lanca.root.fingerprint) {
    throw new Refusal(409, "lanca_root_changed", "lanca.rotate_from no longer names the current LAN CA root: load the settings again and decide again. Nothing changed");
  }
  const next = [...new Set(zones.map((z) => z.trim().toLowerCase()))];
  const wrong = next.find((z) => !ZONE.test(z));
  if (next.length === 0 || wrong !== undefined) throw new Refusal(422, "invalid", wrong === undefined ? "name at least one zone" : `"${wrong}" is not a zone`);
  const names = [...(store.current.web?.names ?? []), ...(store.stored.includes("edge_dns.name") ? [store.current.edge_dns?.name ?? ""] : [])];
  const left = names.find((name) => name && !next.some((z) => name === z || name.endsWith(`.${z}`)));
  if (left) throw new Refusal(422, "invalid", `the zones don't cover ${left}, which is in use`);
  return next;
}

/** Saves `patch` and replaces the root, or refuses both. */
function rotate(core: Core, from: string, zones: readonly string[], patch: Schemas["SettingsPatch"] = {}) {
  const { lanca, store } = core.areas.system;
  store.save({ ...patch, lanca: { zones: nextZones(core, from, zones) } });
  lanca.rotate(core);
}

const sameZones = (a: readonly string[], b: readonly string[]) => sorted(a).join() === sorted(b).join();

export const settingsRoutes = {
  "GET /settings": (core) => settingsView(core),
  "PUT /settings": (core, { query, body }) => {
    const { store } = core.areas.system;
    // Someone else saves first.
    if (core.faults.has("conflicts")) store.save({ firewall: { grace_s: (store.current.firewall?.grace_s ?? 120) + 1 } });
    store.checkBase(query.base_version);
    const { lanca, ...patch } = body;
    const zones = lanca?.zones;
    const moves = zones && !sameZones(zones, store.current.lanca?.zones ?? []);
    if (moves && !lanca.rotate_from) {
      throw new Refusal(422, "invalid", "other lanca.zones would replace the LAN CA root with a new one that every device must trust again. To rotate, send lanca.rotate_from with the current root's fingerprint. Nothing changed");
    }
    if (moves && lanca.rotate_from) rotate(core, lanca.rotate_from, zones, patch);
    else store.save(patch);
    return settingsView(core, Object.keys(body).length > 0 ? core.rollout.publish() : null);
  },
  "POST /lanca/rotate": (core, { query, body }) => {
    core.areas.system.store.checkBase(query.base_version);
    rotate(core, body.rotate_from, body.zones ?? core.settings.lanca?.zones ?? []);
    return settingsView(core);
  },
} satisfies Partial<Routes>;
