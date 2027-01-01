// The stored secrets, which of the gateways need each, and what other sources bring.
import { SECRET_NAME, secretReference } from "../../../src/lib/secret-refs";
import type { Core } from "../../core";
import { EDGE_OFFICE, random, sorted } from "../../ids";
import { pageOf } from "../../paging";
import { allReferences, refuseIfUsed, secretsIn } from "../../references";
import { notFound, Refusal, type Routes, type Schemas } from "../../routes";
import { DAY, iso, SECOND } from "../../time";
import { SECRET } from "../../world";
import { askingEdges } from "../dns/lookups";

interface Secret {
  display_name: string | null;
  revision: string;
  updated_at: number;
  /** Where the value is kept: Core's own store, or a source that Core only reads. */
  source: string;
}

const DELIVERY_MS = 4 * SECOND;
/** Names whose source can't be read now. */
const UNREACHABLE = new Set(["archive-key"]);

export class Secrets {
  readonly #secrets = new Map<string, Secret>();
  /** The revision that each gateway uses, where it isn't the current one. */
  readonly #behind = new Map<string, string>();
  #count = 0;

  constructor(core: Core) {
    if (core.sample === "new") return;
    const add = (name: string, display_name: string | null, days: number, source = "local") =>
      this.#secrets.set(name, { display_name, revision: random(`secret:${name}`, 16), updated_at: core.startedAt - days * DAY, source });
    add(SECRET.partner, "Partner key", 31);
    add(SECRET.github, "GitHub token", 22);
    add(SECRET.homeController, "Home gateway UniFi API key", 39);
    add(SECRET.cabinController, "Cabin UniFi API key", 36);
    add(SECRET.proxy, "Outbound proxy password", 12);
    if (core.sample !== "full") return;
    add("scores-key", null, 3);
    add("relay-client-key", "Relay client key", 90);
    add("scanner-key", "Scanner key", 60, "vault");
    for (let n = 1; n <= 70; n++) add(`branch-key-${String(n).padStart(3, "0")}`, `Branch key ${String(n).padStart(3, "0")}${n % 7 ? "" : " with a long descriptive name for the upstairs annex"}`, n);
  }

  get(name: string): Secret | undefined {
    return this.#secrets.get(name);
  }

  names(): string[] {
    return [...this.#secrets.keys()];
  }

  save(core: Core, name: string, { value, display_name }: Schemas["SecretValue"], edges: readonly string[]) {
    const before = this.get(name);
    const label = display_name === undefined ? (before?.display_name ?? null) : display_name?.trim() || null;
    if (value === undefined || value === null) {
      if (!before) throw new Refusal(422, "invalid", "a secret value is required when creating a new secret");
      this.#secrets.set(name, { ...before, display_name: label });
      return;
    }
    if (value === "") throw new Refusal(422, "invalid", "a secret value can't be empty; delete the secret instead");
    this.#count += 1;
    this.#secrets.set(name, { display_name: label, revision: random(`secret:${name}:${this.#count}`, 16), updated_at: core.now(), source: "local" });
    core.areas.network.keyChanged(name);
    for (const edge of edges) {
      const key = `${name} ${edge}`;
      if (!this.#behind.has(key)) this.#behind.set(key, before?.revision ?? "");
      if (!core.gatewayOnline(edge)) continue;
      core.after(DELIVERY_MS, () => {
        this.#behind.delete(key);
        core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
      });
    }
  }

  remove(name: string) {
    this.#secrets.delete(name);
  }

  /** Where the secret stands on a gateway that needs it. */
  onEdge(core: Core, name: string, edge: string): Schemas["SecretOnEdge"] {
    const current = this.get(name)?.revision ?? null;
    const applied = this.#behind.get(`${name} ${edge}`) ?? current;
    const online = core.gatewayOnline(edge);
    const noKey = core.sample === "full" && edge === EDGE_OFFICE;
    const common = { edge, name: core.config.edges.get(edge)?.name ?? edge, online };
    if (current === null) return { ...common, state: UNREACHABLE.has(name) ? "source_unavailable" : "no_value", sent_revision: null, applied_revision: null };
    if (noKey) return { ...common, state: "waiting_for_key", sent_revision: null, applied_revision: null };
    return { ...common, state: applied === current ? "applied" : "pending", sent_revision: current, applied_revision: applied || null };
  }
}

/** The gateways whose configuration has the secret: for a lookup they make themselves, or a proxy they go through. */
function edgesWith(core: Core, name: string): string[] {
  const { config } = core;
  const out = new Set<string>();
  for (const p of config["lookup-providers"].list()) if (secretsIn(p.config).includes(name)) for (const edge of askingEdges(core, p.id ?? "")) out.add(edge);
  for (const p of config.proxies.list()) {
    if (!secretsIn(p.authentication).includes(name) || !config["upstream-groups"].list().some((g) => g.proxy === p.id)) continue;
    for (const edge of config.edges.ids()) if (core.areas.system.proxyProblem(p.id, edge) === null) out.add(edge);
  }
  return [...out];
}

function viewOf(core: Core, name: string): Schemas["SecretView"] {
  const { secrets } = core.areas.system;
  const secret = secrets.get(name);
  return {
    name,
    reference: secretReference(name),
    display_name: secret?.display_name ?? null,
    has_value: secret !== undefined,
    source: secret?.source ?? "",
    source_unavailable: !secret && UNREACHABLE.has(name),
    writable: secret?.source === "local",
    revision: secret?.revision ?? null,
    updated_at: secret ? iso(secret.updated_at) : null,
    edges: edgesWith(core, name).map((edge) => secrets.onEdge(core, name, edge)),
  };
}

export const secretRoutes = {
  "GET /secrets": (core, { query }) => {
    // A name that the configuration uses is listed also where nothing provides it.
    const used = allReferences(core).filter((r) => r.to[0] === "secret").map((r) => r.to[1]);
    const names = sorted(new Set([...core.areas.system.secrets.names(), ...used]));
    // Only those of the page are worked out.
    const page = pageOf(names, query, (name) => name);
    return { ...page, items: page.items.map((name) => viewOf(core, name)) };
  },
  "PUT /secrets/{name}": (core, { path: { name }, query, body }) => {
    const { secrets } = core.areas.system;
    if (!SECRET_NAME.test(name)) throw new Refusal(422, "invalid", "a secret's name is 1 to 64 of a-z, 0-9, - and _");
    const before = secrets.get(name);
    if (before && before.source !== "local") throw new Refusal(409, "conflict", `secret "${name}" is managed by the source "${before.source}"`);
    if (query.create_only === "true" && before) throw new Refusal(409, "secret_exists", `secret "${name}" already exists; choose a different key or edit the existing secret`);
    const renamed = query.revision !== undefined && body.display_name !== undefined && (query.base_display_name ?? null) !== (before?.display_name ?? null);
    if ((query.revision !== undefined && query.revision !== before?.revision) || renamed) {
      throw new Refusal(409, "secret_changed", `secret "${name}" changed since it was read; reload it and make the change again`);
    }
    secrets.save(core, name, body, edgesWith(core, name));
    return { name, has_value: true, display_name: secrets.get(name)?.display_name ?? null };
  },
  "DELETE /secrets/{name}": (core, { path: { name } }) => {
    const { secrets } = core.areas.system;
    if (secrets.get(name)?.source !== "local") throw notFound("secret");
    refuseIfUsed(core, "secret", name);
    secrets.remove(name);
  },
} satisfies Partial<Routes>;
