// What a configuration change sets in motion: bundles are built again, then the gateways get a new configuration
// and report that they run it.
import { ignoringBundles } from "../src/features/bundles/picket";
import { hash } from "./ids";
import type { Core } from "./core";
import type { Schemas } from "./routes";

const BUILD_MS = 3_000;
const APPLY_MS = 4_000;

export class Rollout {
  readonly #core: Core;
  /** The configuration each gateway is offered. */
  readonly offered = new Map<string, string>();
  /** Since when it is offered that. */
  readonly offeredAt = new Map<string, number>();
  /** The configuration each gateway says it runs, and since when. */
  readonly applied = new Map<string, { config: string; at: number }>();
  readonly building = new Set<string>();
  #revision = 41;

  constructor(core: Core) {
    this.#core = core;
  }

  get revision() {
    return this.#revision;
  }

  /** What a gateway runs when the sample begins. One that is offline still runs an older configuration. */
  begin(edge: string, at: number) {
    const config = hash(`config:${edge}:${this.#revision}`);
    this.offered.set(edge, config);
    this.offeredAt.set(edge, at);
    this.applied.set(edge, { config: this.#core.gatewayOnline(edge) ? config : hash(`config:${edge}:${this.#revision - 2}`), at });
  }

  /** The configuration changed. `bundles` are built again first, those that ignore one of them included. */
  publish(bundles: readonly string[] = []): Schemas["Effects"] {
    const core = this.#core;
    this.#revision += 1;
    const all = core.config.bundles.list();
    const builds = [...new Set(bundles.flatMap((id) => (core.config.bundles.get(id)?.purpose === "ignore" ? ignoringBundles(id, all).map((b) => b.id ?? "") : [id])))]
      .filter((id) => core.config.bundles.has(id));
    const edges = core.config.edges.ids();
    // After a build it is the configuration of that moment: others may have changed it since.
    const offer = () => {
      for (const edge of edges.filter((id) => core.config.edges.has(id))) {
        const config = hash(`config:${edge}:${this.#revision}`);
        if (this.offered.get(edge) === config) continue;
        this.offered.set(edge, config);
        this.offeredAt.set(edge, core.now());
        if (core.gatewayOnline(edge)) core.after(APPLY_MS, () => this.#apply(edge, config));
      }
    };
    if (builds.length === 0) offer();
    for (const id of builds) this.build(id);
    if (builds.length > 0) core.after(BUILD_MS, offer);
    return {
      builds,
      edges,
      edge_configs: builds.length > 0 ? {} : Object.fromEntries(edges.map((e) => [e, this.offered.get(e) ?? ""])),
      blocked: {},
      none: builds.length === 0 && edges.length === 0,
      revision: this.#revision,
    };
  }

  /** Builds a bundle. Its new version is there a few seconds later. */
  build(id: string) {
    const core = this.#core;
    if (this.building.has(id)) return;
    this.building.add(id);
    core.after(BUILD_MS, () => {
      this.building.delete(id);
      if (!core.config.bundles.has(id)) return;
      const { head, stats } = core.areas.lists.built(id);
      core.emit({ type: "bundle_version", data: { bundle: id, head, published: true, stats } });
    });
  }

  #apply(edge: string, config: string) {
    if (this.offered.get(edge) !== config) return;
    this.applied.set(edge, { config, at: this.#core.now() });
    this.#core.emit({ type: "edge_status", data: { edge, event: "heartbeat" } });
  }
}
