// The simulated Core: its configuration, its clock and its events. Each area (areas/) keeps its own state beside it
// and answers its own routes.
import packageInfo from "../package.json" with { type: "json" };
import type { UiEventFrame } from "../src/api/types";
import { edgeIntentView, profileIntentView } from "../src/test/local-core";
import { feedIntentView, providerIntentView } from "../src/test/feed-core";
import { viewOf } from "../src/test/net-model";
import type { AlertsArea } from "./areas/alerts";
import type { DnsArea } from "./areas/dns";
import type { ListsArea } from "./areas/lists";
import type { NetworkArea } from "./areas/network";
import type { SystemArea } from "./areas/system";
import type { TrafficArea } from "./areas/traffic";
import { Collection, type Kind, type Resolve } from "./collection";
import { groupView, ownedUpstreams } from "./group-view";
import { lookupView } from "./lookup-view";
import { Rollout } from "./rollout";
import type { Schemas } from "./routes";
import type { Fault, Sample } from "./samples";
import type { Clock } from "./time";
import { outagesOf, worldOf, type Outage, type World } from "./world";

/** The release Core runs: the one this console belongs to. */
export const RELEASE = packageInfo.version;

const resolvers: Partial<Record<Kind, Resolve>> = {
  profiles: profileIntentView,
  edges: ((stored) => edgeIntentView(stored)),
  feeds: feedIntentView,
  "feed-providers": providerIntentView,
  upstreams: ((stored) => viewOf("upstream", stored)),
};

const upstreamCollections = () => {
  const groups = new Collection("upstream-groups", groupView);
  return { "upstream-groups": groups, upstreams: new Collection("upstreams", resolvers.upstreams, ownedUpstreams(groups)) };
};

const collections = () => ({
  edges: new Collection("edges", resolvers.edges),
  profiles: new Collection("profiles", resolvers.profiles),
  bundles: new Collection("bundles"),
  feeds: new Collection("feeds", resolvers.feeds),
  "feed-providers": new Collection("feed-providers", resolvers["feed-providers"]),
  "lookup-providers": new Collection("lookup-providers", lookupView),
  ...upstreamCollections(),
  "forward-zones": new Collection("forward-zones"),
  proxies: new Collection("proxies"),
  "sqs-queues": new Collection("sqs-queues"),
  "trust-stores": new Collection("trust-stores"),
});

export interface Areas {
  network: NetworkArea;
  lists: ListsArea;
  dns: DnsArea;
  traffic: TrafficArea;
  alerts: AlertsArea;
  system: SystemArea;
}

export interface CoreOptions {
  sample: Sample;
  /** What the sample data's ages are counted from. */
  startedAt: number;
  clock: Clock;
  faults?: ReadonlySet<Fault>;
}

export class Core {
  readonly sample: Sample;
  readonly startedAt: number;
  readonly clock: Clock;
  readonly world: World;
  readonly outages: Outage[];
  faults: ReadonlySet<Fault>;
  /** The configuration. */
  readonly config: ReturnType<typeof collections>;
  readonly rollout: Rollout;
  /** Set by `createCore`, in the order in which one area reads the other. */
  declare readonly areas: Areas;
  readonly #listeners = new Set<(event: UiEventFrame) => void>();

  constructor({ sample, startedAt, clock, faults = new Set() }: CoreOptions) {
    this.sample = sample;
    this.startedAt = startedAt;
    this.clock = clock;
    this.faults = faults;
    this.world = worldOf(sample, RELEASE);
    this.outages = outagesOf(sample, startedAt);
    this.config = collections();
    this.rollout = new Rollout(this);
  }

  now(): number {
    return this.clock.now();
  }

  /** Runs something later, as the work that a request only started. */
  after(ms: number, run: () => void) {
    this.clock.after(ms, run);
  }

  /** Tells every open page, as Core's event socket does. */
  emit(event: UiEventFrame) {
    for (const listener of this.#listeners) listener(event);
  }

  listen(listener: (event: UiEventFrame) => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  get settings(): Schemas["Settings"] {
    return this.areas.system.settings();
  }

  /** The oldest moment that query logs are still kept for. */
  logsFrom(): number {
    return Math.max(this.now() - this.areas.system.shortTermMs(), this.startedAt - this.areas.system.installedMs());
  }

  /** Whether Core itself was down at that moment. */
  wasDown(at: number): boolean {
    return this.outages.some((o) => at >= o.from && at < o.to);
  }

  gatewayOnline(edge: string): boolean {
    const gateway = this.world.gateways.find((g) => g.id === edge);
    return gateway !== undefined && gateway.offlineFor === undefined;
  }

  /** When Core last heard from a gateway; null for one that never connected. */
  lastSeen(edge: string, at = this.now()): number | null {
    const gateway = this.world.gateways.find((g) => g.id === edge);
    if (!gateway) return null;
    return gateway.offlineFor === undefined ? at - 15_000 : this.startedAt - gateway.offlineFor;
  }
}
