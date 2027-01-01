// Sign-in, settings, secrets, certificates, connections, plugins, backup and recovery.
import { parseCoreDuration } from "../../src/lib/duration";
import type { Core } from "../core";
import { referencesOf } from "../references";
import { Refusal, type Routes, type Schemas } from "../routes";
import { DAY, SECOND } from "../time";
import { installedAgo } from "../world";
import { crosscheckConflicts } from "./dns/crosscheck";
import { certificateIssues, connectionRoutes, proxyProblem, seedConnections } from "./system/connections";
import { instanceRoutes } from "./system/instance";
import { LanCa, settingsRoutes } from "./system/lanca";
import { pluginRoutes, Plugins } from "./system/plugins";
import { secretRoutes, Secrets } from "./system/secrets";
import { Session, sessionRoutes } from "./system/session";
import { SettingsStore } from "./system/settings";

export interface SystemArea {
  settings: () => Schemas["Settings"];
  /** How long query logs are kept. */
  shortTermMs: () => number;
  /** How long ago Core was installed, counted at the start. */
  installedMs: () => number;
  hasSecret: (name: string) => boolean;
  session: Session;
  store: SettingsStore;
  lanca: LanCa;
  secrets: Secrets;
  /** The uploaded plugins, with the providers that use each. */
  plugins: () => Schemas["PluginView"][];
  pluginStore: Plugins;
  /** Why Core (`core`) or a gateway can't go through a proxy, or null. */
  proxyProblem: (proxy: string, sender: string) => string | null;
  /** Where a group for the independent DNS checks overlaps with the upstreams that devices use. */
  crosscheckConflicts: (group: string) => Schemas["CrosscheckConflict"][];
  /** What is wrong with the configuration as it is now. */
  issues: () => Schemas["Issue"][];
}

export function createSystem(core: Core): SystemArea {
  const store = new SettingsStore(core);
  const secrets = new Secrets(core);
  const pluginStore = new Plugins(core);
  const installedMs = () => installedAgo(core.sample);
  seedConnections(core);
  const conflicts = (group: string) => crosscheckConflicts(core, group);
  return {
    settings: () => store.current,
    shortTermMs: () => (parseCoreDuration(store.current.retention?.short_term ?? "") ?? (3 * DAY) / SECOND) * SECOND,
    installedMs,
    hasSecret: (name) => secrets.get(name) !== undefined,
    session: new Session(core),
    store,
    lanca: new LanCa(core.startedAt - installedMs()),
    secrets,
    plugins: () => pluginStore.list(),
    pluginStore,
    proxyProblem: (proxy, sender) => proxyProblem(core, proxy, sender),
    crosscheckConflicts: conflicts,
    issues: () => {
      const { crosscheck } = store.current;
      const paused = crosscheck?.enabled && crosscheck.group ? conflicts(crosscheck.group) : [];
      return [
        ...paused.map(({ code, message }): Schemas["Issue"] => ({ severity: "warning", entity: "settings", id: "crosscheck", field: "group", code, message })),
        ...certificateIssues(core),
      ];
    },
  };
}

const KINDS = new Set<Schemas["EntityKind"]>([
  "edge", "profile", "upstream", "upstream_group", "proxy", "sqs_queue", "trust_store", "forward_zone", "feed_provider", "feed", "bundle", "lookup_provider", "secret", "settings",
]);

export const systemRoutes = {
  ...sessionRoutes,
  ...settingsRoutes,
  ...secretRoutes,
  ...connectionRoutes,
  ...pluginRoutes,
  ...instanceRoutes,
  "GET /references": (core, { query }) => {
    const { kind, id } = query;
    if (!kind || !KINDS.has(kind) || !id) throw new Refusal(400, "bad_request", "kind and id name an object");
    return referencesOf(core, kind, id);
  },
  "GET /config/issues": (core) => ({ items: core.areas.system.issues(), next_cursor: null }),
} satisfies Partial<Routes>;
