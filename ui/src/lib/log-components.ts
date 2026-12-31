// What wrote a line of Core's log: an area of Core, or a plugin. Core sorts the lines into the areas.
import type { DiagArea } from "../api/types";

/** Core's areas, in the order in which they are offered. */
export const LOG_AREAS: Record<Exclude<DiagArea, "plugin">, string> = {
  feeds: "Feeds",
  lookups: "Lookups",
  gateways: "Gateways",
  rules: "Rules and storage",
  dns: "DNS and DNSSEC",
  logs: "Query log and alerts",
  web: "Console and sign-in",
  system: "System",
};

const PLUGIN = "plugin:";

/** The value of a plugin's lines, in a filter and in the address. */
export const pluginComponent = (module: string) => PLUGIN + module;

/** The module of a plugin's value; undefined for one of Core's areas. */
export const pluginOf = (component: string) => (component.startsWith(PLUGIN) ? component.slice(PLUGIN.length) : undefined);

/** The components that an address names. What this version doesn't know is left out. */
export function componentsIn(value: string | undefined): string[] {
  const known = (c: string) => Object.hasOwn(LOG_AREAS, c) || Boolean(pluginOf(c));
  return [...new Set(value?.split(","))].filter(known);
}

export const componentLabel = (component: string, moduleLabel: (module: string) => string) => {
  const module = pluginOf(component);
  return module === undefined ? LOG_AREAS[component as keyof typeof LOG_AREAS] : moduleLabel(module);
};
