// How uploads of plugins are switched on: where Picket is started, and nowhere else.
import type { ModuleInfo } from "../api/types";
import { formatBytes } from "./format";
import { onlySettings } from "./plugin-config";
import { escapeControl } from "./text";

const OPTION = "PICKET_ALLOW_PLUGIN_UPLOADS=1";

/** Adds the setting to the service of the Debian package, which keeps it over updates, and restarts Picket. */
export const ALLOW_UPLOADS_SERVICE = String.raw`sudo mkdir -p /etc/systemd/system/picket-core.service.d && \
printf '[Service]\nEnvironment=${OPTION}\n' | sudo tee /etc/systemd/system/picket-core.service.d/plugin-uploads.conf && \
sudo systemctl daemon-reload && \
sudo systemctl restart picket-core`;

/** The option that `docker run` needs. */
export const ALLOW_UPLOADS_CONTAINER = `-e ${OPTION}`;

/** A module as lists and choices name it. */
export const moduleLabel = (module: string, plugin: boolean | undefined) => (plugin ? `${module} · plugin` : module);

/** Whether a module's settings form comes from its description. A plugin in the place of a built-in module has that one's. */
export const describesItself = (module: { plugin: boolean; built_in: boolean }) => module.plugin && !module.built_in;

/** The schema of the settings that the console makes a form for: all of a plugin's, or those that it has beside the built-in module's. */
export function formSchema(module: ModuleInfo | undefined): unknown {
  if (!module?.plugin) return undefined;
  return describesItself(module) ? module.config_schema : onlySettings(module.config_schema, module.extra_settings);
}

/** Whether a lookup module has a form of its own here. A plugin describes its settings, and so its self-test. */
export const hasOwnLookupForm = (module: string | undefined) => module === "dns" || module === "http_json";

export const tooLargeText = (max: number) => `This file is too large. A plugin has at most ${formatBytes(max)}.`;

/**
 * Why a plugin can't run, as a sentence. Core's reasons name the plugin; on its own page (`module`) that is left out.
 */
export function whyWaiting(reason: string, module?: string): string {
  const named = module === undefined ? "" : `the plugin "${module}" can't run: `;
  const why = named && reason.startsWith(named) ? reason.slice(named.length) : reason;
  return escapeControl(`${why.charAt(0).toUpperCase()}${why.slice(1)}.`);
}

const LONGEST = 200;

/** A setting's value as text. A secret is only named. */
export function settingText(value: unknown): string {
  if (value === null || value === undefined) return "not set";
  const text = (typeof value === "string" ? value : JSON.stringify(value)).replace(/\$\{secret:([^}]*)\}/g, "secret $1");
  return escapeControl(text.length > LONGEST ? `${text.slice(0, LONGEST)}…` : text);
}
