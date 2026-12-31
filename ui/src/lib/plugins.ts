// How uploads of plugins are switched on: where Picket is started, and nowhere else.
import { formatBytes } from "./format";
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
