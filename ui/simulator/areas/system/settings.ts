// Core's settings: each key stored on its own, or following its default.
import { parseCoreDuration } from "../../../src/lib/duration";
import { at, isPlain } from "../../../src/test/layers";
import type { Core } from "../../core";
import { random, sorted } from "../../ids";
import { Refusal, type Schemas } from "../../routes";
import { BUNDLE, GROUP } from "../../world";

type Settings = Schemas["Settings"];
type Rec = Record<string, unknown>;

/** Core's defaults, as its OpenAPI document states them. */
export const DEFAULTS = {
  alerts: { delays: {}, evidence_per_alert: 1000, evidence_total_mib: 128, feed_stale_days: 30 },
  crosscheck: { dedupe_window: "1d", enabled: false, group: null, max_per_minute: 60, negative: true, sinkhole: true },
  dnssec: { audit: { enabled: true }, dedupe_window: "1d", group: GROUP.cloudflare, max_per_minute: 120 },
  downloads: { bind: null, http_port: null, port: 8444, public_url: null },
  edge_api: { bind: null, port: 7443 },
  edge_dns: { doh_port: 9853, dot_port: 853, name: "dns.home.arpa", port: 5335 },
  feeds: { max_download_mib: 256, max_per_provider: 100 },
  firewall: { grace_s: 120 },
  lanca: { zones: ["home.arpa"] },
  lists: { profile_recheck_interval: "30m" },
  lookups: { verdict_delta_s: 300 },
  metrics: { bind: null, enabled: false, port: 9464 },
  resolver: "system",
  retention: { long_term: "60d", raw_downloads_previous: 2, short_term: "3d" },
  safety_checks: { major_sites: true, mixed: [], privacy: [], security: [BUNDLE.reference] },
  web: { addresses: [], bind: null, cert_file: null, key_file: null, names: [], port: 8443, session_idle: "1h", session_lifetime: "12h", tls: "managed" },
} satisfies Settings;

/** An object that is one value, not a group of keys. */
const WHOLE = new Set(["alerts.delays"]);

const issue = (id: string, message: string, code = "bad_setting"): Schemas["Issue"] => ({ severity: "error", entity: "settings", id, field: null, code, message });
const refused = (issues: Schemas["Issue"][]) => new Refusal(422, "invalid", issues[0]?.message ?? "the settings were refused", { issues });

function portProblems(s: Settings): Schemas["Issue"][] {
  return ["web.port", "downloads.port", "downloads.http_port", "edge_api.port", "edge_dns.port", "metrics.port"].flatMap((key) => {
    const port = at(s, key);
    const least = key === "metrics.port" && !s.metrics?.enabled ? 0 : 1;
    const fits = port === null || (Number.isInteger(port) && Number(port) >= least && Number(port) <= 65_535);
    return fits ? [] : [issue(key, `${key} must be a port from ${least} to 65535`)];
  });
}

function problems(core: Core, s: Settings): Schemas["Issue"][] {
  const out = portProblems(s);
  for (const key of ["retention.short_term", "retention.long_term"]) {
    const seconds = parseCoreDuration(String(at(s, key)));
    if (seconds === null || seconds < 3600 || seconds > 366 * 86_400) out.push(issue(key, `${key}: a retention window must be between 1h and 366d`));
  }
  for (const key of ["dnssec.group", "crosscheck.group", "resolver.group"]) {
    const group = at(s, key);
    if (typeof group === "string" && !core.config["upstream-groups"].has(group)) out.push(issue(key, `no upstream group "${group}"`, "unknown_upstream_group"));
  }
  if (s.crosscheck?.enabled && !s.crosscheck.group) out.push(issue("crosscheck.group", "independent DNS checks need an upstream group of their own"));
  return out;
}

export class SettingsStore {
  readonly #core: Core;
  #settings: Settings;
  readonly #stored = new Set(["lanca.zones", "web.addresses"]);

  constructor(core: Core) {
    this.#core = core;
    this.#settings = structuredClone(DEFAULTS);
    const sample: Rec = { web: { addresses: ["192.0.2.5"] } };
    if (core.sample !== "new") sample.crosscheck = { enabled: true, group: GROUP.quad9 };
    if (core.sample === "outage") sample.retention = { short_term: "12h" };
    this.#settings = this.#patched(sample);
  }

  get current(): Settings {
    return this.#settings;
  }

  get stored(): string[] {
    return sorted(this.#stored);
  }

  /** It changes with every change of a value or of what is stored. */
  get version(): string {
    return random(JSON.stringify([this.stored, this.#settings]), 16);
  }

  checkBase(base: string | undefined) {
    if (base && base !== this.version) {
      throw new Refusal(409, "settings_changed", `the settings changed since they were read (version ${base}, now ${this.version}); load them again and make the change on the current values. Nothing changed`);
    }
  }

  /** Takes a partial object: each key it names is stored, or with `null` follows its default again. */
  save(patch: Schemas["SettingsPatch"]) {
    const whole = Object.entries(patch).find(([key, value]) => value === null && key !== "crosscheck" && isPlain(at(DEFAULTS, key)));
    if (whole) throw new Refusal(422, "invalid", `${whole[0]}: a section can't be reset whole; reset its settings one by one`);
    const before = new Set(this.#stored);
    const next = this.#patched(patch);
    const found = [...problems(this.#core, next), ...this.#conflicts(next)];
    if (found.length > 0) {
      this.#stored.clear();
      for (const key of before) this.#stored.add(key);
      throw refused(found);
    }
    this.#settings = next;
  }

  /** Turning the independent checks on is refused where they would be paused at once. */
  #conflicts({ crosscheck }: Settings): Schemas["Issue"][] {
    const { crosscheck: before } = this.#settings;
    if (!crosscheck?.enabled || !crosscheck.group || (before?.enabled && before.group === crosscheck.group)) return [];
    return this.#core.areas.system.crosscheckConflicts(crosscheck.group).map(({ code, message }) => ({ severity: "error", entity: "settings", id: "crosscheck", field: "group", code, message }));
  }

  #patched(patch: object): Settings {
    const next: Settings = this.#merge({ ...this.#settings }, patch, "");
    // The gateways' name is under the first zone until somebody chooses one.
    if (!this.#stored.has("edge_dns.name")) next.edge_dns = { ...next.edge_dns, name: `dns.${next.lanca?.zones?.[0]}` };
    return next;
  }

  #merge(current: Rec, patch: object, prefix: string): Rec {
    const out = { ...current };
    for (const [name, value] of Object.entries(patch)) {
      const key = prefix + name;
      const usual = at(DEFAULTS, key);
      if (isPlain(usual) && !WHOLE.has(key)) {
        const keys = isPlain(value) ? value : Object.fromEntries(Object.keys(usual).map((k) => [k, null]));
        out[name] = this.#merge(out[name] as Rec, keys, `${key}.`);
      } else {
        out[name] = structuredClone(value === null ? usual : value);
        if (value === null) this.#stored.delete(key);
        else this.#stored.add(key);
      }
    }
    return out;
  }
}
