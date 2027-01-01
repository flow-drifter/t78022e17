// How a lookup provider's settings resolve over its preset and its module's defaults.
import { isPlain, resolveLayers } from "../src/test/layers";
import type { Resolve } from "./collection";

type Rec = Record<string, unknown>;

/** What a provider has as itself: never inherited. */
const MANAGED = new Set(["id", "name", "module", "preset", "trust_store"]);

const DEFAULTS: Rec = {
  after_answer_max_attempts: 5,
  after_answer_timeout_ms: 10_000,
  before_answer_timeout_ms: 150,
  breaker: { failures: 5, half_open: 2, open_s: 30 },
  cache: { block_ttl_s: 86_400, clean_ttl_s: 21_600, error_ttl_s: 30, max_mib: 2, unknown_ttl_s: 60 },
  category: "security",
  dns_group: null,
  fail_mode: "open",
  limits: { burst: 300, max_inflight: 64, rps: 50 },
  proxy: null,
  recheck: { after: ["1d", "2d"], enabled: true, jitter: "1h", max_per_day: null },
  retries: true,
  scope: { exclude_bundles: ["lookup-exclude", "allow-common"], include_bundles: [], qtypes: ["A", "AAAA", "HTTPS", "CNAME"] },
};
/** The settings that each module starts from. A plugin's come from its own schema, which the form applies. */
const MODULE_DEFAULTS = new Map<unknown, Rec>([["dns", { qtype: "A", rules: [] }], ["http_json", { method: "GET", headers: {} }]]);

const HOURLY = "0 * * * *";
const blockOnEde = (id: string) => ({ id, reason: "Blocked (EDE 15, 16, or 17)", when: { ede: [15, 16, 17] }, verdict: "block" });

interface Preset {
  title: string;
  category: string;
  config: (params: Rec) => Rec;
  params: readonly string[];
}

/** The presets of the `dns` module (providers/lookup/dns/src/presets.rs). */
const PRESETS = new Map<unknown, Preset>([
  ["quad9", {
    title: "Quad9",
    category: "security",
    params: [],
    config: () => ({
      qtype: "A",
      rules: [
        { id: "d0a90000000040008000000000000001", reason: "Blocked (EDE 15)", when: { ede: [15] }, verdict: "block" },
        { id: "d0a90000000040008000000000000002", reason: "Censored (EDE 16)", when: { ede: [16] }, verdict: "block" },
        { id: "d0a90000000040008000000000000003", reason: "Filtered (EDE 17)", when: { ede: [17] }, verdict: "block" },
        { id: "d0a90000000040008000000000000004", reason: "NXDOMAIN without SOA", when: { rcode: ["NXDOMAIN"], soa: false, ede: "none" }, verdict: "unknown" },
      ],
      self_test: { name: "isitblocked.org", expect: "block", cron: HOURLY },
    }),
  }],
  ["cloudflare-security", {
    title: "Cloudflare Security",
    category: "security",
    params: [],
    config: () => ({
      qtype: "A",
      rules: [blockOnEde("cf5ec000000040008000000000000001")],
      self_test: { name: "malware.testcategory.com", expect: "block", cron: HOURLY },
    }),
  }],
  ["nextdns", {
    title: "NextDNS",
    category: "mixed",
    params: ["self_test"],
    config: ({ self_test }) => {
      const name = typeof self_test === "string" ? self_test.trim() : "";
      return {
        qtype: "A",
        rules: [
          blockOnEde("aecd0000000040008000000000000001"),
          { id: "aecd0000000040008000000000000002", reason: "Sinkholed (0.0.0.0 or ::)", when: { answers_in: ["0.0.0.0", "::"] }, verdict: "block" },
        ],
        ...(name ? { self_test: { name, expect: "block", cron: HOURLY } } : {}),
      };
    },
  }],
]);

function presetOf(stored: Rec): { id: string; title: string; layer: Rec } | { problem: string } | null {
  const ref = stored.preset;
  if (!isPlain(ref)) return null;
  const id = String(ref.id);
  const preset = stored.module === "dns" ? PRESETS.get(id) : undefined;
  if (!preset) return { problem: `the module has no preset "${id}"` };
  const params = isPlain(ref.params) ? ref.params : {};
  const unknown = Object.keys(params).find((k) => !preset.params.includes(k));
  if (unknown) return { problem: `preset "${id}": invalid preset parameters: unknown field \`${unknown}\`` };
  return { id, title: preset.title, layer: { config: preset.config(params), category: preset.category } };
}

export const lookupView: Resolve = (stored) => {
  const found = presetOf(stored);
  const preset = found && "layer" in found ? found : null;
  const split = (managed: boolean) => Object.fromEntries(Object.entries(stored).filter(([k]) => MANAGED.has(k) === managed));
  const { inherited, effective, provenance } = resolveLayers({ ...DEFAULTS, config: MODULE_DEFAULTS.get(stored.module) ?? {} }, preset, split(false));
  return {
    stored,
    inherited,
    effective: { ...effective, ...split(true) },
    provenance,
    chain: [
      { layer: "defaults" },
      ...(preset ? [{ layer: "preset", id: preset.id, title: preset.title }] : []),
      { layer: "provider", ...(typeof stored.id === "string" ? { id: stored.id } : {}) },
    ],
    ...(found && "problem" in found ? { preset_problem: found.problem } : {}),
  };
};
