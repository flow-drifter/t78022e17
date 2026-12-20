// Core's default service ports and settings values (verified against ui/src/api/openapi.json in
// settings-and-resources.test.tsx so the live bundle does not embed the full OpenAPI JSON).

export const corePortDefaults = {
  web: 8443,
  downloads: 8444,
  edge_api: 7443,
  metrics: 9464,
} as const;

export const SETTING_DEFAULTS: Record<string, string | boolean> = {
  "retention.short_term": "3d",
  "retention.long_term": "60d",
  "feeds.max_download_mib": "256",
  "feeds.max_per_provider": "50",
  "firewall.grace_s": "120",
  "dnssec.audit.enabled": true,
  "dnssec.group": "cloudflare",
  "dnssec.dedupe_window": "24h",
  "dnssec.max_per_minute": "120",
  "crosscheck.enabled": false,
  "crosscheck.group": "",
  resolver: "system",
  "metrics.enabled": false,
  "metrics.port": String(corePortDefaults.metrics),
};
