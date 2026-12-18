import { required } from "../demo/required";
import type { CertificateSummary } from "../src/api/schema";
import { SQS_QUEUES } from "../demo/connections";
import { HOME_CA_PEM } from "../demo/home-ca";
import { readCertificates } from "./certificates";
// Form definitions for the offline review. These drafts never leave the browser.
import type { FeedProviderDef, UpstreamGroupDef, LookupModuleInfoList, LookupProviderDef } from "../src/api/schema";

import { PROTOCOLS } from "../src/features/proxies/proxy-endpoint";
import fixtures from "virtual:review-data";

export const lookupModules = fixtures["/lookup-modules"] as LookupModuleInfoList;
export const catalogPages = {
  providers: "Feed providers",
  lookups: "Lookup providers",
  upstreams: "Upstreams",
  groups: "Upstream groups",
  zones: "Forward zones",
  stores: "Trust stores",
  proxies: "Proxies",
  secrets: "Secrets",
  queues: "SQS queues",
};
export type Area = keyof typeof catalogPages;
export const isArea = (page: string): page is Area => Object.hasOwn(catalogPages, page);
export const creation = {
  unifi: "edge",
  profiles: "profile",
  feeds: "feed",
  bundles: "bundle",
  providers: "feed provider",
  lookups: "lookup provider",
  upstreams: "upstream",
  groups: "upstream group",
  zones: "forward zone",
  stores: "trust store",
  proxies: "proxy",
  secrets: "secret",
  queues: "SQS queue",
};
export function newKind(page: string) {
  return Object.hasOwn(creation, page) ? creation[page as keyof typeof creation] : undefined;
}
export type Values = Record<string, string | string[]> & { pattern?: string[]; omit?: string[] };
// DNS rule IDs accept up to 32 lowercase letters, digits or underscores.
export const ruleId = () => crypto.randomUUID().replaceAll("-", "");
export type DnsRule = {
  id: string;
  verdict: "block" | "clean" | "unknown";
  when: Partial<Record<"rcode" | "ede" | "ede_text" | "answers_in" | "cname_suffix" | "soa", string>>;
};
export type Entry = {
  id: string;
  name: string;
  values: Values;
  intent?: Values;
  owner?: string;
  rules?: DnsRule[];
  certificates?: (CertificateSummary | null)[];
};
export type Catalog = Record<Area, Entry[]>;
export type Field = {
  key: string;
  label: string;
  options?: string[];
  ref?: Area;
  many?: boolean;
  section?:
    | "Advanced"
    | "Connection details"
    | "File selection"
    | "Lookup scope"
    | "Authentication and routing"
    | "Self-test"
    | "Verdict cache";
  empty?: string;
  optional?: boolean;
  hint?: string;
  help?: string;
  placeholder?: string;
  type?: "patterns" | "bundles" | "number" | "url" | "textarea" | "secret" | "toggle";
  min?: number;
  max?: number;
  when?: (v: Values) => boolean;
};
type Spec = { columns: [string, string, string]; defaults: Values; fields: Field[]; description: string };
const enabled: Field = { key: "enabled", label: "Enabled", type: "toggle" };
const proxy: Field = { key: "proxy", label: "Proxy", ref: "proxies", optional: true };
const trust: Field = { key: "trust", label: "Trust store", ref: "stores", optional: true };
const group: Field = { key: "group", label: "Upstream group", ref: "groups" };
const encrypted = (v: Values) => ["DoH", "DoT"].includes(String(v.transport));
const category: Field = { key: "category", label: "Category", options: ["Security", "Privacy", "Mixed"] };
const genericCredential = "Generic credential";
const unifi = (v: Values) => v.kind === "UniFi";
const dns = (v: Values) => v.module === "dns";
const http = (v: Values) => v.module === "http_json";
function authFields(applies: (v: Values) => boolean): Field[] {
  return [
    {
      key: "secret",
      label: "Credential",
      ref: "secrets",
      optional: true,
      empty: "No authentication",
      when: applies,
      section: "Authentication and routing",
    },
    {
      key: "auth",
      label: "Send as",
      options: ["Bearer token", "Custom header"],
      when: (v) => applies(v) && v.source !== "GitHub" && !!v.secret,
      section: "Authentication and routing",
    },
    {
      key: "header",
      label: "Header name",
      hint: "For example, X-API-Key",
      when: (v) => applies(v) && v.source !== "GitHub" && !!v.secret && v.auth === "Custom header",
      section: "Authentication and routing",
    },
    { ...trust, when: applies, section: "Authentication and routing" },
    { ...proxy, empty: "Direct", when: applies, section: "Authentication and routing" },
  ];
}
const tunnel = (v: Values) => v.protocol === "mTLS tunnel";
const proxyTLS = (v: Values) => tunnel(v) || v.protocol === "HTTPS";
function identifier(label: string, proxy = false): Field[] {
  const applies = (v: Values) => !proxy || (!tunnel(v) && !!v.secret);
  const section = proxy ? ("Authentication and routing" as const) : undefined;
  return [
    { key: "access", label, section, when: (v) => applies(v) && v.accessSecret === undefined },
    { key: "accessSecret", label, section, ref: "secrets", when: (v) => applies(v) && v.accessSecret !== undefined },
  ];
}

export const specs: Record<Area, Spec> = {
  providers: {
    columns: ["source", "enabled", "trigger"],
    description: "Choose where to check for lists and how often to check them.",
    defaults: { source: "HTTP", enabled: "Yes", pattern: ["*.txt"] },
    fields: [
      { key: "source", label: "Source", options: ["HTTP", "GitHub"] },
      enabled,
      { key: "url", label: "Download URL", type: "url", when: (v) => v.source === "HTTP" },
      { key: "repo", label: "Repository", hint: "owner/repository", when: (v) => v.source === "GitHub" },
      { key: "branch", label: "Branch", optional: true, placeholder: "Use repository default", when: (v) => v.source === "GitHub" },
      {
        key: "pattern",
        label: "File patterns",
        type: "patterns",
        section: "File selection",
        hint: "Use * within a folder or ** across folders.",
        when: (v) => v.source === "GitHub",
      },
      {
        key: "omit",
        label: "Exclusions",
        type: "patterns",
        optional: true,
        section: "File selection",
        hint: "Excluded files take priority over matches.",
        when: (v) => v.source === "GitHub",
      },
      { key: "trigger", label: "Schedule" },
      { key: "cron", label: "Cron expression", when: (v) => v.trigger === "Cron" },
      { key: "queue", label: "SQS queue", ref: "queues", when: (v) => v.trigger === "SQS" },
      ...authFields(() => true),
    ],
  },
  lookups: {
    columns: ["module", "category", "failure"],
    description: "Choose when to run this provider on each profile. These settings apply to every profile that uses it.",
    defaults: { module: "dns", group: "cloudflare" },
    fields: [
      { key: "module", label: "Module", options: lookupModules.map((m) => m.id) },
      category,
      { ...group, optional: true, empty: "Individual upstreams", when: dns },
      { key: "servers", label: "DNS servers", many: true, ref: "upstreams", when: (v) => dns(v) && !v.group },
      { key: "qtype", label: "DNS lookup type", options: ["A", "AAAA"], when: dns },
      { key: "test", label: "Self-test name", optional: true, when: dns, section: "Self-test" },
      {
        key: "expected",
        label: "Expected verdict",
        options: ["block", "clean"],
        when: (v) => dns(v) && !!v.test,
        section: "Self-test",
      },
      { key: "schedule", label: "Schedule (UTC)", when: (v) => dns(v) && !!v.test, section: "Self-test" },
      {
        key: "url",
        label: "HTTPS URL",
        type: "url",
        hint: "Use {domain} after the host, e.g. https://lookup.example/check/{domain}",
        when: http,
      },
      { key: "method", label: "HTTP method", options: ["GET", "POST"], when: http },
      { key: "path", label: "Verdict path", hint: "JSONPath, e.g. $.risk_score", when: http },
      { key: "block", label: "Block if", hint: "For example, >= 7", optional: true, when: http },
      { key: "clean", label: "Clean if", hint: "For example, < 4", optional: true, when: http },
      ...authFields(http),
      {
        ...group,
        key: "dnsGroup",
        label: "Resolve host through",
        optional: true,
        empty: "Automatic",
        when: (v) => http(v) && !v.proxy,
        section: "Authentication and routing",
      },
      ...["Block", "Clean"].map((verdict): Field => ({
        key: verdict.toLowerCase() + "TTL",
        section: "Verdict cache",
        label: verdict + " lifetime",
        help: "How long Picket reuses a " + verdict.toLowerCase() + " verdict for the same name. Longer lifetimes save requests but delay changes. Use 0s to disable caching.",
      })),
      {
        key: "failure", section: "Advanced", label: "Failure mode", options: ["Open", "Closed"],
        help: "If a lookup fails or times out before the DNS answer, Open lets the query continue. Closed blocks it. Background lookups cannot change an answer already sent.",
      },
      {
        key: "timeout", section: "Advanced", label: "Before answer timeout (ms)", type: "number", min: 1, max: 10000,
        help: "How long the gateway waits for this provider. The profile’s remaining lookup budget can shorten the wait.",
      },
      {
        key: "background", section: "Advanced", label: "Request timeout (ms)", type: "number", min: 1, max: 120000,
        help: "Limits background checks and requests that continue to fill the cache after the gateway stops waiting.",
      },
      {
        key: "qtypes",
        label: "Query types",
        section: "Lookup scope",
        many: true,
        optional: true,
        empty: "No queries",
        options: ["A", "AAAA", "HTTPS", "CNAME", "SVCB", "MX", "TXT", "NS", "PTR", "SRV", "CAA", "SOA"],
      },
      {
        key: "include_bundles",
        label: "Only check names in",
        section: "Lookup scope",
        type: "bundles",
        many: true,
        optional: true,
        empty: "All names",
      },
      {
        key: "exclude_bundles",
        label: "Skip names in",
        section: "Lookup scope",
        type: "bundles",
        many: true,
        optional: true,
        empty: "None",
      },
    ],
  },
  upstreams: {
    columns: ["transport", "ip", "port"],
    description: "A DNS server used by one or more upstream groups.",
    defaults: {},
    fields: [
      { key: "transport", label: "Protocol", options: ["DoT", "DoH", "UDP", "TCP"] },
      { key: "ip", label: "IP address" },
      { key: "port", label: "Port", type: "number", min: 1, max: 65535 },
      { key: "host", label: "TLS hostname", when: encrypted },
      { key: "path", label: "Request path", when: (v) => v.transport === "DoH" },
      { ...trust, when: encrypted },
    ],
  },
  groups: {
    columns: ["strategy", "members", "proxy"],
    description: "Group DNS servers for profiles, lookups and forwarding.",
    defaults: { members: [] },
    fields: [
      { key: "strategy", label: "Strategy", options: ["Fastest", "Failover"] },
      { key: "members", label: "Upstreams", ref: "upstreams", many: true },
      { key: "optimistic", label: "Optimistic caching", type: "toggle" },
      proxy,
    ],
  },
  zones: {
    columns: ["group", "fallback", "zone"],
    description: "Route a domain and its subdomains to a specific upstream group.",
    defaults: { fallback: "None", group: "cloudflare" },
    fields: [{ key: "zone", label: "Domain" }, group, { key: "fallback", label: "Fallback", options: ["None", "Default"] }],
  },
  stores: {
    columns: ["roots", "certificates", "updated"],
    description: "Choose the roots trusted for encrypted connections.",
    defaults: { roots: "Yes" },
    fields: [
      { key: "roots", label: "Include Mozilla roots", type: "toggle" },
      { key: "certificates", label: "Additional CA certificates (PEM)", type: "textarea", optional: true },
    ],
  },
  proxies: {
    columns: ["protocol", "address", "core"],
    description: "Route outbound requests through a proxy.",
    defaults: { protocol: "HTTPS", core: "Yes", reach: "No gateways" },
    fields: [
      { key: "protocol", label: "Protocol", options: PROTOCOLS.map((p) => p.label) },
      {
        key: "address",
        label: "IP address and port",
        placeholder: "192.0.2.10:443 or [2001:db8::1]:443",
        hint: "DNS names aren’t supported here.",
      },
      { key: "core", label: "Reachable from Core", type: "toggle" },
      { key: "reach", label: "Gateway access", options: ["No gateways", "All gateways", "Selected gateways"] },
      { key: "reachableEdges", label: "Gateways", when: (v) => v.reach === "Selected gateways" },
      { key: "certificate", label: "Client certificate (PEM)", type: "textarea", when: tunnel },
      { key: "clientKey", label: "Private key", ref: "secrets", when: tunnel },
      {
        key: "secret",
        label: "Password",
        ref: "secrets",
        optional: true,
        empty: "No authentication",
        section: "Authentication and routing",
        when: (v) => !tunnel(v),
      },
      ...identifier("Username", true),
      {
        key: "serverName",
        label: "TLS server name",
        optional: true,
        hint: "Enter the DNS name on the proxy certificate, or leave blank to verify the IP address.",
        when: proxyTLS,
        section: "Authentication and routing",
      },
      { ...trust, when: proxyTLS, section: "Authentication and routing" },
    ],
  },
  secrets: {
    columns: ["kind", "revision", "updated"],
    description: "This preview discards secret values when you save.",
    defaults: { kind: genericCredential },
    fields: [
      { key: "kind", label: "Secret type", options: [genericCredential, "UniFi"] },
      { key: "url", label: "Console URL", type: "url", when: unifi, hint: "Use the HTTPS address of a single-site console." },
      { key: "value", label: "Secret value", type: "secret" },
      { ...trust, optional: false, empty: "Select a trust store", when: (v) => unifi(v) && v.trust !== undefined },
      {
        key: "pin",
        label: "Console certificate",
        placeholder: "Paste PEM or SHA-256 fingerprint",
        type: "textarea",
        when: (v) => unifi(v) && v.trust === undefined,
      },
    ],
  },
  queues: {
    columns: ["url", "proxy", "secret"],
    description: "An SQS message prompts a provider to check for updates.",
    defaults: {},
    fields: [
      { key: "url", label: "Queue URL", type: "url" },
      ...identifier("Access key ID"),
      { key: "secret", label: "Secret access key", ref: "secrets" },
      proxy,
    ],
  },
};
export const entry = (id: string, name: string, values: Values): Entry => ({ id, name, values });
export function trustStore(item: Entry): Entry {
  const { certificates = "", roots } = item.values;
  return { ...item, certificates: readCertificates(String(certificates), roots === "Yes") };
}
export const yes = (on?: boolean) => (on ? "Yes" : "No");
export const protocols = { dot: "DoT", doh: "DoH", tcp: "TCP", udp: "UDP" };
export function initialCatalog(
  fixtures: Record<string, unknown>,
  providers: FeedProviderDef[],
  lookup: LookupProviderDef,
): Catalog {
  const queue = required(SQS_QUEUES[0], "demo queue");
  return {
    providers: providers.map((p) => {
      const c = p.config as Record<string, string>;
      return entry(required(p.id, "provider ID"), required(p.name, "provider name"), {
        source: p.module === "github" ? "GitHub" : "HTTP",
        enabled: yes(p.enabled),
        ...(p.preset
          ? { preset: (p.preset as { id: string }).id }
          : p.module === "github"
            ? { repo: `${c.owner}/${c.repo}`, branch: c.branch || "main" }
            : { url: c.url ?? "" }),
        pattern: p.files?.length ? p.files.map((f) => f.match) : ["*.txt"],
        omit: p.exclude ?? [],
        ...(p.trigger?.kind === "cron"
          ? { trigger: "Cron", cron: p.trigger.cron }
          : p.trigger?.kind === "sqs"
            ? { trigger: "SQS" }
            : {}),
        queue: p.trigger?.kind === "sqs" ? p.trigger.queue : "",
      });
    }),
    upstreams: [
      entry("quad9-dot", "Quad9 DoT", { preset: "quad9" }),
      entry("quad9-secondary", "Quad9 secondary", { preset: "quad9", addressSlot: "v4b" }),
    ],
    groups: [
      ...(fixtures["/upstream-groups"] as { items: UpstreamGroupDef[] }).items.map((g) =>
        entry(required(g.id, "group ID"), required(g.name, "group name"), { preset: (g.preset as { id: string }).id, members: [] }),
      ),
      entry("quad9", "Quad9", { strategy: "Failover", members: ["quad9-dot", "quad9-secondary"] }),
    ],
    lookups: [
      entry(required(lookup.id, "lookup ID"), "Quad9", { module: required(lookup.module, "lookup module"), preset: (lookup.preset as { id: string }).id, group: "quad9" }),
    ],
    zones: [],
    stores: [trustStore(entry("home-ca", "Home CA", { roots: "No", certificates: HOME_CA_PEM }))],
    proxies: [
      entry("aac7e317-24d2-4bbb-9c80-f6a0a660c08f", "Outbound proxy", {
        address: "192.0.2.10:443",
        protocol: "HTTPS",
        core: "Yes",
        reach: "All gateways",
        serverName: "proxy.example.org",
      }),
    ],
    secrets: [entry("partner-key", "Partner key", { kind: genericCredential, revision: "1" })],
    queues: [
      entry(queue.id, "Partner events", {
        url: queue.queue_url,
        access: "EXAMPLEPARTNERKEY01",
        secret: "partner-key",
      }),
    ],
  };
}

export const labels: Record<string, string> = {
  enabled: "Status",
  expires: "Expires",
  kind: "Type",
  revision: "Revision",
  updated: "Updated",
  source: "Source",
  created: "Created",
  edge: "Gateway",
  profile: "Profile",
  members: "Servers",
  certificates: "Custom roots",
  ip: "IP address",
};
export function fieldName(page: Area, key: string) {
  return labels[key] ?? specs[page].fields.find((f) => f.key === key)?.label ?? key;
}
export function fieldValue(page: Area, row: Entry, key: string, all: Catalog) {
  const value = row.values[key];
  if (key === "certificates") return String(row.certificates?.length || "None");
  if (key === "enabled") return value === "Yes" ? "Enabled" : "Disabled";
  if (Array.isArray(value))
    return String(value.length + (key === "members" ? all.upstreams.filter((u) => u.owner === row.id).length : 0));
  const ref = specs[page].fields.find((f) => f.key === key)?.ref;
  if (ref) return all[ref].find((r) => r.id === value)?.name ?? "—";
  return value || "—";
}
