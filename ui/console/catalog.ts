import { PLUGIN_NAMES } from "../demo/plugins";
import { random } from "../demo/ids";
import { SECURITY_GROUP } from "../src/test/net-model";
import { required } from "../demo/required";
import { SQS_QUEUES } from "../demo/connections";
import { HOME_CA_PEM } from "../demo/home-ca";
import { readCertificates } from "./certificates";
// Form definitions for the offline review. These drafts never leave the browser.
import type {
  CertificateSummary,
  FeedProviderDef,
  UpstreamGroupDef,
  LookupModuleInfoList,
  LookupProviderDef,
} from "../src/api/schema";

import { PROTOCOLS } from "../src/features/proxies/proxy-endpoint";
import { moduleLabel } from "../src/lib/plugins";
import fixtures from "virtual:review-data";

import type { Area } from "./routes";
export { catalogPages, creation, isArea, newKind, type Area } from "./routes";
export const lookupModules = fixtures["/lookup-modules"] as LookupModuleInfoList;
export type Values = Record<string, string | string[]> & { pattern?: string[]; omit?: string[] };
// The offline demo can be served over HTTP, where randomUUID is unavailable.
export function demoId() {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (required(bytes[6], "UUID version byte") & 0x0f) | 0x40;
  bytes[8] = (required(bytes[8], "UUID variant byte") & 0x3f) | 0x80;
  const hex = Array.from(bytes, (n) => n.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

// DNS rule IDs accept up to 32 lowercase letters, digits or underscores.
export const ruleId = () => demoId().replaceAll("-", "");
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
  /** Why the provider waits for its plugin. */
  waiting?: string | null;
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
  /** May stay empty. A box then has the mark, unless `empty` says what is used instead. */
  optional?: boolean;
  hint?: string;
  help?: string;
  placeholder?: string;
  type?: "plugin" | "patterns" | "bundles" | "number" | "url" | "textarea" | "secret" | "toggle";
  min?: number;
  max?: number;
  when?: (v: Values) => boolean;
};
type Spec = { columns: [string, string, string]; defaults: Values; fields: Field[]; description: string };
const enabled: Field = { key: "enabled", label: "Enabled", type: "toggle" };
const proxy: Field = { key: "proxy", label: "Proxy", ref: "proxies", optional: true, empty: "Direct" };
const trust: Field = { key: "trust", label: "Trust store", help: "Select the certificate authorities Picket trusts for this connection. Mozilla roots uses the standard public authorities.", ref: "stores", optional: true };
const group: Field = { key: "group", label: "Upstream group", ref: "groups" };
const encrypted = (v: Values) => ["DoH", "DoT"].includes(String(v.transport));
const category: Field = { key: "category", label: "Category", options: ["Security", "Privacy", "Mixed"] };
const genericCredential = "Generic credential";
/** What a verdict lifetime takes, said beside the field and when it refuses one. */
export const LIFETIME_HINT = "Use s, m, h or d, e.g. 90m or 6h, up to 30d. Enter 0s to disable caching.";
const dns = (v: Values) => v.module === "dns";
const http = (v: Values) => v.module === "http_json";
/** Whether a lookup provider's module is a plugin's. */
export const isPluginLookup = (v: Values): boolean => typeof v.module === "string" && !lookupModules.some((m) => m.id === v.module);
/** The sources that take an access token and send it their own way. */
const repository = (v: Values) => v.source === "GitHub" || v.source === "GitLab";
function authFields(applies: (v: Values) => boolean, credentials: (v: Values) => boolean = applies): Field[] {
  return [
    {
      key: "secret",
      label: "Credential",
      ref: "secrets",
      optional: true,
      empty: "No authentication",
      when: credentials,
      section: "Authentication and routing",
    },
    {
      key: "auth",
      label: "Send as",
      options: ["Bearer token", "Custom header"],
      when: (v) => credentials(v) && !repository(v) && !!v.secret,
      section: "Authentication and routing",
    },
    {
      key: "header",
      label: "Header name",
      hint: "For example, X-API-Key",
      when: (v) => credentials(v) && !repository(v) && !!v.secret && v.auth === "Custom header",
      section: "Authentication and routing",
    },
    { ...trust, when: applies, section: "Authentication and routing" },
    { ...proxy, when: applies, section: "Authentication and routing" },
  ];
}
const builtInSources = ["HTTP", "GitHub", "GitLab", "Emerging Threats Open", "alphaMountain", "MISP"];
/** Whether a provider's source is a plugin's module. Then it holds the module's name. */
export const isPluginSource = (source: Values["source"] | undefined): boolean =>
  typeof source === "string" && source !== "" && !builtInSources.includes(source);
export function providerModuleFor(source: Values["source"] | undefined): string {
  if (source === "GitHub") return "github";
  if (source === "GitLab") return "gitlab";
  if (source === "Emerging Threats Open") return "emerging_threats";
  if (source === "alphaMountain") return "alphamountain_threat_1000";
  if (source === "MISP") return "misp";
  return "http";
}
export function providerSourceLabel(module?: string): string {
  if (module === "github") return "GitHub";
  if (module === "gitlab") return "GitLab";
  if (module === "emerging_threats") return "Emerging Threats Open";
  if (module === "alphamountain_threat_1000") return "alphaMountain";
  if (module === "misp") return "MISP";
  return "HTTP";
}
export function providerListsFiles(values: Values): boolean {
  return (
    repository(values) ||
    values.source === "Emerging Threats Open" ||
    values.source === "MISP"
  );
}
export function providerFixedFile(values: Values): string {
  if (isPluginSource(values.source)) return "domains.txt";
  return values.source === "alphaMountain" ? "community-threat-1000" : "response";
}
export function providerAllowedFormats(values: Values): readonly string[] | undefined {
  if (values.source === "Emerging Threats Open") return ["plain", "suricata"];
  if (values.source === "alphaMountain" || values.source === "MISP") return ["plain"];
  return undefined;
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
      { key: "source", label: "Source", options: builtInSources },
      enabled,
      { key: "url", label: "Download URL", type: "url", when: (v) => v.source === "HTTP" },
      { key: "repo", label: "Repository", hint: "owner/repository", when: (v) => v.source === "GitHub" },
      { key: "server", label: "GitLab server", type: "url", optional: true, placeholder: "https://gitlab.com", when: (v) => v.source === "GitLab" },
      { key: "project", label: "Project path", hint: "group/project", when: (v) => v.source === "GitLab" },
      { key: "branch", label: "Branch", optional: true, placeholder: "main", when: repository },
      { key: "folder", label: "Folder", optional: true, placeholder: "lists", when: (v) => v.source === "GitLab" },
      {
        key: "suricataVersion",
        label: "Suricata version",
        placeholder: "8.0.7",
        when: (v) => v.source === "Emerging Threats Open",
      },
      {
        key: "baseUrl",
        label: "Mirror base URL",
        type: "url",
        optional: true,
        placeholder: "https://mirror.example.org",
        when: (v) => v.source === "Emerging Threats Open",
      },
      {
        key: "minRiskScore",
        label: "Minimum risk score",
        placeholder: "7.0",
        when: (v) => v.source === "alphaMountain",
      },
      {
        key: "feedUrl",
        label: "CSV URL",
        type: "url",
        optional: true,
        placeholder: "https://files.example.org/threats.csv",
        when: (v) => v.source === "alphaMountain",
      },
      {
        key: "mispUrl",
        label: "MISP server URL",
        type: "url",
        placeholder: "https://misp.example.org",
        when: (v) => v.source === "MISP",
      },
      {
        key: "toIdsOnly",
        label: "IDS-flagged attributes only",
        type: "toggle",
        when: (v) => v.source === "MISP",
      },
      {
        key: "publishedOnly",
        label: "Published events only",
        type: "toggle",
        when: (v) => v.source === "MISP",
      },
      { key: "pluginConfig", label: "Plugin settings", type: "plugin", optional: true, when: (v) => isPluginSource(v.source) },
      {
        key: "pattern",
        label: "File patterns", help: "A pattern selects files for future checks. For example, lists/*.txt matches files directly in lists, while lists/**/*.txt also searches subfolders.",
        type: "patterns",
        section: "File selection",
        when: providerListsFiles,
      },
      {
        key: "omit",
        label: "Exclusions", help: "A matching exclusion wins even when a file matches a selection pattern. Changing a pattern leaves existing feeds in place.",
        type: "patterns",
        optional: true,
        section: "File selection",
        when: providerListsFiles,
      },
      { key: "trigger", label: "Schedule", help: "Dynamic learns when feeds usually change. SQS checks when a queue message arrives. Fixed schedules and cron expressions use UTC." },
      { key: "cron", label: "Cron expression", when: (v) => v.trigger === "Cron" },
      { key: "queue", label: "SQS queue", help: "A message in this queue prompts Core to check the provider for new or updated files.", ref: "queues", when: (v) => v.trigger === "SQS" },
      ...authFields(
        () => true,
        (v) => v.source === "HTTP" || repository(v) || v.source === "MISP",
      ),
    ],
  },
  lookups: {
    columns: ["module", "category", "failure"],
    description: "Choose when to run this provider on each profile. These settings apply to every profile that uses it.",
    defaults: { module: "dns", group: "cloudflare" },
    fields: [
      { key: "module", label: "Module", options: lookupModules.map((m) => m.id) },
      category,
      { key: "pluginConfig", label: "Plugin settings", type: "plugin", when: isPluginLookup, optional: true },
      { ...group, when: dns },
      { key: "qtype", label: "DNS lookup type", help: "The record type Picket asks this provider for. Query types under Lookup scope control which client requests trigger a check.", options: ["A", "AAAA"], when: dns },
      { key: "test", label: "Self-test name", help: "Use a domain with a known result. The test compares the provider’s reply with the expected verdict.", optional: true, when: (v) => dns(v) || http(v), section: "Self-test" },
      {
        key: "expected",
        label: "Expected verdict",
        options: ["block", "clean"],
        when: (v) => (dns(v) || http(v)) && !!v.test,
        section: "Self-test",
      },
      { key: "schedule", label: "Schedule (UTC)", help: "Sets when Core runs the self-test. This schedule does not limit checks triggered by client requests.", when: (v) => (dns(v) || http(v)) && !!v.test, section: "Self-test" },
      {
        key: "url",
        label: "HTTPS URL",
        type: "url",
        hint: "Use {domain} after the host, e.g. https://lookup.example/check/{domain}",
        when: http,
      },
      { key: "method", label: "HTTP method", options: ["GET", "POST"], when: http },
      { key: "path", label: "Verdict path", help: "Select the value in the JSON reply that Picket will compare with your Block if and Clean if conditions.", hint: "JSONPath, e.g. $.risk_score", when: http },
      { key: "block", label: "Block if", hint: "For example, >= 7. Set this, Clean if or both.", optional: true, when: http },
      { key: "clean", label: "Clean if", hint: "For example, < 4", optional: true, when: http },
      ...authFields((v) => http(v) || isPluginLookup(v), http),
      {
        ...group,
        key: "dnsGroup",
        label: "Resolve host through", help: "Choose the DNS servers used to find the lookup service itself. The name being checked is sent to the service over HTTPS.",
        optional: true,
        empty: "Automatic",
        when: (v) => !dns(v) && !v.proxy,
        section: "Authentication and routing",
      },
      ...["Block", "Clean"].map((verdict): Field => ({
        key: verdict.toLowerCase() + "TTL",
        section: "Verdict cache",
        label: verdict + " lifetime",
        help: "How long Picket reuses a " + verdict.toLowerCase() + " verdict for the same name. Longer lifetimes save requests but delay changes. Enter 0s to disable caching.",
        hint: LIFETIME_HINT,
      })),
      {
        key: "failure", section: "Advanced", label: "Failure mode", options: ["Open", "Closed"], when: (v) => !isPluginLookup(v),
        help: "If a lookup fails or times out before the DNS answer, Open lets the query continue. Closed blocks it. Background lookups cannot change an answer already sent.",
      },
      {
        key: "timeout", section: "Advanced", label: "Before answer timeout (ms)", type: "number", min: 1, max: 10000, when: (v) => !isPluginLookup(v),
        help: "How long the gateway waits for this provider from query start. All before-answer providers run in parallel, capped by the profile’s before-answer lookup budget.",
      },
      {
        key: "background", section: "Advanced", label: "Request timeout (ms)", type: "number", min: 1, max: 120000,
        help: "Limits background checks and requests that continue to fill the cache after the gateway stops waiting.",
      },
      {
        key: "qtypes",
        label: "Query types", help: "Run this provider only for these client request types. An empty selection stops checks for all query types.",
        section: "Lookup scope",
        many: true,
        optional: true,
        empty: "No queries",
        options: ["A", "AAAA", "HTTPS", "CNAME", "SVCB", "MX", "TXT", "NS", "PTR", "SRV", "CAA", "SOA"],
      },
      {
        key: "include_bundles",
        label: "Only check names in", help: "Limit checks to names matched by one of these bundles. Leave empty to check all eligible names.",
        section: "Lookup scope",
        type: "bundles",
        many: true,
        optional: true,
        empty: "All names",
      },
      {
        key: "exclude_bundles",
        label: "Skip names in", help: "Skip this provider for matching names. An exclusion wins if a name is also in a bundle selected above.",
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
      {
        key: "operator", label: "DNS provider", when: (v) => !v.preset, placeholder: "Choose or add a provider",
        help: "Picket uses this name to avoid asking a DNS provider to double-check its own answers. Use the same name for servers run by the same provider: choose one, or type a new one, such as office-dns.",
      },
      { key: "transport", label: "Protocol", options: ["DoT", "DoH", "UDP", "TCP"] },
      { key: "ip", label: "IP address" },
      { key: "port", label: "Port", type: "number", min: 1, max: 65535 },
      { key: "host", label: "TLS hostname", help: "The DNS name on the server certificate. Picket connects to the configured IP address and checks the certificate against this name.", when: encrypted },
      { key: "path", label: "Request path", when: (v) => v.transport === "DoH" },
      { ...trust, when: encrypted },
    ],
  },
  groups: {
    columns: ["strategy", "members", "proxy"],
    description: "Group DNS servers for profiles, lookups and forwarding.",
    defaults: { members: [] },
    fields: [
      { key: "strategy", label: "Strategy", help: "Fastest favours the server that has been responding most quickly. Failover tries servers in the order shown.", options: ["Fastest", "Failover"] },
      { key: "members", label: "Upstreams", ref: "upstreams", many: true },
      { key: "optimistic", label: "Optimistic caching", help: "Use an expired answer immediately while refreshing it in the background. The gateway’s cache settings limit how long an expired answer remains available.", type: "toggle" },
      proxy,
    ],
  },
  zones: {
    columns: ["group", "fallback", "zone"],
    description: "Route a domain and its subdomains to a specific upstream group.",
    defaults: { fallback: "None", group: "cloudflare" },
    fields: [{ key: "zone", label: "Domain" }, group, { key: "fallback", label: "Fallback", help: "If this zone’s group is down, None returns a DNS failure. Default sends the name to the profile’s usual upstream group, which could expose private names.", options: ["None", "Default"] }],
  },
  stores: {
    columns: ["roots", "certificates", "updated"],
    description: "Choose the roots trusted for encrypted connections.",
    defaults: { roots: "Yes" },
    fields: [
      { key: "roots", label: "Include Mozilla roots", help: "Trust the standard public certificate authorities alongside any you add. Turn this off to trust only your own certificates.", type: "toggle" },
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
      { key: "core", label: "Reachable from Core", help: "Enable this if Core can connect to the proxy. Core needs access to use it for feed downloads or SQS.", type: "toggle" },
      { key: "reach", label: "Gateway access", help: "Choose which gateways can use this proxy. Their routing settings determine which requests go through it.", options: ["No gateways", "All gateways", "Selected gateways"] },
      { key: "reachableEdges", label: "Gateways", when: (v) => v.reach === "Selected gateways" },
      { key: "certificate", label: "Client certificate (PEM)", help: "The proxy uses this certificate to verify Picket’s identity. Select the matching private key below.", type: "textarea", when: tunnel },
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
    description: "Secrets hold credential values only. Controller URLs and certificate trust are configured on each gateway.",
    defaults: { kind: genericCredential },
    fields: [
      { key: "value", label: "Secret value", type: "secret" },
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
export const protocolName = (id: string) => (Object.hasOwn(protocols, id) ? protocols[id as keyof typeof protocols] : id.toUpperCase());
type SourceConfig = Record<string, string | number | boolean | undefined>;
function gitlabFields(c: SourceConfig): Values {
  return {
    project: String(c.project ?? ""),
    ...(c.base_url ? { server: String(c.base_url) } : {}),
    ...(c.branch ? { branch: String(c.branch) } : {}),
    ...(c.folder ? { folder: String(c.folder) } : {}),
  };
}
function providerSourceFields(p: FeedProviderDef, c: SourceConfig): Values {
  if (p.preset) return { preset: (p.preset as { id: string }).id };
  if (p.module === "github") return { repo: `${c.owner}/${c.repo}`, branch: String(c.branch || "main") };
  if (p.module === "gitlab") return gitlabFields(c);
  if (p.module === "emerging_threats") {
    return {
      suricataVersion: String(c.suricata_version || "8.0.7"),
      ...(c.base_url ? { baseUrl: String(c.base_url) } : {}),
    };
  }
  if (p.module === "alphamountain_threat_1000") {
    return {
      minRiskScore: String(c.min_risk_score ?? "7.0"),
      ...(c.url ? { feedUrl: String(c.url) } : {}),
    };
  }
  if (p.module === "misp") {
    return {
      mispUrl: String(c.url ?? ""),
      toIdsOnly: yes(c.to_ids_only !== false),
      publishedOnly: yes(Boolean(c.published_only)),
    };
  }
  return { url: String(c.url ?? "") };
}

function providerTriggerFields(trigger: FeedProviderDef["trigger"]): Values {
  if (trigger?.kind === "cron") return { trigger: "Cron", cron: trigger.cron };
  if (trigger?.kind === "sqs") return { trigger: "SQS" };
  return {};
}

export function initialCatalog(
  fixtures: Record<string, unknown>,
  providers: FeedProviderDef[],
  lookup: LookupProviderDef,
): Catalog {
  const queue = required(SQS_QUEUES[0], "demo queue");
  return {
    providers: providers.map((p) => {
      const c = p.config as Record<string, string | number | boolean | undefined>;
      return entry(required(p.id, "provider ID"), required(p.name, "provider name"), {
        source: providerSourceLabel(p.module),
        enabled: yes(p.enabled),
        ...providerSourceFields(p, c),
        pattern: p.files?.length ? p.files.map((f) => f.match) : ["*.txt"],
        omit: p.exclude ?? [],
        ...providerTriggerFields(p.trigger),
        queue: p.trigger?.kind === "sqs" ? p.trigger.queue : "",
      });
    }),
    upstreams: [
      entry("quad9-dot", "Quad9 DoT", { preset: "quad9" }),
      entry("quad9-secondary", "Quad9 secondary", { preset: "quad9", addressSlot: "v4b" }),
      entry("home-dns-server", "Home DNS server", { operator: "home-dns", transport: "UDP", ip: "192.0.2.53", port: "53" }),
    ],
    groups: [
      ...(fixtures["/upstream-groups"] as { items: UpstreamGroupDef[] }).items.map((g) =>
        entry(required(g.id, "group ID"), required(g.name, "group name"), { preset: (g.preset as { id: string }).id, members: [] }),
      ),
      entry(SECURITY_GROUP.id, SECURITY_GROUP.name, { preset: SECURITY_GROUP.preset.id, members: [] }),
      entry("quad9", "Quad9", { strategy: "Failover", members: ["quad9-dot", "quad9-secondary"] }),
      entry("home-lan", "Home LAN", { strategy: "Failover", members: ["home-dns-server"] }),
    ],
    lookups: [
      entry(required(lookup.id, "lookup ID"), "Quad9", { module: required(lookup.module, "lookup module"), preset: (lookup.preset as { id: string }).id, group: "quad9" }),
    ],
    zones: [entry("localdomain", "Home LAN", { zone: "localdomain", group: "home-lan", fallback: "None" })],
    stores: [trustStore(entry("home-ca", "Home CA", { roots: "No", certificates: HOME_CA_PEM }))],
    proxies: [
      entry("outbound-proxy", "Outbound proxy", {
        address: "192.0.2.10:443",
        protocol: "HTTPS",
        core: "Yes",
        reach: "All gateways",
        serverName: "proxy.example.org",
      }),
    ],
    secrets: [entry("partner-key", "Partner key", { kind: genericCredential, revision: random("secret:partner-key", 16) })],
    queues: [
      entry(queue.id, queue.name, {
        url: queue.queue_url,
        access: queue.access_key_id,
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
  roots: "Mozilla roots",
  certificates: "Custom roots",
  ip: "IP address",
};
export function fieldName(page: Area, key: string) {
  return labels[key] ?? specs[page].fields.find((f) => f.key === key)?.label ?? key;
}
/** The module that an entry names, if `key` is that. */
export function moduleValue(page: Area, { values }: Entry, key: string): string | undefined {
  if (page === "providers" && key === "source") return moduleLabel(String(values.source), isPluginSource(values.source), PLUGIN_NAMES.get(String(values.source)));
  if (page === "lookups" && key === "module") return moduleLabel(String(values.module), isPluginLookup(values), PLUGIN_NAMES.get(String(values.module)));
  return undefined;
}
export function fieldValue(page: Area, row: Entry, key: string, all: Catalog) {
  const value = row.values[key];
  const module = moduleValue(page, row, key);
  if (module !== undefined) return module;
  if (key === "certificates") return String(row.certificates?.length || "None");
  if (key === "enabled" && value === "Yes") return row.waiting ? "Waiting for plugin" : "Enabled";
  if (key === "enabled") return "Disabled";
  if (Array.isArray(value))
    return String(value.length + (key === "members" ? all.upstreams.filter((u) => u.owner === row.id).length : 0));
  const field = specs[page].fields.find((f) => f.key === key);
  if (field?.ref) return (value ? all[field.ref].find((r) => r.id === value)?.name : field.empty) ?? "—";
  return value || "—";
}
