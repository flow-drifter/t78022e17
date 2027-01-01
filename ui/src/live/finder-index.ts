import type {
  Alert,
  BindingView,
  BundleDef,
  EdgeView,
  FeedDef,
  FeedProviderDef,
  ForwardZoneDef,
  LookupProviderDef,
  NetworkView,
  PluginView,
  LookupModuleInfo,
  PolicyRow,
  ProfileDef,
  ProxyDef,
  SecretView,
  SettingsView,
  SqsQueueDef,
  TrustStoreDef,
  UnifiClientView,
  UnifiDeviceView,
  UpstreamDef,
  UpstreamGroupDef,
} from "@/api/types";
import { connectionWords } from "@/features/edges/facts";
import { guardDisplay } from "@/features/edges/guard";
import { disabledLabel } from "@/features/feeds/state";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { formatOptionKeys } from "@/lib/feed-formats";
import { isIpAddress } from "@/lib/ip";
import { hasOwnLookupForm } from "@/lib/plugins";
import { secretNameOf } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import { pageMatchesFinder } from "../../console/finder-input";
import { deviceKind } from "../../console/art";
import { fmt, pages, SEARCH_PAGES, type LiveFilters, type Page } from "../../console/routes";
import { fieldPath } from "../../console/setting-focus";
import {
  ADMIN_ACCESS_FIELDS,
  ADMIN_CORE_BIND_FIELDS,
  ADMIN_CORE_PORTS,
  ADMIN_EDGE_DNS_PORTS,
} from "./administration";
import { edgeDnsPortDefaults } from "./defaults";
import {
  clientSearchFields,
  combineClients,
  describeClientConnection,
  type CombinedClientRow,
} from "./client-model";
import { adoptionWords, findGatewayDevice, isPrimaryGatewayDevice } from "./edges";
import { hasUnescapedStar } from "./providers";
import {
  buildUnifiedNetworkRows,
  encodeNetworkKey,
  networkNames,
  networkProtectionSummary,
  networkSearchTokens,
} from "./network-model";
import { resolveProfileColour } from "./profile-label";
import { secretDisplayName } from "./references";
import { LIVE_SETTINGS_FIELDS } from "./settings";
import { unifiClientKey, unifiClientRowId, unifiDeviceKey, unifiDeviceRowId } from "./unifi-identity";

export interface LiveSettingTarget {
  id: string;
  name: string;
  detail?: string;
  disabled?: string;
}

export interface LiveSettingHit {
  page: Page;
  id?: string;
  name: string;
  field: string;
  tab?: "Feeds";
  fallback?: string;
  aliases: string;
  detail: string;
  targets?: LiveSettingTarget[];
}

export interface FinderResult {
  page: Page;
  name: string;
  id?: string;
  search?: string;
  filters?: LiveFilters;
  tab?: "Settings" | "Feeds";
  field?: string;
  detail: string;
  severity?: "critical" | "warning" | "info";
  state?: string;
  /** The mark of something disabled. */
  disabled?: string;
  setting?: LiveSettingHit;
  /** Shows every match of the page in the search itself. */
  all?: true;
}

export interface FinderData {
  edges?: EdgeView[];
  unifiDevices?: UnifiDeviceView[];
  unifiClients?: UnifiClientView[];
  profiles?: ProfileDef[];
  networks?: NetworkView[];
  networkBindings?: BindingView[];
  networkPolicies?: PolicyRow[];
  bundles?: BundleDef[];
  feeds?: FeedDef[];
  providers?: FeedProviderDef[];
  upstreams?: UpstreamDef[];
  groups?: UpstreamGroupDef[];
  zones?: ForwardZoneDef[];
  lookups?: LookupProviderDef[];
  alerts?: Alert[];
  secrets?: SecretView[];
  stores?: TrustStoreDef[];
  proxies?: ProxyDef[];
  queues?: SqsQueueDef[];
  plugins?: PluginView[];
  lookupModules?: Pick<LookupModuleInfo, "id" | "name">[];
  downloadModules?: { id: string; name?: string | null; lists_files?: boolean }[];
  settings?: SettingsView;
}

interface SettingDescriptor {
  page: Page;
  section?: string;
  name: string;
  field: string;
  fallback?: string;
  aliases: string;
  detail: string;
}

const SAFETY_SETTING_DESCRIPTORS: readonly SettingDescriptor[] = [
  {
    page: "settings",
    section: "safety",
    name: "Security",
    field: "Security",
    aliases: "safety checks warninglist reference bundles security",
    detail: "Settings · Safety checks",
  },
  {
    page: "settings",
    section: "safety",
    name: "Privacy",
    field: "Privacy",
    aliases: "safety checks warninglist reference bundles privacy",
    detail: "Settings · Safety checks",
  },
  {
    page: "settings",
    section: "safety",
    name: "Mixed",
    field: "Mixed",
    aliases: "safety checks warninglist reference bundles mixed",
    detail: "Settings · Safety checks",
  },
];

const ADMIN_STATIC_DESCRIPTORS: readonly SettingDescriptor[] = [
  {
    page: "admin",
    name: "Change password",
    field: "Change password",
    aliases: "admin password current new",
    detail: "Administration · Current session",
  },
  {
    page: "admin",
    name: "Idle timeout",
    field: "Idle timeout",
    aliases: "session limits idle timeout minutes duration web.session_idle",
    detail: "Administration · Session limits",
  },
  {
    page: "admin",
    name: "Maximum session",
    field: "Maximum session",
    aliases: "session limits lifetime minutes duration web.session_lifetime",
    detail: "Administration · Session limits",
  },
  ...ADMIN_ACCESS_FIELDS.map(
    (label): SettingDescriptor => ({
      page: "admin",
      name: label,
      field: label,
      aliases: "https tls certificate dns doh dot hostnames advertised addresses ip web.addresses",
      detail: "Administration · HTTPS and DNS",
    }),
  ),
  {
    page: "admin",
    name: "Certificate file",
    field: "Certificate file",
    aliases: "https tls pem certificate file path",
    detail: "Administration · HTTPS and DNS",
  },
  {
    page: "admin",
    name: "Private key file",
    field: "Private key file",
    aliases: "https tls pem private key file path",
    detail: "Administration · HTTPS and DNS",
  },
  ...ADMIN_CORE_PORTS.map(
    ([, label, base]): SettingDescriptor => ({
      page: "admin",
      name: label,
      field: label,
      aliases: `core ports binds ${base}`,
      detail: "Administration · Core ports and binds",
    }),
  ),
  ...ADMIN_CORE_BIND_FIELDS.map(
    (label): SettingDescriptor => ({
      page: "admin",
      name: label,
      field: label,
      aliases: "core ports bind address plain http downloads listener",
      detail: "Administration · Core ports and binds",
    }),
  ),
  ...ADMIN_EDGE_DNS_PORTS.map(
    ([key, label]): SettingDescriptor => ({
      page: "admin",
      name: label,
      field: label,
      aliases: `edge dns listener dot doh ${edgeDnsPortDefaults[key]}`,
      detail: "Administration · Gateway DNS ports",
    }),
  ),
  {
    page: "admin",
    name: "Release verification keys",
    field: "Release verification keys",
    aliases: "instance identity public keys minisign release verification",
    detail: "Administration · Instance identity",
  },
];

const CA_DESCRIPTORS: readonly SettingDescriptor[] = [
  {
    page: "ca",
    name: "Permitted zones",
    field: "Permitted zones",
    aliases: "lan ca root certificate rotate permitted zones",
    detail: "LAN CA",
  },
];

interface ResourceSettingSpec {
  page: Page;
  field: string;
  aliases: string;
  /** What to call it where `field`, the control that it opens on, says something else. */
  name?: string;
  /** The tab that it is, where it has one of its own. */
  tab?: "Feeds";
}

interface RecordSettingSpec<T> extends ResourceSettingSpec {
  /** Whether the record's form has it. */
  when?: (record: T, data: FinderData) => boolean;
}

const settingsOf = <T>(
  page: Page,
  ...rows: [field: string, aliases: string, when?: RecordSettingSpec<T>["when"]][]
): RecordSettingSpec<T>[] => rows.map(([field, aliases, when]) => ({ page, field, aliases, when }));

const FEED_COMMON_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "feeds", field: "Enabled", aliases: "feed active status" },
  { page: "feeds", field: "Category", aliases: "feed category security privacy mixed" },
  { page: "feeds", field: "Strict hostnames", aliases: "idna2008 format options" },
];

const FEED_DOWNLOAD_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "feeds", field: "Change limit (%)", aliases: "update thresholds gates change ratio" },
  { page: "feeds", field: "Confirmation delay", aliases: "update thresholds gates confirm after" },
];

/** A feed shows these only where they are set or stopped its newest update. Links lead to them, and the search leaves them out. */
const FEED_STOPPING_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "feeds", field: "Unreadable lines (%)", aliases: "" },
  { page: "feeds", field: "Large drop (%)", aliases: "" },
  { page: "feeds", field: "Fewest entries", aliases: "" },
  { page: "feeds", field: "Most entries", aliases: "" },
];

const FEED_MODE_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "feeds", field: "DNS rules", aliases: "rule handling modes" },
  { page: "feeds", field: "IP rules", aliases: "rule handling modes" },
  { page: "feeds", field: "Browser rules", aliases: "rule handling modes" },
  { page: "feeds", field: "Original Suricata signatures", aliases: "rule handling modes ids" },
  { page: "feeds", field: "Expire missing DNS rules after", aliases: "rule handling aggregate expire" },
  { page: "feeds", field: "Expire missing IP rules after", aliases: "rule handling aggregate expire" },
  { page: "feeds", field: "Expire missing Browser rules after", aliases: "rule handling aggregate expire" },
  { page: "feeds", field: "Expire missing IDS rules after", aliases: "rule handling aggregate expire" },
];

const PROFILE_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "profiles", field: "Profile name", aliases: "profile" },
  { page: "profiles", field: "DNS name", aliases: "profile doh dot hostname" },
  { page: "profiles", field: "Profile colour", aliases: "profile color" },
  { page: "profiles", field: "Block bundles", aliases: "profile lists feeds" },
  { page: "profiles", field: "Allow bundles", aliases: "profile lists feeds exceptions" },
  { page: "profiles", field: "Trial bundles", aliases: "profile lists feeds test" },
  { page: "profiles", field: "Upstream group", aliases: "profile dns forwarding" },
  { page: "profiles", field: "Forward zones", aliases: "profile dns forwarding" },
  { page: "profiles", field: "Lookup providers", aliases: "profile lookups phase before answering after answering" },
  { page: "profiles", field: "Query log", aliases: "profile logging privacy" },
  { page: "profiles", field: "Block response", aliases: "profile blocked queries nxdomain zero ip" },
  { page: "profiles", field: "Custom block IPv4 address", aliases: "profile block response custom ip" },
  { page: "profiles", field: "Custom block IPv6 address", aliases: "profile block response custom ip" },
  { page: "profiles", field: "Blocked reply lifetime (seconds)", aliases: "profile block ttl" },
  { page: "profiles", field: "Minimum answer TTL (seconds)", aliases: "profile answer lifetime ttl" },
  { page: "profiles", field: "Maximum answer TTL (seconds)", aliases: "profile answer lifetime ttl" },
  { page: "profiles", field: "Answer checks", aliases: "profile response checks" },
  { page: "profiles", field: "Private reverse lookups", aliases: "profile ptr reverse dns" },
  { page: "profiles", field: "Temporary allows", aliases: "profile temporary access permits" },
  { page: "profiles", field: "Lookup time budget (ms)", aliases: "profile lookup timeout" },
  { page: "profiles", field: "Feed categories that alert", aliases: "profile traffic alerts" },
  { page: "profiles", field: "Lookup alert scope", aliases: "profile traffic alerts" },
];

const NETWORK_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "networks", field: "Default profile", aliases: "network profile dns assignment" },
  { page: "networks", field: "Additional profiles", aliases: "network profile doh dot named" },
  { page: "networks", field: "Destination firewall", aliases: "network firewall monitor enforce" },
  { page: "networks", field: "Admit entries from DNS answers", aliases: "network firewall destination" },
  { page: "networks", field: "Firewall scope", aliases: "network firewall granularity global all devices gateway" },
  { page: "networks", field: "When set is full", aliases: "network firewall full" },
  { page: "networks", field: "Confirm before answering (Enforce)", aliases: "network firewall confirm" },
];

const EDGE_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "unifi", field: "Gateway name", aliases: "edge name" },
  { page: "unifi", field: "Key fingerprint", aliases: "edge key sha256" },
  { page: "unifi", field: "Install Picket edge updates automatically", aliases: "edge auto update" },
  { page: "unifi", field: "Queries per second", aliases: "edge limits client qps rate" },
  { page: "unifi", field: "Simultaneous queries", aliases: "edge limits client inflight concurrency" },
  { page: "unifi", field: "Records per answer set", aliases: "edge limits max rrset records" },
  { page: "unifi", field: "Cache size (MiB)", aliases: "edge cache size mib" },
  { page: "unifi", field: "Keep expired answers (seconds)", aliases: "edge cache stale max age" },
  { page: "unifi", field: "Expired answer TTL (seconds)", aliases: "edge cache stale ttl" },
  { page: "unifi", field: "Uses before prefetch", aliases: "edge cache prefetch min hits" },
  { page: "unifi", field: "Firewall acknowledgement wait (ms)", aliases: "edge firewall ack wait" },
  { page: "unifi", field: "Records per batch", aliases: "edge logging batch max" },
  { page: "unifi", field: "Write to disk after (seconds)", aliases: "edge logging spool after" },
  { page: "unifi", field: "Spool limit (MiB)", aliases: "edge logging spool max mib" },
  { page: "unifi", field: "SSD limit (MiB)", aliases: "edge logging ssd spool max mib" },
  { page: "unifi", field: "Keep query timing details", aliases: "edge logging query waterfall timing" },
  { page: "unifi", field: "Bundles (MiB)", aliases: "edge memory bundle budget mib" },
  { page: "unifi", field: "Changes since build (MiB)", aliases: "edge memory overlay budget mib" },
  { page: "unifi", field: "Lookup verdicts (MiB)", aliases: "edge memory verdict budget mib" },
  { page: "unifi", field: "Console URL", aliases: "unifi controller url" },
  { page: "unifi", field: "API key secret name", aliases: "unifi controller api key secret" },
  { page: "unifi", field: "Console certificate", aliases: "unifi controller tls pem sha-256 fingerprint pin ca trust store" },
];

const DEVICE_ASSIGNMENT_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "clients", field: "Default profile", aliases: "client dns profile assignment" },
  { page: "clients", field: "Additional profiles", aliases: "client profile doh dot named" },
  { page: "clients", field: "Client name", aliases: "client rename alias unifi" },
  { page: "unifi", field: "Default profile", aliases: "device dns profile assignment" },
  { page: "unifi", field: "Additional profiles", aliases: "device profile doh dot named" },
  { page: "unifi", field: "UniFi device name", aliases: "device rename unifi" },
];

const LOOKUP_COMMON_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "Name", aliases: "lookup provider name" },
  { page: "lookups", field: "Category", aliases: "lookup provider category security privacy mixed" },
  { page: "lookups", field: "Background timeout (ms)", aliases: "lookup timeout async after answer background" },
  { page: "lookups", field: "Block verdict lifetime (seconds)", aliases: "lookup cache ttl block" },
  { page: "lookups", field: "Clean verdict lifetime (seconds)", aliases: "lookup cache ttl clean" },
  { page: "lookups", field: "Unknown verdict lifetime (seconds)", aliases: "lookup cache ttl unknown" },
  { page: "lookups", field: "Error cache lifetime (seconds)", aliases: "lookup cache ttl error" },
  { page: "lookups", field: "Query types", aliases: "lookup scope qtypes query types" },
];

/** A plugin is asked after the answer only, and its self-test comes from its own settings. */
const LOOKUP_BUILT_IN_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "Enable self-test", aliases: "lookup provider self test health check" },
  { page: "lookups", field: "Before-answer timeout (ms)", aliases: "lookup timeout inline sync before answer" },
  { page: "lookups", field: "Failure mode", aliases: "lookup fail mode open closed before answer timeout error" },
  { page: "lookups", field: "Retry failed before-answer checks", aliases: "lookup retries async background" },
];

const LOOKUP_SELFTEST_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "Test domain", aliases: "lookup self test domain name" },
  { page: "lookups", field: "Expected verdict", aliases: "lookup self test expect block clean" },
  { page: "lookups", field: "Self-test schedule", aliases: "lookup self test cron schedule" },
];

const LOOKUP_DNS_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "Lookup preset", aliases: "dns lookup preset" },
  { page: "lookups", field: "Upstream group", aliases: "dns lookup upstream group servers" },
  { page: "lookups", field: "Query type", aliases: "dns lookup query type qtype" },
];

const LOOKUP_RULES_SETTING: ResourceSettingSpec = {
  page: "lookups",
  field: "Verdict rules",
  aliases: "dns lookup order conditions response code nxdomain",
};

const LOOKUP_HTTP_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "HTTP method", aliases: "http lookup method get post" },
  { page: "lookups", field: "URL template", aliases: "http lookup url endpoint" },
  { page: "lookups", field: "Verdict JSONPath", aliases: "http lookup verdict path jsonpath" },
  { page: "lookups", field: "Block condition", aliases: "http lookup verdict block if" },
  { page: "lookups", field: "Clean condition", aliases: "http lookup verdict clean if" },
];

const LOOKUP_ROUTE_SETTINGS: readonly ResourceSettingSpec[] = [
  { page: "lookups", field: "Outbound proxy", aliases: "http lookup proxy egress" },
  { page: "lookups", field: "DNS group", aliases: "http lookup direct dns group" },
  { page: "lookups", field: "Trust store", aliases: "http lookup tls trust store ca" },
];

const decides = ({ purpose }: BundleDef) => purpose !== "ids" && purpose !== "ignore";
const blocks = ({ purpose = "block" }: BundleDef) => purpose === "block";
const BUNDLE_SETTINGS: readonly RecordSettingSpec<BundleDef>[] = [
  { page: "bundles", field: "Feeds", name: "Source feeds", tab: "Feeds", aliases: "bundle members lists" },
  ...settingsOf<BundleDef>(
    "bundles",
    ["Memory cap (MiB)", "bundle memory limit", blocks],
    ["Ignore bundle", "bundle ignore exceptions", blocks],
    ["Pattern budget (MiB)", "bundle memory wildcards regular expressions", decides],
  ),
];

const fromModule = (...modules: string[]) => ({ module }: FeedProviderDef) => modules.includes(module ?? "");
const readsTar = ({ module, config }: FeedProviderDef) => module === "http" && (config as { archive?: unknown } | undefined)?.archive === "tar";
const addsFiles = (provider: FeedProviderDef, { downloadModules }: FinderData) =>
  Boolean(provider.files?.some(({ match }) => hasUnescapedStar(match))) || readsTar(provider) ||
  Boolean(downloadModules?.find(({ id }) => id === provider.module)?.lists_files);
const PROVIDER_SETTINGS = settingsOf<FeedProviderDef>(
  "providers",
  ["Enabled", "feed provider active status"],
  ["Repository owner", "github source", fromModule("github")],
  ["Repository name", "github source", fromModule("github")],
  ["GitLab server", "gitlab source url", fromModule("gitlab")],
  ["Project path", "gitlab source", fromModule("gitlab")],
  ["Branch", "github gitlab source", fromModule("github", "gitlab")],
  ["Folder", "gitlab source", fromModule("gitlab")],
  ["Credential secret", "github gitlab token authorization header", fromModule("github", "gitlab", "http", "misp")],
  ["Suricata version", "emerging threats source", fromModule("emerging_threats")],
  ["Mirror base URL", "emerging threats source", fromModule("emerging_threats")],
  ["CSV URL", "alphamountain source", fromModule("alphamountain_threat_1000")],
  ["Minimum risk score (0–10)", "alphamountain source", fromModule("alphamountain_threat_1000")],
  ["Download URL", "http source", fromModule("http")],
  ["Archive format", "http source zip", fromModule("http")],
  ["MISP base URL", "misp source", fromModule("misp")],
  ["Attribute types", "misp source", fromModule("misp")],
  ["IDS-flagged attributes only", "misp source to_ids", fromModule("misp")],
  ["Published events only", "misp source", fromModule("misp")],
  ["Proxy", "feed provider egress route"],
  ["Trust store", "feed provider tls ca"],
  ["Check schedule", "feed provider trigger dynamic cron how often jitter sqs queue backstop interval"],
  ["Minimum interval", "feed provider check schedule limit"],
  ["Files to add", "feed provider add feeds automatically patterns", addsFiles],
);

const encrypted = ({ protocol }: UpstreamDef) => protocol === "dot" || protocol === "doh";
const UPSTREAM_SETTINGS = settingsOf<UpstreamDef>(
  "upstreams",
  ["Preset", "upstream preset"],
  ["Protocol", "upstream dot doh udp tcp"],
  ["IP address", "upstream server"],
  ["Port", "upstream server"],
  ["TLS hostname", "upstream certificate sni", encrypted],
  ["DoH path", "upstream https url", ({ protocol }) => protocol === "doh"],
  ["Trust store", "upstream tls ca", encrypted],
  ["DNS provider", "upstream operator", ({ preset }) => !preset],
);

const GROUP_SETTINGS = settingsOf<UpstreamGroupDef>(
  "groups",
  ["Preset", "upstream group preset"],
  [
    "Add upstream",
    "upstream group extra upstreams members servers",
    // Only upstreams of no other group, and those not in this one yet.
    ({ upstreams = [] }, data) => data.upstreams?.some(({ id, owner }) => id && !owner && !upstreams.includes(id)) ?? false,
  ],
  ["Selection strategy", "upstream group failover fastest"],
  ["Optimistic mode", "upstream group expired answers"],
  ["Outbound proxy", "upstream group route egress"],
);

const ZONE_SETTINGS = settingsOf<ForwardZoneDef>(
  "zones",
  ["DNS zone", "forward zone domain"],
  ["Upstream group", "forward zone servers"],
  ["While the group is down", "forward zone fallback servfail"],
);

const STORE_SETTINGS = settingsOf<TrustStoreDef>(
  "stores",
  ["Include Mozilla roots", "trust store public ca"],
  ["Additional CA certificates (PEM)", "trust store pem"],
);

const overTls = ({ protocol }: ProxyDef) => protocol === "https" || protocol === "mtls_tunnel";
const byCertificate = ({ protocol }: ProxyDef) => protocol === "mtls_tunnel";
const byPassword = ({ protocol, authentication }: ProxyDef) => protocol !== "mtls_tunnel" && Boolean(authentication);
const PROXY_SETTINGS = settingsOf<ProxyDef>(
  "proxies",
  ["Protocol", "proxy https http socks5 mtls tunnel"],
  ["IP address and port", "proxy endpoint"],
  ["Reachable from Core", "proxy route"],
  ["Gateway access", "proxy route gateways edges"],
  ["Authentication", "proxy username password login", (proxy) => !byCertificate(proxy)],
  ["Username", "proxy login", ({ authentication }) => Boolean(authentication && "username" in authentication && authentication.username)],
  ["Username secret", "proxy login", ({ authentication }) => Boolean(authentication && "username_secret" in authentication && authentication.username_secret)],
  ["Password secret", "proxy login", byPassword],
  ["Client certificate (PEM)", "proxy mtls", byCertificate],
  ["Client private key", "proxy mtls secret", byCertificate],
  ["TLS server name", "proxy sni certificate", overTls],
  ["Trust store", "proxy tls ca", overTls],
);

const SECRET_SETTINGS = settingsOf<SecretView>(
  "secrets",
  ["Display name", "secret label", ({ source }) => source === "local"],
  ["Rotate secret value", "secret change password token key", ({ source }) => source === "local"],
);

const fromSecret = ({ access_key_id }: SqsQueueDef) => Boolean(secretNameOf(access_key_id));
const QUEUE_SETTINGS = settingsOf<SqsQueueDef>(
  "queues",
  ["Queue URL", "sqs queue aws"],
  ["Access key ID source", "sqs queue aws credentials"],
  ["Access key ID", "sqs queue aws credentials", (queue) => !fromSecret(queue)],
  ["Access key ID secret", "sqs queue aws credentials", fromSecret],
  ["Secret access key", "sqs queue aws credentials"],
  ["Proxy", "sqs queue route egress"],
);

const ALL_SYSTEM_DESCRIPTORS: readonly SettingDescriptor[] = [
  ...LIVE_SETTINGS_FIELDS.map(
    (f): SettingDescriptor => ({
      page: "settings",
      section: f.section,
      name: f.label,
      field: f.label,
      ...(f.path.startsWith("crosscheck.") && f.path !== "crosscheck.enabled"
        ? { fallback: "Cross-check unsigned answers" }
        : {}),
      aliases: `${f.sectionTitle} ${f.path} ${f.aliases}`,
      detail: `Settings · ${f.sectionTitle}`,
    }),
  ),
  ...SAFETY_SETTING_DESCRIPTORS,
  ...ADMIN_STATIC_DESCRIPTORS,
  ...CA_DESCRIPTORS,
];

const ALL_RESOURCE_SPECS: readonly ResourceSettingSpec[] = [
  ...FEED_COMMON_SETTINGS,
  { page: "feeds", field: "Domain matching", aliases: "format options domains as subdomains" },
  ...FEED_DOWNLOAD_SETTINGS,
  ...FEED_STOPPING_SETTINGS,
  ...FEED_MODE_SETTINGS,
  ...PROFILE_SETTINGS,
  ...NETWORK_SETTINGS,
  ...EDGE_SETTINGS,
  ...DEVICE_ASSIGNMENT_SETTINGS,
  ...LOOKUP_COMMON_SETTINGS,
  ...LOOKUP_BUILT_IN_SETTINGS,
  ...LOOKUP_SELFTEST_SETTINGS,
  ...LOOKUP_DNS_SETTINGS,
  ...LOOKUP_HTTP_SETTINGS,
  ...LOOKUP_ROUTE_SETTINGS,
  LOOKUP_RULES_SETTING,
  ...BUNDLE_SETTINGS,
  ...PROVIDER_SETTINGS,
  ...UPSTREAM_SETTINGS,
  ...GROUP_SETTINGS,
  ...ZONE_SETTINGS,
  ...STORE_SETTINGS,
  ...PROXY_SETTINGS,
  ...SECRET_SETTINGS,
  ...QUEUE_SETTINGS,
];

export const LIVE_INDEXED_SETTINGS = {
  system: ALL_SYSTEM_DESCRIPTORS,
  resource: ALL_RESOURCE_SPECS,
} as const;

export function resolveLiveSettingTarget(
  page: Page,
  id: string | undefined,
  fieldSlug: string,
): { field: string; fallback?: string } | null {
  if (page === "settings") {
    const found = ALL_SYSTEM_DESCRIPTORS.find(
      (d) => d.page === "settings" && d.section === id && fieldPath(d.field) === fieldSlug,
    );
    return found ? { field: found.field, fallback: found.fallback } : null;
  }
  if (page === "admin" || page === "ca") {
    const found = ALL_SYSTEM_DESCRIPTORS.find((d) => d.page === page && fieldPath(d.field) === fieldSlug);
    return found ? { field: found.field, fallback: found.fallback } : null;
  }
  const found = ALL_RESOURCE_SPECS.find((s) => s.page === page && fieldPath(s.field) === fieldSlug);
  return found ? { field: found.field } : null;
}

function addResourceSetting(
  map: Map<string, LiveSettingHit>,
  spec: ResourceSettingSpec,
  target: LiveSettingTarget,
) {
  const key = `${spec.page}:${spec.field}`;
  const existing = map.get(key);
  if (existing) {
    existing.targets?.push(target);
    return;
  }
  map.set(key, {
    page: spec.page,
    name: spec.name ?? spec.field,
    field: spec.field,
    tab: spec.tab,
    aliases: spec.aliases,
    detail: `${pages[spec.page]} ›`,
    targets: [target],
  });
}

const FEED_EXPIRE_SPECS: readonly [keyof NonNullable<FeedDef["modes"]>, ResourceSettingSpec | undefined][] = [
  ["dns", FEED_MODE_SETTINGS[4]],
  ["ip", FEED_MODE_SETTINGS[5]],
  ["browser", FEED_MODE_SETTINGS[6]],
  ["suricata", FEED_MODE_SETTINGS[7]],
];

const FEED_DOMAIN_MATCHING_SPEC: ResourceSettingSpec = {
  page: "feeds",
  field: "Domain matching",
  aliases: "format options domains as subdomains",
};

function addResourceSpecs(
  map: Map<string, LiveSettingHit>,
  specs: readonly ResourceSettingSpec[],
  target: LiveSettingTarget,
): void {
  for (const spec of specs) addResourceSetting(map, spec, target);
}

function specsForFeed(feed: FeedDef): ResourceSettingSpec[] {
  // Nobody edits Picket's own lists.
  if (feed.picket) return [];
  const specs: ResourceSettingSpec[] = [...FEED_COMMON_SETTINGS];
  if (formatOptionKeys(feed.format).includes("domains_as")) specs.push(FEED_DOMAIN_MATCHING_SPEC);
  if (!feed.provider) return specs;
  specs.push(...FEED_MODE_SETTINGS.slice(0, 4), ...FEED_DOWNLOAD_SETTINGS);
  for (const [modeKey, spec] of FEED_EXPIRE_SPECS) {
    if (spec && feed.modes?.[modeKey]?.mode === "aggregate") specs.push(spec);
  }
  return specs;
}

/** The settings of a kind whose records have nothing but a name and an ID to tell them apart. */
function addRecordSettingHits<T>(
  map: Map<string, LiveSettingHit>,
  data: FinderData,
  specs: readonly RecordSettingSpec<T>[],
  records: readonly T[] | undefined,
  nameOf: (record: T) => { id?: string; name?: string | null; enabled?: boolean },
): void {
  for (const record of records ?? []) {
    const { id, name, enabled } = nameOf(record);
    if (!id) continue;
    const shown = specs.filter(({ when }) => when?.(record, data) ?? true);
    addResourceSpecs(map, shown, { id, name: escapeControl(name || id), disabled: disabledLabel({ enabled }) });
  }
}

function addFeedSettingHits(map: Map<string, LiveSettingHit>, feeds: readonly FeedDef[], providers: FeedProviderDef[] | undefined): void {
  for (const feed of feeds) {
    if (!feed.id) continue;
    addResourceSpecs(map, specsForFeed(feed), { id: feed.id, name: escapeControl(feed.name || feed.id), disabled: disabledLabel(feed, providers) });
  }
}

function addProfileSettingHits(map: Map<string, LiveSettingHit>, profiles: readonly ProfileDef[]): void {
  for (const profile of profiles) {
    if (!profile.id) continue;
    const customIp = profile.block_response?.type === "custom_ip";
    const beforeAnswer = profile.lookup_providers?.some((a) => a.timing === "before_answer") ?? false;
    const specs = PROFILE_SETTINGS.filter(({ field }) => {
      if (field === "Custom block IPv4 address" || field === "Custom block IPv6 address") return customIp;
      return field !== "Lookup time budget (ms)" || beforeAnswer;
    });
    addResourceSpecs(map, specs, { id: profile.id, name: escapeControl(profile.name || profile.id) });
  }
}

function networkSettingVisible(field: string, policyRow: PolicyRow | undefined): boolean {
  const policy = policyRow?.policy;
  if (field === "Destination firewall") {
    return Boolean(policyRow && policyRow.editable && !policyRow.off_only);
  }
  const firewallOn = Boolean(policyRow && policyRow.editable && !policyRow.off_only && policy && policy.destination !== "off");
  if (field === "Admit entries from DNS answers") return firewallOn;
  const entriesOn = firewallOn && policy?.add_entries !== false;
  if (field === "Firewall scope") return entriesOn;
  const enforcingEntries = entriesOn && policy?.destination === "enforce";
  if (field === "Confirm before answering (Enforce)") return enforcingEntries;
  if (field === "When set is full") return enforcingEntries && !policy.confirm_before_answer;
  return true;
}

function addNetworkSettingHits(
  map: Map<string, LiveSettingHit>,
  networks: readonly NetworkView[],
  networkBindings: readonly BindingView[],
  networkPolicies: readonly PolicyRow[],
  edgeNames: ReadonlyMap<string, string>,
): void {
  const policyByNet = new Map(networkPolicies.map((p) => [encodeNetworkKey(p.edge, p.network), p]));
  const boundNetworks = new Set(networkBindings.map((b) => encodeNetworkKey(b.edge, b.object)));
  const withDefault = new Set(networkBindings.filter((b) => !b.additional).map((b) => encodeNetworkKey(b.edge, b.object)));
  for (const network of networks) {
    if (!network.id) continue;
    const key = encodeNetworkKey(network.edge, network.id);
    const policyRow = policyByNet.get(key);
    const assignable = network.enabled && network.purpose !== "wan";
    const hasBindings = boundNetworks.has(key);
    const specs = NETWORK_SETTINGS.filter((spec) => {
      if (spec.field === "Default profile") return assignable || hasBindings;
      if (spec.field === "Additional profiles") return assignable && withDefault.has(key);
      return networkSettingVisible(spec.field, policyRow);
    });
    addResourceSpecs(map, specs, {
      id: key,
      name: escapeControl(network.name || network.id),
      detail: escapeControl(edgeNames.get(network.edge) || network.edge),
      disabled: disabledLabel(network),
    });
  }
}

function addEdgeSettingHits(map: Map<string, LiveSettingHit>, edges: readonly EdgeView[]): void {
  for (const edge of edges) {
    if (!edge.id) continue;
    addResourceSpecs(map, EDGE_SETTINGS, { id: edge.id, name: escapeControl(edge.name || edge.id) });
  }
}

function addClientSettingHits(
  map: Map<string, LiveSettingHit>,
  clients: readonly UnifiClientView[],
  edgeNames: ReadonlyMap<string, string>,
): void {
  const clientSpecs = DEVICE_ASSIGNMENT_SETTINGS.filter((spec) => spec.page === "clients");
  for (const client of clients) {
    const key = unifiClientKey(client);
    if (!key) continue;
    const mac = (client.mac ?? "").trim().toLowerCase();
    addResourceSpecs(map, clientSpecs, {
      id: unifiClientRowId(client),
      name: escapeControl(client.name || client.hostname || client.ips?.[0] || mac || key),
      detail: escapeControl(edgeNames.get(client.edge) || client.edge),
    });
  }
}

function addUnifiDeviceSettingHits(
  map: Map<string, LiveSettingHit>,
  devices: readonly UnifiDeviceView[],
  edges: readonly EdgeView[],
  edgeNames: ReadonlyMap<string, string>,
): void {
  const deviceSpecs = DEVICE_ASSIGNMENT_SETTINGS.filter((spec) => spec.page === "unifi");
  for (const dev of devices) {
    const isPrimary = isPrimaryGatewayDevice(dev, edges);
    const devKey = unifiDeviceKey(dev);
    if (!isPrimary && !devKey) continue;
    addResourceSpecs(map, deviceSpecs, {
      id: isPrimary ? dev.edge : unifiDeviceRowId(dev),
      name: escapeControl(dev.name || dev.model || dev.mac || devKey),
      detail: escapeControl(edgeNames.get(dev.edge) || dev.edge),
    });
  }
}

/** Extracts saved and effective preset DNS rule IDs from a lookup provider without reading secrets. */
export function lookupDnsRuleIds(provider: LookupProviderDef): string[] {
  if (provider.module !== "dns") return [];
  const cfg = provider.config;
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return [];
  const rules = (cfg as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) return [];
  const ids: string[] = [];
  for (const rule of rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
    const rid = (rule as { id?: unknown }).id;
    if (typeof rid === "string" && rid.trim().length > 0) ids.push(rid.trim());
  }
  return ids;
}

function hasLookupSelfTest(provider: LookupProviderDef): boolean {
  const cfg = provider.config;
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return false;
  const st = (cfg as { self_test?: unknown }).self_test;
  if (!st || typeof st !== "object" || Array.isArray(st)) return false;
  const name = (st as { name?: unknown }).name;
  return typeof name === "string" && name.trim().length > 0;
}

function specsForLookupProvider(provider: LookupProviderDef): ResourceSettingSpec[] {
  if (!hasOwnLookupForm(provider.module)) return [...LOOKUP_COMMON_SETTINGS, ...LOOKUP_ROUTE_SETTINGS];
  const specs: ResourceSettingSpec[] = [...LOOKUP_COMMON_SETTINGS, ...LOOKUP_BUILT_IN_SETTINGS];
  if (hasLookupSelfTest(provider)) specs.push(...LOOKUP_SELFTEST_SETTINGS);
  if (lookupDnsRuleIds(provider).length > 0) specs.push(LOOKUP_RULES_SETTING);
  if (provider.module === "dns") specs.push(...LOOKUP_DNS_SETTINGS);
  else specs.push(...LOOKUP_HTTP_SETTINGS, ...LOOKUP_ROUTE_SETTINGS);
  return specs;
}

/** The names of lookup modules, by id. */
const moduleNames = (data: FinderData) => new Map(data.lookupModules?.map((m) => [m.id, m.name ?? undefined]));

function addLookupSettingHits(
  map: Map<string, LiveSettingHit>,
  lookups: readonly LookupProviderDef[],
  names: ReadonlyMap<string, string | undefined>,
): void {
  for (const provider of lookups) {
    const id = provider.id ?? "";
    if (!id) continue;
    addResourceSpecs(map, specsForLookupProvider(provider), {
      id,
      name: escapeControl(provider.name || id),
      detail: provider.module ? escapeControl(names.get(provider.module) ?? provider.module) : undefined,
    });
  }
}

function buildResourceSettingHits(data: FinderData): LiveSettingHit[] {
  const map = new Map<string, LiveSettingHit>();
  const edges = data.edges ?? [];
  const edgeNames = new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""]));

  addFeedSettingHits(map, data.feeds ?? [], data.providers);
  addProfileSettingHits(map, data.profiles ?? []);
  addNetworkSettingHits(map, data.networks ?? [], data.networkBindings ?? [], data.networkPolicies ?? [], edgeNames);
  addEdgeSettingHits(map, edges);
  addClientSettingHits(map, data.unifiClients ?? [], edgeNames);
  addUnifiDeviceSettingHits(map, data.unifiDevices ?? [], edges, edgeNames);
  addLookupSettingHits(map, data.lookups ?? [], moduleNames(data));
  const itself = <T>(record: T) => record;
  addRecordSettingHits(map, data, BUNDLE_SETTINGS, data.bundles, itself);
  addRecordSettingHits(map, data, PROVIDER_SETTINGS, data.providers, itself);
  // The members of a group's preset are set in the group.
  addRecordSettingHits(map, data, UPSTREAM_SETTINGS, data.upstreams?.filter(({ owner }) => !owner), itself);
  addRecordSettingHits(map, data, GROUP_SETTINGS, data.groups, itself);
  addRecordSettingHits(map, data, ZONE_SETTINGS, data.zones, ({ id, zone }) => ({ id, name: zone }));
  addRecordSettingHits(map, data, STORE_SETTINGS, data.stores, itself);
  addRecordSettingHits(map, data, PROXY_SETTINGS, data.proxies, itself);
  addRecordSettingHits(map, data, SECRET_SETTINGS, data.secrets, (secret) => ({ id: secret.name, name: secretDisplayName(secret) }));
  addRecordSettingHits(map, data, QUEUE_SETTINGS, data.queues, itself);

  // Where there is nothing to choose, the form has no such field.
  if ((data.profiles?.length ?? 0) < 2) {
    for (const page of ["clients", "unifi", "networks"]) map.delete(`${page}:Additional profiles`);
  }
  if (!data.zones?.length) map.delete("profiles:Forward zones");
  if (!data.lookups?.length) map.delete("profiles:Lookup providers");
  const purposes = new Set(data.bundles?.map(({ purpose }) => purpose ?? "block"));
  if (!purposes.has("allow")) map.delete("profiles:Allow bundles");
  if (!purposes.has("block")) for (const field of ["Block bundles", "Trial bundles"]) map.delete(`profiles:${field}`);

  return [...map.values()];
}

function capFinderGroup(page: Page, matches: FinderResult[], term: string): FinderResult[] {
  if (matches.length <= 5) return matches;
  // The search covers resolved alerts too, and so must the list it leads to.
  const filters = page === "alerts" ? { state: "all" } : undefined;
  const more: FinderResult = SEARCH_PAGES.has(page)
    ? { page, name: "Show matches in " + pages[page], search: term, filters, detail: "Filter" }
    : { page, name: `Show all ${fmt(matches.length)} matches in ${pages[page]}`, all: true, detail: "More" };
  return [...matches.slice(0, 5), more];
}

function matchRank(
  authoritativeFields: readonly (string | null | undefined)[],
  nameFields: readonly (string | null | undefined)[],
  allFields: readonly string[],
  needle: string,
): number {
  const exactAuth = authoritativeFields.some((v) => typeof v === "string" && v.toLowerCase() === needle);
  if (exactAuth) return 3;
  const exactName = nameFields.some((v) => typeof v === "string" && v.toLowerCase() === needle);
  if (exactName) return 2;
  return allFields.some((v) => v.toLowerCase().includes(needle)) ? 1 : 0;
}

function countBy<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const item of items) {
    const k = keyOf(item);
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return counts;
}

function disambiguatedDetail(
  base: string,
  edgeLabel: string,
  identifier: string,
  showEdge: boolean,
  duplicateName: boolean,
  duplicateNameOnEdge: boolean,
): string {
  const parts = [base];
  if (edgeLabel && (showEdge || duplicateName)) parts.push(edgeLabel);
  if (duplicateNameOnEdge && identifier) parts.push(identifier);
  return parts.join(" · ");
}

function collectClientFinderResults(data: FinderData, needle: string): FinderResult[] {
  const edges = data.edges ?? [];
  const edgeNames = new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""]));
  const netNames = networkNames(data.networks);
  const combined = combineClients(data.unifiClients ?? [], []);

  const ranked: { row: CombinedClientRow; rank: number }[] = [];
  for (const row of combined) {
    if (!row.key) continue;
    const connection = describeClientConnection(row, data.unifiDevices, edges);
    const allFields = clientSearchFields(row, edgeNames, netNames, {
      profiles: data.profiles,
      connection,
    });
    const rank = matchRank(
      [row.client.id, row.mac, row.key, ...row.ips],
      [row.name, row.client.hostname],
      allFields,
      needle,
    );
    if (rank > 0) ranked.push({ row, rank });
  }
  ranked.sort((a, b) => b.rank - a.rank);

  const multipleEdges = edges.length > 1;
  const nameCounts = countBy(ranked, ({ row }) => row.name.toLowerCase());
  const edgeLabelOf = (edge: string) => escapeControl(edgeNames.get(edge) || edge);
  const nameEdgeCounts = countBy(ranked, ({ row }) => `${row.name.toLowerCase()}|${edgeLabelOf(row.edge).toLowerCase()}`);

  const matches: FinderResult[] = ranked.map(({ row }) => {
    const nameKey = row.name.toLowerCase();
    const edgeLabel = edgeLabelOf(row.edge);
    const identifier = escapeControl(row.mac || row.ips[0] || row.key);
    const duplicateName = (nameCounts.get(nameKey) ?? 0) > 1;
    const duplicateNameOnEdge = (nameEdgeCounts.get(`${nameKey}|${edgeLabel.toLowerCase()}`) ?? 0) > 1;
    return {
      page: "clients",
      id: row.rowId,
      name: escapeControl(row.name),
      detail: disambiguatedDetail("Client", edgeLabel, identifier, multipleEdges, duplicateName, duplicateNameOnEdge),
    };
  });

  return matches;
}

interface UnifiRankedEntry {
  id: string;
  name: string;
  baseDetail: string;
  edgeLabel: string;
  identifier: string;
  rank: number;
}

function collectUnifiFinderResults(data: FinderData, needle: string): FinderResult[] {
  const edges = data.edges ?? [];
  const allDevices = data.unifiDevices ?? [];
  const edgeNames = new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""]));
  const ranked: UnifiRankedEntry[] = [];

  for (const e of edges) {
    const id = e.id ?? "";
    if (!id) continue;
    const name = e.name || id;
    const gw = findGatewayDevice(allDevices, id, e.gateway_id);
    const allFields = [
      name,
      id,
      e.gateway_id,
      gw?.name,
      gw?.mac,
      gw?.model,
      gw?.type,
      ...(gw?.ips ?? []),
      guardDisplay(e.status?.guard).label,
      connectionWords(e.status?.online, e.status?.last_seen).word,
      e.status?.edge_version,
    ].filter((v): v is string => typeof v === "string" && v.length > 0);
    const rank = matchRank(
      [id, e.gateway_id, gw?.mac, ...(gw?.ips ?? [])],
      [name, gw?.name],
      allFields,
      needle,
    );
    if (rank > 0) {
      ranked.push({
        id,
        name: escapeControl(name),
        baseDetail: "Gateway",
        edgeLabel: "",
        identifier: escapeControl(id),
        rank,
      });
    }
  }

  for (const d of allDevices) {
    if (isPrimaryGatewayDevice(d, edges)) continue;
    const devKey = unifiDeviceKey(d);
    if (!devKey) continue;
    const name = d.name || d.model || d.mac || devKey;
    const kind = deviceKind({ name, model: d.model, is_gateway: Boolean(d.is_gateway) });
    const edgeLabel = escapeControl(edgeNames.get(d.edge) || d.edge);
    const allFields = [
      name,
      d.id,
      d.mac,
      d.model,
      d.type,
      kind,
      d.edge,
      edgeNames.get(d.edge),
      ...(d.ips ?? []),
      adoptionWords(d.adoption),
    ].filter((v): v is string => typeof v === "string" && v.length > 0);
    const rank = matchRank([d.id, d.mac, ...(d.ips ?? [])], [name], allFields, needle);
    if (rank > 0) {
      ranked.push({
        id: unifiDeviceRowId(d),
        name: escapeControl(name),
        baseDetail: escapeControl(kind),
        edgeLabel,
        identifier: escapeControl(d.mac || d.ips?.[0] || devKey),
        rank,
      });
    }
  }

  ranked.sort((a, b) => b.rank - a.rank);

  const multipleEdges = edges.length > 1;
  const nameCounts = countBy(ranked, (entry) => entry.name.toLowerCase());
  const nameEdgeCounts = countBy(ranked, (entry) => `${entry.name.toLowerCase()}|${entry.edgeLabel.toLowerCase()}`);

  const matches: FinderResult[] = ranked.map((entry) => {
    const nameKey = entry.name.toLowerCase();
    const duplicateName = (nameCounts.get(nameKey) ?? 0) > 1;
    const duplicateNameOnEdge = (nameEdgeCounts.get(`${nameKey}|${entry.edgeLabel.toLowerCase()}`) ?? 0) > 1;
    return {
      page: "unifi",
      id: entry.id,
      name: entry.name,
      detail: disambiguatedDetail(
        entry.baseDetail,
        entry.edgeLabel,
        entry.identifier,
        multipleEdges,
        duplicateName,
        duplicateNameOnEdge,
      ),
    };
  });

  return matches;
}

function collectBundleFinderResults(bundles: BundleDef[] | undefined, needle: string): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const b of bundles ?? []) {
    const id = b.id ?? "";
    const name = b.name || id;
    if (id && [name, id, b.purpose].some((v) => typeof v === "string" && v.toLowerCase().includes(needle))) {
      matches.push({ page: "bundles", id, name: escapeControl(name), detail: "Bundles" });
    }
  }
  return matches;
}

function collectLookupFinderResults(
  lookups: LookupProviderDef[] | undefined,
  names: ReadonlyMap<string, string | undefined>,
  needle: string,
): FinderResult[] {
  const ranked: { result: FinderResult; rank: number }[] = [];
  for (const p of lookups ?? []) {
    const id = p.id ?? "";
    if (!id) continue;
    const name = p.name || id;
    const baseFields = [name, id, p.module, names.get(p.module ?? ""), p.category].filter(
      (v): v is string => typeof v === "string" && v.length > 0,
    );
    const ruleIds = lookupDnsRuleIds(p);
    const rank = matchRank([id, ...ruleIds], [name], [...baseFields, ...ruleIds], needle);
    if (rank === 0) continue;
    const matchedBase = baseFields.some((v) => v.toLowerCase().includes(needle));
    const detail = matchedBase ? "Lookup providers" : "Lookup providers · DNS rule";
    ranked.push({
      rank,
      result: { page: "lookups", id, name: escapeControl(name), detail },
    });
  }
  ranked.sort((a, b) => b.rank - a.rank);
  return ranked.map((r) => r.result);
}

function collectAlertFinderResults(
  alerts: Alert[] | undefined,
  rawNeedle: string,
  flagged: ReadonlySet<string>,
): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const a of alerts ?? []) {
    const fields = [String(a.id), a.title, a.kind, a.area, a.severity];
    if (!fields.some((v) => v.toLowerCase().includes(rawNeedle))) continue;
    const severity = a.severity === "critical" || a.severity === "warning" ? a.severity : "info";
    matches.push({
      page: "alerts",
      id: String(a.id),
      name: displayText(a.title, flagged),
      detail: a.state === "open" ? "Open alert" : "Resolved alert",
      severity,
      state: a.state,
    });
  }
  const ordered = matches.toSorted((a, b) => Number(b.state === "open") - Number(a.state === "open"));
  return ordered;
}

/** Records whose name or ID matches come first. Another one names what matched. */
function collectNamedFinderResults<T extends { id?: string; name?: string; enabled?: boolean; provider?: string | null }>(
  items: readonly T[] | undefined,
  page: Page,
  detail: string,
  needle: string,
  others?: (item: T) => readonly (string | null | undefined)[],
  providers?: readonly FeedProviderDef[],
): FinderResult[] {
  const named: FinderResult[] = [];
  const related: FinderResult[] = [];
  const matches = (v: string | null | undefined) => Boolean(v?.toLowerCase().includes(needle));
  for (const item of items ?? []) {
    const id = item.id ?? "";
    if (!id) continue;
    const name = item.name || id;
    const result: FinderResult = { page, id, name: escapeControl(name), detail, disabled: disabledLabel(item, providers) };
    if (matches(name) || matches(id)) {
      named.push(result);
      continue;
    }
    const other = others?.(item).find(matches);
    if (other) related.push({ ...result, detail: `${detail} · ${escapeControl(other)}` });
  }
  return [...named, ...related];
}

/** The same rows as the page, so also an assignment that is left of a removed gateway or network. */
function collectNetworkFinderResults(data: FinderData, needle: string): FinderResult[] {
  const named: FinderResult[] = [];
  const related: FinderResult[] = [];
  const edges = data.edges ?? [];
  const profiles = data.profiles ?? [];
  const offline = new Set(edges.filter((e) => e.status?.online === false).map((e) => e.id));
  const rows = buildUnifiedNetworkRows({
    networks: data.networks ?? [],
    networksLoaded: data.networks !== undefined,
    bindings: data.networkBindings ?? [],
    policies: data.networkPolicies ?? [],
    edgeNames: new Map(edges.map((e) => [e.id ?? "", e.name || e.id || ""])),
    edgesLoaded: data.edges !== undefined,
    edgeStatusMap: new Map(),
  });
  for (const row of rows) {
    const protection = networkProtectionSummary(row.policyRow, {
      loading: data.networkPolicies === undefined,
      error: false,
      hasData: data.networkPolicies !== undefined,
      edgeOffline: offline.has(row.edge),
    });
    const result: FinderResult = {
      page: "networks",
      id: row.key,
      name: escapeControl(row.name),
      detail: "Network · " + escapeControl(row.gatewayLabel),
      disabled: disabledLabel(row.network),
    };
    if ([row.name, row.networkId].some((v) => v.toLowerCase().includes(needle))) named.push(result);
    else if (networkSearchTokens(row, profiles, protection).some((v) => v.toLowerCase().includes(needle))) related.push(result);
  }
  return [...named, ...related];
}

function collectSettingFinderResults(data: FinderData, needle: string): FinderResult[] {
  const words = needle.replaceAll("-", " ");
  const tlsMode = data.settings?.settings.web?.tls;
  const hasReleaseKeys = (data.settings?.release_keys.length ?? 0) > 0;
  const out: FinderResult[] = [];

  for (const d of ALL_SYSTEM_DESCRIPTORS) {
    if (d.page === "admin" && (d.field === "Certificate file" || d.field === "Private key file") && tlsMode !== "file") {
      continue;
    }
    if (d.page === "admin" && d.field === "Release verification keys" && !hasReleaseKeys) {
      continue;
    }
    const haystack = `${d.name} ${d.field} ${d.aliases} ${d.detail}`.toLowerCase().replaceAll("-", " ");
    if (haystack.includes(words)) {
      out.push({
        page: d.page,
        id: d.section,
        field: fieldPath(d.field),
        name: d.name,
        detail: d.detail,
      });
    }
  }

  for (const hit of buildResourceSettingHits(data)) {
    const haystack = `${hit.name} ${hit.field} ${hit.aliases} ${pages[hit.page]}`.toLowerCase().replaceAll("-", " ");
    if (haystack.includes(words)) {
      out.push({
        page: hit.page,
        name: hit.name,
        detail: hit.detail,
        setting: hit,
      });
    }
  }

  out.sort((a, b) => {
    const aExact = Number(a.name.toLowerCase().replaceAll("-", " ") === words);
    const bExact = Number(b.name.toLowerCase().replaceAll("-", " ") === words);
    return bExact - aExact;
  });
  return out;
}

/** The first matching settings. The rest stay one step away. */
function capSettingResults(matches: FinderResult[]): FinderResult[] {
  if (matches.length <= 10) return matches;
  return [...matches.slice(0, 10), { page: "settings", name: `Show all ${fmt(matches.length)} matching settings`, all: true, detail: "More" }];
}

export function collectChosenSettingTargets(chosen: LiveSettingHit, objectTerm: string): FinderResult[] {
  const needle = objectTerm.trim().toLowerCase();
  const slug = fieldPath(chosen.field);
  const out: FinderResult[] = [];
  for (const target of chosen.targets ?? []) {
    const haystack = `${target.name} ${target.id} ${target.detail ?? ""}`.toLowerCase();
    if (!needle || haystack.includes(needle)) {
      out.push({
        page: chosen.page,
        id: target.id,
        tab: chosen.tab ?? "Settings",
        field: chosen.tab ? undefined : slug,
        name: target.name,
        detail: target.detail ? `${pages[chosen.page]} · ${target.detail}` : pages[chosen.page],
        disabled: target.disabled,
      });
    }
  }
  return out;
}

function collectTrustStoreFinderResults(
  stores: readonly TrustStoreDef[] | undefined,
  needle: string,
): FinderResult[] {
  const matches: FinderResult[] = [];
  for (const s of stores ?? []) {
    const id = s.id;
    if (!id) continue;
    const name = s.name || id;
    const nameOrIdMatch = name.toLowerCase().includes(needle) || id.toLowerCase().includes(needle);
    const matchedSubject = (s.certificates ?? []).find(
      (c) => typeof c.subject === "string" && c.subject.toLowerCase().includes(needle),
    )?.subject;
    if (nameOrIdMatch || matchedSubject) {
      matches.push({
        page: "stores",
        id,
        name: escapeControl(name),
        detail: !nameOrIdMatch && matchedSubject ? `Trust store · ${escapeControl(matchedSubject)}` : "Trust store",
      });
    }
  }
  return matches;
}

function collectForwardZoneFinderResults(
  data: FinderData,
  needle: string,
  flagged: ReadonlySet<string>,
): FinderResult[] {
  const matches: FinderResult[] = [];
  const groupNames = new Map(data.groups?.map((g) => [g.id, g.name]));
  for (const z of data.zones ?? []) {
    const id = z.id ?? "";
    const label = z.zone || id;
    const fields = [label, id, z.group, z.group && groupNames.get(z.group)];
    if (id && fields.some((v) => v?.toLowerCase().includes(needle))) {
      matches.push({ page: "zones", id, name: displayText(label, flagged), detail: "Forward zone" });
    }
  }
  return matches;
}

/** What the term finds. With a page it is every match there, and without a term its whole list. */
export function buildFinderResults(term: string, data: FinderData, only?: Page): FinderResult[] {
  const trimmed = term.trim();
  const needle = trimmed.toLowerCase();
  const pageHits: FinderResult[] = [];
  for (const [key, label] of Object.entries(pages)) {
    const page = key as Page;
    if (pageMatchesFinder(page, label, needle)) {
      pageHits.push({ page, name: label, detail: "Page" });
    }
  }
  if (!needle && !only) return pageHits.slice(0, 40);
  const unfanged = unfangDomain(trimmed);
  const rawNeedle = unfanged.toLowerCase();
  const flagged = flaggedDomainsOf(data.alerts);
  const groupNames = new Map(data.groups?.map((g) => [g.id, g.name]));
  const providerNames = new Map(data.providers?.map((p) => [p.id, p.name]));
  const downloadNames = new Map(data.downloadModules?.map((m) => [m.id, m.name]));
  const groups: [Page, FinderResult[]][] = [
    ["clients", collectClientFinderResults(data, needle)],
    ["unifi", collectUnifiFinderResults(data, needle)],
    ["profiles", collectNamedFinderResults(data.profiles, "profiles", "Profile", needle, (p) => [
      p.dns_name, groupNames.get(p.upstream_group), p.upstream_group, resolveProfileColour(p.colour).label,
    ])],
    ["networks", collectNetworkFinderResults(data, rawNeedle)],
    ["bundles", collectBundleFinderResults(data.bundles, needle)],
    ["feeds", collectNamedFinderResults(data.feeds, "feeds", "Feeds", needle, (f) => [
      f.provider && providerNames.get(f.provider), f.provider,
    ], data.providers)],
    ["providers", collectNamedFinderResults(data.providers, "providers", "Feed providers", needle, (p) => [
      downloadNames.get(p.module ?? ""), p.module,
    ])],
    ["upstreams", collectNamedFinderResults(data.upstreams, "upstreams", "Upstream", needle, (u) => [u.ip, u.operator, u.protocol])],
    ["groups", collectNamedFinderResults(data.groups, "groups", "Upstream group", needle, (g) => [g.strategy, g.proxy])],
    ["zones", collectForwardZoneFinderResults(data, rawNeedle, flagged)],
    ["lookups", collectLookupFinderResults(data.lookups, moduleNames(data), needle)],
    ["alerts", collectAlertFinderResults(data.alerts, rawNeedle, flagged)],
    ["secrets", collectNamedFinderResults(
      data.secrets?.map((s) => ({ id: s.name, name: secretDisplayName(s), source: s.source })), "secrets", "Secret", needle, (s) => [s.source],
    )],
    ["stores", collectTrustStoreFinderResults(data.stores, needle)],
    ["proxies", collectNamedFinderResults(data.proxies, "proxies", "Proxy", needle, (p) => [p.address])],
    ["queues", collectNamedFinderResults(data.queues, "queues", "SQS queue", needle, (q) => [q.queue_url])],
    ["plugins", collectNamedFinderResults(
      data.plugins?.map((p) => ({ id: p.module, name: p.name ?? undefined, version: p.version, providers: p.providers })),
      "plugins", "Plugin", needle, (p) => [p.version, ...p.providers.map((used) => used.name)],
    )],
  ];
  const settings = collectSettingFinderResults(data, needle);
  if (only === "settings") return settings;
  const shown = displayText(unfanged, flagged);
  // A page or record of just this name is what Enter opens. A setting is not: it asks for a record first.
  const isExact = ({ name, setting, field }: FinderResult) => !setting && !field && [needle, shown.toLowerCase()].includes(name.toLowerCase());
  const exactFirst = (matches: readonly FinderResult[]) => matches.toSorted((a, b) => Number(isExact(b)) - Number(isExact(a)));
  if (only) return exactFirst(groups.find(([page]) => page === only)?.[1] ?? []);
  return exactFirst([
    ...pageHits.slice(0, 8),
    ...capSettingResults(settings),
    ...groups.flatMap(([page, matches]) => capFinderGroup(page, exactFirst(matches), trimmed)),
    {
      page: "queries",
      name: `Search Queries for "${shown}"`,
      // The search box on Queries reads an address the same way.
      filters: isIpAddress(unfanged) ? { source_addr: unfanged } : { qname: unfanged },
      detail: "Queries",
    },
  ]);
}
