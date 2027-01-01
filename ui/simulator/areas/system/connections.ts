// How Core reaches others: trust stores, proxies and SQS queues.
import type { ProxyDef, SqsQueueDef, TrustStoreDef } from "../../../src/api/types";
import { isIpAddress } from "../../../src/lib/ip";
import { secretReference } from "../../../src/lib/secret-refs";
import type { Core } from "../../core";
import { entityRoutes } from "../../entities";
import { EDGE_HOME, uuid } from "../../ids";
import { pageOf } from "../../paging";
import { secretsIn } from "../../references";
import { found, invalid, type Routes, type Schemas } from "../../routes";
import { DAY, iso, MINUTE, plainIso, SECOND } from "../../time";
import { PROXY, QUEUE, SECRET, STORE } from "../../world";
import { readCertificates } from "./certificates";
import { CLIENT_CERTIFICATE_PEM, EXPIRED_CA_PEM, HOME_CA_PEM } from "./sample-certificates";

const MANY = 70;
const many = (make: (n: number, pad: string, long: string) => void) => {
  for (let n = 1; n <= MANY; n++) make(n, String(n).padStart(3, "0"), n % 7 ? "" : " with a long descriptive name for the upstairs annex");
};
const branch = (what: string, n: number) => uuid(`${what}:branch:${n}`);

const withCertificates = (store: TrustStoreDef): TrustStoreDef => {
  const mozilla_roots = store.mozilla_roots ?? true;
  return { ...store, mozilla_roots, pem: store.pem ?? "", certificates: readCertificates(store.pem ?? "", mozilla_roots) };
};
const withDefaults = (proxy: ProxyDef): ProxyDef => ({ ...proxy, protocol: proxy.protocol ?? "socks5", reachable_from: { core: true, edges: [], ...proxy.reachable_from } });

const queueUrl = (name: string) => `https://sqs.eu-west-1.amazonaws.com/123456789012/${name}`;

/** A store whose certificate runs out soon after the start, which a fixed certificate can't. */
function runningOut(core: Core, store: TrustStoreDef): TrustStoreDef {
  return { ...store, certificates: store.certificates?.map((c, i) => (i === 0 ? { ...c, not_after: plainIso(core.startedAt + 12 * DAY) } : c)) };
}

function fullSample(core: Core) {
  const { config } = core;
  many((n, pad, long) => {
    const store = withCertificates({ id: branch("store", n), name: `Branch CA ${pad}${long}`, mozilla_roots: n % 2 === 0, pem: n === 1 ? EXPIRED_CA_PEM : HOME_CA_PEM });
    config["trust-stores"].save(n === 2 ? runningOut(core, store) : store);
    config.proxies.save(withDefaults({
      id: branch("proxy", n), name: `Branch proxy ${pad}${long}`, address: n % 5 ? `203.0.113.${n}:443` : `[2001:db8:2::${n}]:443`, protocol: n % 5 ? "https" : "http",
      ...(n % 5 ? { tls_server_name: `proxy-${pad}.example.org` } : {}), reachable_from: { core: true, edges: n % 3 ? [] : [EDGE_HOME] },
    }));
    config["sqs-queues"].save({
      id: branch("queue", n), name: `Branch events ${pad}${long}`, queue_url: queueUrl(`branch-${pad}`), access_key_id: secretReference(`branch-key-${pad}`),
      // One names a secret that nobody stored, and one a secret whose source is away.
      secret_access_key: secretReference({ 2: "retired-key", 3: "archive-key", 4: "scanner-key" }[n] ?? `branch-key-${pad}`),
    });
  });
  config.proxies.save(withDefaults({
    id: uuid("proxy:relay"), name: "Partner relay", address: "198.51.100.90:8443", protocol: "mtls_tunnel", tls_server_name: "relay.partner.example", trust_store: STORE.home,
    authentication: { client_certificate: CLIENT_CERTIFICATE_PEM, client_key_secret: secretReference("relay-client-key") },
  }));
}

export function seedConnections(core: Core) {
  const { config, sample } = core;
  if (sample === "new") return;
  config["trust-stores"].save(withCertificates({ id: STORE.home, name: "Home CA", mozilla_roots: false, pem: HOME_CA_PEM }));
  config.proxies.save(withDefaults({
    id: PROXY.outbound, name: "Outbound proxy", address: "192.0.2.10:443", protocol: "https", tls_server_name: "proxy.example.org",
    authentication: { username: "picket", password_secret: secretReference(SECRET.proxy) }, reachable_from: { core: true, edges: "all" },
  }));
  config.proxies.save(withDefaults({ id: PROXY.lab, name: "Lab proxy", address: "192.0.2.210:1080", protocol: "socks5", reachable_from: { core: true, edges: [EDGE_HOME] } }));
  const access = { access_key_id: "EXAMPLEPARTNERKEY01", secret_access_key: secretReference(SECRET.partner) };
  config["sqs-queues"].save({ id: QUEUE.partner, name: "Partner events", queue_url: queueUrl("lists"), ...access });
  config["sqs-queues"].save({ id: QUEUE.staging, name: "List changes (staging)", queue_url: queueUrl("lists-staging"), proxy: PROXY.outbound, ...access });
  if (sample === "full") fullSample(core);
}

const DISABLED = "Proxy access is disabled for this sender.";
/** The lab's proxy is switched off. */
const answers = (proxy: string) => proxy !== PROXY.lab;

const allows = ({ reachable_from }: ProxyDef, sender: string) =>
  sender === "core" ? reachable_from?.core !== false : reachable_from?.edges === "all" || (reachable_from?.edges ?? []).includes(sender);

/** Why Core (`core`) or a gateway can't go through a proxy, or null. */
export function proxyProblem(core: Core, id: string, sender: string): string | null {
  const proxy = core.config.proxies.get(id);
  if (!proxy || !allows(proxy, sender)) return DISABLED;
  return answers(id) ? null : "Configured proxy is unreachable from this sender.";
}

function probe(core: Core, proxy: ProxyDef, sender: string, name: string): Schemas["ProxySenderProbe"] {
  const common = { sender, name };
  if (!allows(proxy, sender)) return { ...common, state: "disabled", reason: DISABLED };
  if (sender !== "core" && !core.gatewayOnline(sender)) return { ...common, state: "offline", reason: "Gateway is offline." };
  const ipv6 = proxy.address.startsWith("[");
  if (ipv6 && sender !== EDGE_HOME) return { ...common, state: "skipped", reason: "No IPv6 route to the configured proxy." };
  return answers(proxy.id) ? { ...common, state: "reachable", reason: null } : { ...common, state: "unreachable", reason: "The connection was refused." };
}

/** Why a certificate chain can't be read; null for one that can. */
function problemOf(chain: string): string | null {
  try {
    readCertificates(chain, false);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : "";
  }
}

const portOf = (text: string | undefined) => (Number(text) > 0 && Number(text) <= 65_535 ? Number(text) : undefined);

function checkProxy(core: Core, next: ProxyDef): ProxyDef {
  const proxy = withDefaults(next);
  const refuse = (field: string, code: string, message: string) => invalid("proxy", proxy.id, field, message, code);
  const [, v6, v4, port] = /^(?:\[(.+)\]|([\d.]+)):(\d+)$/.exec(proxy.address) ?? [];
  if (!isIpAddress(v6 ?? v4 ?? "") || portOf(port) === undefined) throw refuse("address", "bad_address", "Use a unicast proxy IP and a nonzero TCP port.");
  const tls = proxy.protocol === "https" || proxy.protocol === "mtls_tunnel";
  if (proxy.trust_store && !core.config["trust-stores"].has(proxy.trust_store)) throw refuse("trust_store", "unknown_trust_store", `trust store "${proxy.trust_store}" doesn't exist`);
  if (proxy.trust_store && !tls) throw refuse("trust_store", "trust_store_not_https", "only an HTTPS proxy or mTLS tunnel has a certificate of its own to check: remove the trust store, or change the protocol");
  if (proxy.tls_server_name && !tls) throw refuse("tls_server_name", "bad_tls_server_name", "Enter a DNS certificate name for an HTTPS proxy or mTLS tunnel, or omit the name.");
  const auth = proxy.authentication;
  const certificate = auth && "client_certificate" in auth ? auth.client_certificate : undefined;
  if (proxy.protocol === "mtls_tunnel" && certificate === undefined) throw refuse("authentication", "client_certificate_missing", "An mTLS tunnel needs a client certificate and its key.");
  const unreadable = certificate === undefined ? null : problemOf(certificate);
  if (unreadable !== null) {
    throw refuse("authentication.client_certificate", "bad_client_certificate", `Enter the client certificate chain as PEM CERTIFICATE blocks only, never its key (${unreadable}).`);
  }
  checkSecrets(core, "proxy", proxy.id, "authentication", proxy.authentication);
  return proxy;
}

function checkSecrets(core: Core, entity: string, id: string, field: string, value: unknown) {
  const missing = secretsIn(value).find((name) => !core.areas.system.hasSecret(name));
  if (missing) throw invalid(entity, id, field, `secret "${missing}" doesn't exist`, "unknown_secret");
}

function checkQueue(core: Core, next: SqsQueueDef): SqsQueueDef {
  const refuse = (field: string, code: string, message: string) => invalid("sqs_queue", next.id, field, message, code);
  if (!/^https:\/\/sqs\.[a-z0-9-]+\.amazonaws\.com(\.cn)?\/\d{12}\/[\w-]{1,80}(\.fifo)?$/.test(next.queue_url)) {
    throw refuse("queue_url", "bad_queue_url", "a queue URL is https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>");
  }
  if (secretsIn(next.access_key_id).length === 0 && !/^[A-Za-z0-9]{16,128}$/.test(next.access_key_id)) {
    throw refuse("access_key_id", "bad_access_key_id", "an access key id is 16 to 128 letters and digits, or ${secret:name}");
  }
  if (secretsIn(next.secret_access_key).length !== 1) throw refuse("secret_access_key", "not_a_secret", "the secret access key takes only ${secret:name}");
  checkSecrets(core, "sqs_queue", next.id, "secret_access_key", [next.access_key_id, next.secret_access_key]);
  if (next.proxy && !core.config.proxies.has(next.proxy)) throw refuse("proxy", "unknown_proxy", "The selected proxy does not exist.");
  if (next.proxy && !allows(found(core.config.proxies.get(next.proxy), "proxy"), "core")) throw refuse("proxy", "proxy_unreachable", "Core can't reach this proxy.");
  return next;
}

/** What Core read from a queue. It asks only while a provider that is on subscribes to it. */
export function queueStatus(core: Core, { id, name, proxy }: SqsQueueDef): Schemas["QueueStatus"] {
  const subscribers = core.config["feed-providers"].list().filter((p) => p.trigger?.kind === "sqs" && p.trigger.queue === id);
  const polled = subscribers.some((p) => p.enabled !== false);
  const alert = core.areas.alerts.all().find((a) => a.kind === "sqs_queue_down" && a.state === "open" && a.dedupe_key === `sqs_queue_down:${id}`);
  const skipped = polled && proxy ? proxyProblem(core, proxy, "core") : null;
  const read = id === QUEUE.partner;
  const sinceStart = polled ? Math.floor((core.now() - core.startedAt) / (20 * MINUTE)) : 0;
  const lastMinute = sinceStart > 0 ? sinceStart * 20 : -47;
  return {
    queue: id,
    name,
    subscribers: subscribers.map((p) => p.id ?? ""),
    polled,
    alert: alert !== undefined,
    skipped_reason: skipped,
    received: read ? 214 + sinceStart : 0,
    matched: read ? 198 + sinceStart : 0,
    unmatched: read ? 16 : 0,
    unreadable: read ? 1 : 0,
    last_unreadable: read ? "the body isn't JSON" : null,
    last_receive_at: polled && !alert && !skipped ? iso(core.now() - 12 * SECOND) : null,
    last_message_at: read ? iso(core.startedAt + lastMinute * MINUTE) : null,
    last_error: alert ? "the request failed: HTTP 403 (AccessDenied)" : null,
    last_error_at: alert ? iso(core.now() - 50 * SECOND) : null,
    receive_failing_since: alert?.first_seen ?? null,
    delete_failing_since: null,
  };
}

/** What is wrong with the stored certificates, as warnings: nothing fails at once. */
export function certificateIssues(core: Core): Schemas["Issue"][] {
  return core.config["trust-stores"].list().flatMap((store) => (store.certificates ?? []).flatMap(({ subject, not_after }, i): Schemas["Issue"][] => {
    const left = Date.parse(not_after) - core.now();
    if (left > 30 * DAY) return [];
    const which = `certificate ${i + 1} (${subject})`;
    const common = { severity: "warning", entity: "trust_store", id: store.id, field: "pem" } as const;
    if (left <= 0) return [{ ...common, code: "certificate_expired", message: `${which} expired on ${not_after}: replace it (servers it vouches for are still accepted while their own certificates are valid)` }];
    return [{ ...common, code: "certificate_expiring", message: `${which} expires on ${not_after}: add its replacement before then` }];
  }));
}

export const connectionRoutes = {
  ...entityRoutes("trust-stores", {
    check: (_core, next) => {
      try {
        return withCertificates(next);
      } catch (error) {
        throw invalid("trust_store", next.id, "pem", error instanceof Error ? error.message : "bad certificates", "bad_trust_store");
      }
    },
    outcome: (core, next) => ({ warnings: certificateIssues(core).filter((w) => w.id === next.id) }),
  }),
  ...entityRoutes("proxies", { check: checkProxy }),
  ...entityRoutes("sqs-queues", { check: checkQueue }),
  "POST /proxies/{id}/test": (core, { path }) => {
    const proxy = found(core.config.proxies.get(path.id), "proxy");
    const gateways = core.config.edges.list().map(({ id = "", name }) => probe(core, proxy, id, name ?? id));
    return { proxy_id: proxy.id, senders: [probe(core, proxy, "core", "Core"), ...gateways] };
  },
  "GET /sqs-queues/{id}/status": (core, { path }) => queueStatus(core, found(core.config["sqs-queues"].get(path.id), "SQS queue")),
  "GET /sqs-queue-status": (core, { query }) => pageOf(core.config["sqs-queues"].list().map((q) => queueStatus(core, q)), query, (s) => s.queue),
} satisfies Partial<Routes>;
