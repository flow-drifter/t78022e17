// A query as Core's log gives it.
import type { LogRecord } from "../../../src/api/types";
import type { Core } from "../../core";
import { blockId, random, seedOf } from "../../ids";
import type { Schemas } from "../../routes";
import { iso } from "../../time";
import { type Query, ttlOf } from "./queries";
import { answerRecord } from "./wire";

const HOUR_CHARS = 13;
/** The start of a gateway's process that its records name. */
export const bootOf = (edge: string) => random(`boot:${edge}`, 12);

/** Core's id of a record: the hour it is filed under, its gateway, that one's start and its number. */
export const idOf = (q: Query) =>
  btoa([iso(q.at).slice(0, HOUR_CHARS), q.edge, bootOf(q.edge), q.seq].join("\t")).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

export function parseId(id: string): { hour: number; edge: string; seq: number } | undefined {
  try {
    const [hour = "", edge = "", boot, seq] = atob(id.replaceAll("-", "+").replaceAll("_", "/")).split("\t");
    const at = Date.parse(`${hour}:00:00Z`);
    return boot === bootOf(edge) && !Number.isNaN(at) ? { hour: at, edge, seq: Number(seq) } : undefined;
  } catch {
    return undefined;
  }
}

/** Names whose answer leads over another one. */
const ALIASES: Record<string, string> = { "photos.cloud.example": "media.edge.example.org", "stream.tv.example": "media.edge.example.org", "www.example.com": "www.edge.example.org" };
export const aliasOf = (q: Query) => q.rule?.answer ?? q.via ?? ALIASES[q.name];

/** The address the upstream gives for a name: always the same one. */
export function addressFor(name: string, type: Query["type"]): string {
  const n = 130 + (seedOf(`address:${name}`) % 78);
  return type === "AAAA" ? `2001:db8:a::${n.toString(16)}` : `203.0.113.${n}`;
}

/** The records of the answer a client got. */
export function answerRecords(q: Query, ttl: number): Schemas["DecodedRecord"][] {
  if (q.decision === "block") return q.blocked?.address ? [answerRecord(q.name, q.type, 60, q.blocked.address)] : [];
  if (q.fetched === undefined || q.decision === "servfail") return [];
  const alias = aliasOf(q);
  return [
    ...(alias ? [answerRecord(q.name, "CNAME", ttl, alias)] : []),
    answerRecord(alias ?? q.name, q.type, ttl, addressFor(alias ?? q.name, q.type)),
  ];
}

/** When the upstream replied, also with a failure of its own. */
const receivedAt = (q: Query) => q.fetched ?? (q.failed === "upstream" ? q.at : undefined);
export function answerIdOf(q: Query): string | null {
  const received = receivedAt(q);
  return received === undefined ? null : random(`answer:${q.edge}:${q.answerer?.group}:${q.rule?.answer ?? q.name}:${q.type}:${received}`, 16);
}

export const rcodeOf = ({ decision, failed, blocked }: Query) => {
  if (blocked) return blocked.rcode;
  if (decision === "refused") return "REFUSED";
  return decision === "servfail" || failed ? "SERVFAIL" : "NOERROR";
};

function reasonOf(q: Query) {
  if (q.allow) return { step: 1, kind: "temp_allow", stage: "query", allow_id: q.allow };
  if (q.blockedBy) return { step: 4, kind: "lookup", stage: "query", provider: q.blockedBy, block_id: blockId(q.name) };
  const { rule, via } = q;
  if (!rule) return null;
  return {
    step: rule.does === "allow" ? 2 : 3, bundle: rule.bundle, key: rule.name, kind: "subs",
    ...(via ? { stage: "cname", value: via } : { stage: "query" }),
    ...(rule.does === "block" ? { block_id: blockId(q.name) } : {}),
  };
}

export const isCached = (q: Query) => q.fetched !== undefined && q.fetched < q.at;

function upstreamOf(q: Query) {
  const { answerer } = q;
  if (!answerer) return null;
  const { group, upstream, ip, tls_host, operator } = answerer;
  if (q.failed === "timeout") return { cached: false, group, ms: q.ms, stale: false, upstream: null, cause: "timeout" };
  const stale = q.rare === "stale";
  return { cached: isCached(q), group, ms: q.ms, stale, ...(stale ? { cause: "optimistic" } : {}), upstream, ip, tls_host, operator };
}

/** How long the query took, in microseconds. */
export function totalUs(q: Query): number {
  const waited = q.checks.filter((c) => c.waited && !c.cached).map((c) => c.ms);
  return q.filterUs + Math.max(0, ...waited) * 1000 + q.ms * 1000 + q.restUs;
}

const keyOf = (q: Query) => (q.device ? `mac:${q.device.mac}` : `addr:${q.address}`);
/** Encrypted DNS names a profile, and the gateway looks whether the client may have it. */
export const selectedOf = ({ access, listener }: Query) =>
  listener === "dns" ? access.selected : (access.selected?.replace(/^(network|group)_profile$/, "named_$1").replace(/^device_tag$/, "named_tag") ?? null);

export const hasTrace = (core: Core, q: Query) => core.config.edges.get(q.edge)?.logging?.query_waterfall === true;

/** Whether the gateway tells the firewall which addresses an answer gave. */
const opensFirewall = (core: Core, q: Query) =>
  core.world.networks.find((n) => n.id === q.device?.network)?.destination === "enforce";

function firewallOf(core: Core, q: Query) {
  if (q.rare === "firewall") return { added: 0, servfail: "ack_timeout" };
  return q.fetched !== undefined && opensFirewall(core, q) ? { added: 1 } : null;
}

/** A provider's answer as the log and an alert's copy keep it. */
export const checkView = (c: Query["checks"][number]): Schemas["LookupView"] => ({
  provider: c.provider, verdict: c.verdict, source: c.cached ? "cache" : "provider", ms: c.ms, score: null,
  reason: c.verdict === "block" ? "Blocked (EDE 15)" : null, detail: null, timed_out: c.verdict === "timeout", retry: false,
});

export function recordOf(core: Core, q: Query): LogRecord {
  const { access, at, rare } = q;
  const received = receivedAt(q);
  const answers = answerRecords(q, 300);
  const traced = hasTrace(core, q);
  const waited = q.checks.filter((c) => c.waited);
  return {
    id: idOf(q), ts: iso(at), edge: q.edge, boot: bootOf(q.edge), seq: q.seq,
    listener: q.listener, proto: q.listener === "dns" ? "udp" : q.listener,
    source_addr: q.address, device: q.device?.mac ?? null, mac: q.device?.mac ?? null, device_key: keyOf(q), network: q.device?.network ?? null,
    profile: access.profile, selected: selectedOf(q), refusal: access.refusal, assignment: access.assignment,
    ctag: access.profile && `picket_${access.profile.replaceAll("-", "_")}`,
    qname: q.name, qtype: q.type, rcode: rcodeOf(q), decision: q.decision, reason: reasonOf(q),
    answers: answers.filter((r) => r.type !== "CNAME").map((r) => r.data),
    cname: q.via ? [q.via] : answers.filter((r) => r.type === "CNAME").map((r) => r.data.replace(/\.$/, "")),
    targets: [], truncated: false, tc: rare === "cut", do: false,
    answer_id: answerIdOf(q), received_at: received === undefined ? null : iso(received), age_s: received === undefined ? null : Math.floor((at - received) / 1000),
    answer_missing: rare === "missing", incomplete: rare === "missing",
    upstream: upstreamOf(q), fw: firewallOf(core, q), us: { filter: q.filterUs, total: totalUs(q) },
    cold_unchecked: rare === "cold" ? (core.config.profiles.get(access.profile)?.block ?? []).slice(0, 1) : [],
    cold_check: rare === "cold" ? "ok" : null,
    wire_check: wireCheckOf(q), trial_check: q.trials.length > 0 ? iso(at + 2_000) : null,
    ...(q.trials.length > 0 ? { trial_bundles: q.trials.map((t) => t.bundle) } : {}),
    ...(traced ? { has_trace: true } : {}),
    ...(waited.length > 0 ? { has_inline_lookups: true } : {}),
    ...(traced && q.checks.length > waited.length ? { has_background_lookups: true } : {}),
  };
}

function wireCheckOf({ rare, fetched }: Query) {
  if (fetched === undefined) return null;
  if (rare === "wire") return "mismatch";
  return rare === "missing" ? "skipped" : "ok";
}

/** What is left of an answer's time to live. */
export const ttlLeft = (q: Query) => Math.max(1, ttlOf(q.rule?.answer ?? q.name) - Math.floor((q.at - (q.fetched ?? q.at)) / 1000));
