import { useMemo, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileText, Layers, MonitorSmartphone, Router, ShieldAlert } from "lucide-react";
import { client, unwrap } from "@/api/http";
import type { useAllAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import type {
  Alert,
  BundleDef,
  Coverage,
  DnssecResult,
  EdgeView,
  FeedDef,
  KnownDevice,
  LogDetail,
  ProfileDef,
  UnifiClientView,
  UpstreamGroupDef,
} from "@/api/types";
import { asReason, blockedByUpstream, failedUpstream } from "@/features/queries/reason";
import { displayText } from "@/lib/defang";
import { FW_SERVFAIL, label, SEVERITY } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { AlertIcon, FactList, LinkRow, Note, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { nameIn } from "./entity-name";
import { asSeverity, numField } from "./helpers";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";
import { resolveVerifiedDeviceTarget, unifiClientRowId } from "./unifi-identity";
import { ProfileName } from "./profile-label";

interface ParsedFwInfo {
  added?: number;
  servfail?: string;
  helper?: string;
}

interface ParsedUpstreamInfo {
  group?: string;
  upstream?: string;
  ms?: number;
  cached?: boolean;
  stale?: boolean;
  cause?: string;
  ip?: string;
  tls_host?: string;
  operator?: string;
}

function fwServfailSummary(cause: string): string {
  const term = Object.hasOwn(FW_SERVFAIL, cause) ? FW_SERVFAIL[cause] : undefined;
  return term?.help || term?.label || escapeControl(cause);
}

function asObject(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function readStr(obj: Record<string, unknown>, key: string): string | undefined {
  const v = Object.hasOwn(obj, key) ? obj[key] : undefined;
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined;
}

function readBool(obj: Record<string, unknown>, key: string): boolean | undefined {
  const v = Object.hasOwn(obj, key) ? obj[key] : undefined;
  return typeof v === "boolean" ? v : undefined;
}

function parseFwInfo(raw: unknown): ParsedFwInfo | null {
  const obj = asObject(raw);
  if (!obj) return null;
  const parsed: ParsedFwInfo = {
    added: numField(obj, "added"),
    servfail: readStr(obj, "servfail"),
    helper: readStr(obj, "helper"),
  };
  if (parsed.added === undefined && !parsed.servfail && !parsed.helper) return null;
  return parsed;
}

function parseUpstreamInfo(raw: unknown): ParsedUpstreamInfo | null {
  const obj = asObject(raw);
  if (!obj) return null;
  const parsed: ParsedUpstreamInfo = {
    group: readStr(obj, "group"),
    upstream: readStr(obj, "upstream"),
    ms: numField(obj, "ms"),
    cached: readBool(obj, "cached"),
    stale: readBool(obj, "stale"),
    cause: readStr(obj, "cause"),
    ip: readStr(obj, "ip"),
    tls_host: readStr(obj, "tls_host"),
    operator: readStr(obj, "operator"),
  };
  const hasAny = Object.values(parsed).some((v) => v !== undefined);
  return hasAny ? parsed : null;
}

function formatCacheStatus(u: ParsedUpstreamInfo): string {
  if (u.stale === true) {
    return u.cause ? `Cached (stale · ${escapeControl(u.cause)})` : "Cached (stale)";
  }
  if (u.cached === true && u.stale === false) return "Cached (fresh)";
  if (u.cached === true) return "Cached";
  if (u.cached === false && u.stale === false) {
    if (!u.upstream && u.cause) return `Upstream failed (${escapeControl(u.cause)}) · not cached`;
    return "Fetched from upstream (not cached)";
  }
  if (u.cached === false) return "Not cached";
  return "Not recorded";
}

function formatUpstreamTarget(u: ParsedUpstreamInfo): string | null {
  const parts: string[] = [];
  if (u.upstream) parts.push(escapeControl(u.upstream));
  const detailParts = [
    u.ip ? escapeControl(u.ip) : null,
    u.tls_host ? escapeControl(u.tls_host) : null,
    u.operator ? escapeControl(u.operator) : null,
  ].filter(Boolean);
  if (detailParts.length > 0) parts.push(`(${detailParts.join(" · ")})`);
  return parts.length > 0 ? parts.join(" ") : null;
}

function buildUpstreamFactRows(
  detail: LogDetail,
  upstream: ParsedUpstreamInfo | null,
  groups: readonly UpstreamGroupDef[] | undefined,
): FactRow[] {
  if (!upstream) {
    const label =
      detail.decision === "block" || detail.decision === "refused"
        ? "Not recorded (answered locally or upstream data unavailable)"
        : "Not recorded";
    return [{ label: "Upstream outcome", value: label }];
  }
  const rows: FactRow[] = [];
  if (upstream.group) rows.push({ label: "Upstream group", value: escapeControl(nameIn(groups, upstream.group)) });
  const target = formatUpstreamTarget(upstream);
  if (target) rows.push({ label: "Answering upstream", value: target });
  if (upstream.ms !== undefined && (!upstream.cached || upstream.ms > 0)) {
    rows.push({ label: "Upstream latency", value: `${fmt(upstream.ms)} ms` });
  }
  rows.push({ label: "Cache status", value: formatCacheStatus(upstream) });
  if (upstream.cause && upstream.stale !== true && upstream.upstream) {
    rows.push({ label: "Upstream cause", value: escapeControl(upstream.cause) });
  }
  return rows;
}

function buildFirewallFactRows(detail: LogDetail, fw: ParsedFwInfo | null): FactRow[] {
  if (!fw) {
    return [
      {
        label: "Firewall outcome",
        value:
          detail.decision === "servfail"
            ? "Not recorded (no firewall refusal recorded)"
            : "Not recorded",
      },
    ];
  }
  const rows: FactRow[] = [];
  if (fw.servfail) {
    rows.push({ label: "Firewall SERVFAIL cause", value: `${escapeControl(fw.servfail)} — ${fwServfailSummary(fw.servfail)}` });
  } else {
    rows.push({ label: "Firewall SERVFAIL", value: "None" });
  }
  if (fw.helper) rows.push({ label: "Firewall helper reason", value: escapeControl(fw.helper) });
  if (fw.added !== undefined) rows.push({ label: "Firewall entries added", value: fmt(fw.added) });
  return rows;
}

export function QueryOutcomesSection({ detail }: Readonly<{ detail: LogDetail }>) {
  const groups = useEntities("upstream-groups").data;
  const fw = parseFwInfo(detail.fw);
  const upstream = parseUpstreamInfo(detail.upstream);
  const rows = [...buildUpstreamFactRows(detail, upstream, groups), ...buildFirewallFactRows(detail, fw)];

  return (
    <Section title="Upstream and firewall">
      {fw?.servfail && (
        <Note severity="warning" title="Firewall replaced this answer with SERVFAIL">
          <p>
            {fwServfailSummary(fw.servfail)}
            {fw.helper ? ` Helper reported: ${escapeControl(fw.helper)}.` : ""}
          </p>
        </Note>
      )}
      <FactList rows={rows} />
    </Section>
  );
}

function normName(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed === ".") return ".";
  return trimmed.replace(/\.$/, "");
}

function detailClientTokens(detail: LogDetail): Set<string> {
  const tokens = new Set<string>();
  const add = (value: string | null | undefined) => {
    const trimmed = value?.trim();
    if (trimmed) tokens.add(trimmed.toLowerCase());
  };
  add(detail.source_addr);
  add(detail.device);
  add(detail.mac);
  add(detail.device_key);
  add(detail.device_id);
  return tokens;
}

function stringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
}

function entryHasEdge(entry: Record<string, unknown>, edge: string): boolean {
  const edges = stringList(Object.hasOwn(entry, "edges") ? entry.edges : undefined);
  if (edges.includes(edge)) return true;
  const resolvedByRaw = Object.hasOwn(entry, "resolved_by") ? entry.resolved_by : undefined;
  if (!Array.isArray(resolvedByRaw)) return false;
  return resolvedByRaw.some((item) => {
    const obj = asObject(item);
    return obj ? readStr(obj, "edge") === edge : false;
  });
}

function entryMatchesClient(
  entry: Record<string, unknown>,
  edge: string,
  clientTokens: ReadonlySet<string>,
): boolean {
  const resolvedByRaw = Object.hasOwn(entry, "resolved_by") ? entry.resolved_by : undefined;
  const resolvedClients: string[] = [];
  if (Array.isArray(resolvedByRaw)) {
    for (const item of resolvedByRaw) {
      const obj = asObject(item);
      if (obj && readStr(obj, "edge") === edge) {
        const clientId = readStr(obj, "client");
        if (clientId) resolvedClients.push(clientId);
      }
    }
  }
  let candidates = resolvedClients;
  if (candidates.length === 0) {
    const rawClients = Object.hasOwn(entry, "clients") ? entry.clients : undefined;
    candidates = stringList(rawClients);
  }
  return candidates.some((c) => clientTokens.has(c.toLowerCase()));
}

function dnssecNameEntryMatches(
  entry: Record<string, unknown>,
  detail: LogDetail,
  clientTokens: ReadonlySet<string>,
  requireClientMatch: boolean,
): boolean {
  const name = readStr(entry, "name");
  const qtype = readStr(entry, "qtype");
  if (!name || !qtype) return false;
  if (normName(name) !== normName(detail.qname)) return false;
  if (qtype.toUpperCase() !== detail.qtype.trim().toUpperCase()) return false;
  if (!entryHasEdge(entry, detail.edge)) return false;
  return !requireClientMatch || entryMatchesClient(entry, detail.edge, clientTokens);
}

// Core checks a query without an answer ID some time after it was logged; allow modest clock/queue skew
// when correlating it to a bogus validation result.
const FALLBACK_DNSSEC_BEFORE_MS = 60_000;
const FALLBACK_DNSSEC_AFTER_MS = 15 * 60_000;

function fallbackResultMatchesDetail(detail: LogDetail, result: DnssecResult): boolean {
  if (result.outcome !== "bogus") return false;
  if (result.kind === "answer" || result.answer_id) return false;
  const queryMs = Date.parse(detail.received_at || detail.ts);
  const resultMs = Date.parse(result.at);
  if (!Number.isFinite(queryMs) || !Number.isFinite(resultMs)) return false;
  if (resultMs < queryMs - FALLBACK_DNSSEC_BEFORE_MS || resultMs > queryMs + FALLBACK_DNSSEC_AFTER_MS) {
    return false;
  }
  if (result.edges.length > 0 && !result.edges.includes(detail.edge)) return false;
  if (result.clients.length === 0) return true;
  const tokens = detailClientTokens(detail);
  return result.clients.some((c) => tokens.has(c.trim().toLowerCase()));
}

function alertMatchesDnssecBogus(
  alert: Alert,
  detail: LogDetail,
  result: DnssecResult,
  requireClientMatch: boolean,
): boolean {
  if (alert.kind !== "dnssec_bogus") return false;
  const details = asObject(alert.details);
  if (!details) return false;
  const alertZone = readStr(details, "zone");
  const expectedZone = normName(result.zone || detail.qname);
  if (!alertZone || normName(alertZone) !== expectedZone) return false;
  const namesRaw = Object.hasOwn(details, "names") ? details.names : undefined;
  if (!Array.isArray(namesRaw)) return false;
  const tokens = detailClientTokens(detail);
  const entries = namesRaw.map(asObject).filter((entry) => entry !== null);
  if (entries.some((entry) => dnssecNameEntryMatches(entry, detail, tokens, requireClientMatch))) return true;
  // Not every name, or every edge and client of one, fits in a zone's alert, but its edges all do.
  if (!stringList(details.edges).includes(detail.edge)) return false;
  const listed = entries.find(
    (entry) =>
      normName(readStr(entry, "name") ?? "") === normName(detail.qname) &&
      readStr(entry, "qtype")?.toUpperCase() === detail.qtype.trim().toUpperCase(),
  );
  if (listed) return listed.incomplete === true;
  return typeof details.names_left_out === "number" && details.names_left_out > 0;
}

export interface VerifiedAlertLink {
  alert: Alert;
  relation: "record" | "answer" | "dnssec";
}

function classifyAlertRelation(
  alert: Alert,
  detail: LogDetail,
  bogusExact: DnssecResult | undefined,
  bogusFallbacks: readonly DnssecResult[],
): VerifiedAlertLink["relation"] | null {
  const details = asObject(alert.details);
  if (details && readStr(details, "record") === detail.id) return "record";
  if (detail.answer_id && details && readStr(details, "answer_id") === detail.answer_id) return "answer";
  if (bogusExact && alertMatchesDnssecBogus(alert, detail, bogusExact, false)) return "dnssec";
  if (bogusFallbacks.some((res) => alertMatchesDnssecBogus(alert, detail, res, true))) return "dnssec";
  return null;
}

function exactAnswerMatchesRecord(detail: LogDetail, result: DnssecResult, answerId: string): boolean {
  if (result.answer_id !== answerId) return false;
  const detailRecv = detail.received_at ?? null;
  const resultRecv = result.received_at ?? null;
  if (detailRecv !== null && resultRecv !== null) return detailRecv === resultRecv;
  return detailRecv === null && resultRecv === null;
}

function exactDnssecMatchesForAlert(detail: LogDetail, exactDnssec: DnssecResult | undefined): DnssecResult | undefined {
  if (exactDnssec?.outcome !== "bogus") return undefined;
  const detailRecv = detail.received_at ?? null;
  const resultRecv = exactDnssec.received_at ?? null;
  if (!detailRecv || !resultRecv || detailRecv !== resultRecv) return undefined;
  return exactDnssec;
}

export function verifyAssociatedAlerts(params: {
  detail: LogDetail;
  alerts: readonly Alert[] | undefined;
  exactDnssec: DnssecResult | undefined;
  latestDnssecResults: readonly DnssecResult[];
}): VerifiedAlertLink[] {
  const { detail, alerts, exactDnssec, latestDnssecResults } = params;
  if (!alerts || alerts.length === 0) return [];

  const bogusExact = exactDnssecMatchesForAlert(detail, exactDnssec);
  const bogusFallbacks = detail.answer_id || detail.rcode === "SERVFAIL"
    ? []
    : latestDnssecResults.filter((res) => fallbackResultMatchesDetail(detail, res));

  const verified: VerifiedAlertLink[] = [];
  const seen = new Set<number>();
  for (const alert of alerts) {
    if (seen.has(alert.id)) continue;
    const relation = classifyAlertRelation(alert, detail, bogusExact, bogusFallbacks);
    if (!relation) continue;
    seen.add(alert.id);
    verified.push({ alert, relation });
  }
  return verified;
}

export interface QueryDnssecEvidence {
  shouldShow: boolean;
  exactResult: DnssecResult | undefined;
  exactPending: boolean;
  exactError: unknown;
  exactTruncatedAt: number | null;
  retryExact: () => void;
  latestResult: DnssecResult | undefined;
  latestResults: readonly DnssecResult[];
  latestPending: boolean;
  latestError: unknown;
  latestTruncated: boolean;
  retryLatest: () => void;
}

export function useQueryDnssecEvidence(detail: LogDetail): QueryDnssecEvidence {
  const answerId = detail.answer_id?.trim() || null;
  const cleanName = detail.qname.trim().replace(/\.$/, "");
  const qtype = detail.qtype.trim().toUpperCase();
  const shouldShow = Boolean(
    answerId ||
      (cleanName && qtype && (detail.decision === "servfail" || detail.decision === "allow" || detail.upstream != null)),
  );

  const exactQuery = useQuery({
    // Key position [1] === "all" ensures live `dnssec` events refresh this lookup.
    queryKey: [...qk.dnssecResults, "all", "by-answer", answerId ?? ""],
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/dnssec/results", {
          params: { query: { answer_id: answerId ?? undefined, limit: 10 } },
          signal,
        }),
      ),
    enabled: Boolean(answerId),
  });

  // Only queries without an answer ID use older checks for alert verification.
  const limit = answerId ? 1 : 100;
  const latestQuery = useQuery({
    queryKey: [...qk.dnssecResults, "all", "by-name", cleanName.toLowerCase(), qtype, limit],
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/dnssec/results", {
          params: { query: { name: cleanName, qtype, limit } },
          signal,
        }),
      ),
    enabled: shouldShow && Boolean(cleanName && qtype),
  });

  const exactResult = useMemo(
    () => (answerId ? exactQuery.data?.items.find((r) => exactAnswerMatchesRecord(detail, r, answerId)) : undefined),
    [answerId, detail, exactQuery.data],
  );

  const latestResults = useMemo(() => latestQuery.data?.items ?? [], [latestQuery.data]);
  const latestResult = latestResults[0];

  return {
    shouldShow,
    exactResult,
    exactPending: Boolean(answerId) && exactQuery.isPending,
    exactError: exactQuery.error,
    exactTruncatedAt: !exactResult && exactQuery.data?.next_cursor ? exactQuery.data.items.length : null,
    retryExact: () => void exactQuery.refetch(),
    latestResult,
    latestResults,
    latestPending: shouldShow && Boolean(cleanName && qtype) && latestQuery.isPending,
    latestError: latestQuery.error,
    latestTruncated: !answerId && Boolean(latestQuery.data?.next_cursor),
    retryLatest: () => void latestQuery.refetch(),
  };
}

function formatDnssecKind(kind: string | null | undefined): string | null {
  if (!kind) return null;
  if (kind === "answer") return "Logged answer";
  if (kind === "fallback") return "Fallback validator query";
  return escapeControl(kind);
}

function DnssecResultFacts({ result, flagged }: Readonly<{ result: DnssecResult; flagged: ReadonlySet<string> }>) {
  const groups = useEntities("upstream-groups").data;
  const edges = useEdges().data;
  const rows: FactRow[] = [
    { label: "Outcome", value: escapeControl(result.outcome) },
    { label: "Validated at", value: timestamp(result.at) },
  ];
  const kindLabel = formatDnssecKind(result.kind);
  if (kindLabel) rows.push({ label: "Check source", value: kindLabel });
  if (result.received_at) rows.push({ label: "Answer received at", value: timestamp(result.received_at) });
  if (result.answer_id) rows.push({ label: "Answer ID", value: <code>{escapeControl(result.answer_id)}</code> });
  if (result.ede != null) {
    rows.push({
      label: "Extended DNS Error",
      value: result.ede_text
        ? `EDE ${result.ede} (${displayText(result.ede_text, flagged)})`
        : `EDE ${result.ede}`,
    });
  }
  if (result.group) rows.push({ label: "Validator group", value: escapeControl(nameIn(groups, result.group)) });
  if (result.zone) rows.push({ label: "Zone", value: displayText(result.zone, flagged) });
  if (result.proof) rows.push({ label: "Proof error", value: displayText(result.proof, flagged) });
  if (result.edges.length > 0) {
    rows.push({ label: "Gateways", value: result.edges.map((e) => escapeControl(nameIn(edges, e))).join(", ") });
  }
  if (result.groups.length > 0) {
    rows.push({ label: "Upstream groups", value: result.groups.map((g) => escapeControl(nameIn(groups, g))).join(", ") });
  }
  rows.push({ label: "Validation record", value: `#${result.id}` });
  return <FactList rows={rows} />;
}

function isBeforeDnssecRetention(detail: LogDetail, coverage: Coverage | undefined): string | null {
  const retainedFrom = coverage?.dnssec_results.retained_from;
  if (!retainedFrom) return null;
  const retainedMs = Date.parse(retainedFrom);
  const queryMs = Date.parse(detail.received_at || detail.ts);
  if (Number.isFinite(retainedMs) && Number.isFinite(queryMs) && queryMs < retainedMs) {
    return retainedFrom;
  }
  return null;
}

function DnssecAlertLinks({
  links,
  flagged,
  go,
}: Readonly<{
  links: readonly VerifiedAlertLink[];
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const dnssecLinks = links.filter((l) => l.relation === "dnssec");
  if (dnssecLinks.length === 0) return null;
  return (
    <>
      {dnssecLinks.map(({ alert }) => (
        <LinkRow
          key={alert.id}
          go={go}
          page="alerts"
          id={String(alert.id)}
          label={displayText(alert.title, flagged)}
          meta={`DNSSEC alert · ${escapeControl(alert.state)}`}
          icon={<ShieldAlert size={16} />}
        />
      ))}
    </>
  );
}

function ExactDnssecBlock({
  detail,
  coverage,
  evidence,
  flagged,
}: Readonly<{
  detail: LogDetail;
  coverage: Coverage | undefined;
  evidence: QueryDnssecEvidence;
  flagged: ReadonlySet<string>;
}>) {
  const answerId = detail.answer_id?.trim() || null;
  if (failedUpstream(detail)) {
    return <p>The upstream answered SERVFAIL, so the device got no answer that Core could validate.</p>;
  }
  if (!answerId) {
    return (
      <p>
        No answer ID was recorded for this query, so exact per-answer DNSSEC evidence is unavailable.
      </p>
    );
  }
  if (evidence.exactPending) return <Loading>Checking exact DNSSEC validation result…</Loading>;
  if (evidence.exactError) {
    return (
      <ReadErrorNote
        title="Could not load exact DNSSEC validation"
        error={evidence.exactError}
        inCard
        onRetry={evidence.retryExact}
      />
    );
  }
  if (evidence.exactResult) return <DnssecResultFacts result={evidence.exactResult} flagged={flagged} />;
  if (detail.decision === "allow" && detail.rcode === "REFUSED") {
    return <p>The upstream refused the query, so the device got no answer that Core could validate.</p>;
  }
  if (blockedByUpstream(detail)) return <p>The upstream blocked this name. Core does not check such an answer.</p>;

  if (evidence.exactTruncatedAt !== null) {
    return <p>No exact match in the newest {fmt(evidence.exactTruncatedAt)} validations for this answer ID.</p>;
  }
  const expiredFrom = isBeforeDnssecRetention(detail, coverage);
  if (expiredFrom) {
    return (
      <p>
        Exact DNSSEC validation evidence for answer {escapeControl(answerId)} has expired (results are currently
        retained from {timestamp(expiredFrom)}).
      </p>
    );
  }
  return <p>No retained DNSSEC validation result matches answer {escapeControl(answerId)}.</p>;
}

function LatestDnssecBlock({
  detail,
  evidence,
  flagged,
}: Readonly<{
  detail: LogDetail;
  evidence: QueryDnssecEvidence;
  flagged: ReadonlySet<string>;
}>) {
  if (evidence.latestPending) return <Loading rows={1}>Checking latest DNSSEC validation for this name and type…</Loading>;
  if (evidence.latestError) {
    return (
      <ReadErrorNote
        title="Could not load latest DNSSEC check"
        error={evidence.latestError}
        inCard
        onRetry={evidence.retryLatest}
      />
    );
  }
  const latest = evidence.latestResult;
  if (!latest) {
    return <p>No retained DNSSEC validation result exists for this name and type.</p>;
  }
  if (evidence.exactResult?.id === latest.id) {
    return (
      <p>
        The exact validation above (#{latest.id}) is also the most recent retained check for this name and type.
      </p>
    );
  }
  return (
    <>
      <p>
        Separate validation context for {displayText(detail.qname, flagged)} ({escapeControl(detail.qtype)}); not
        tied to this query&apos;s exact answer ID.
      </p>
      <DnssecResultFacts result={latest} flagged={flagged} />
    </>
  );
}

export function DnssecQuerySection({
  detail,
  coverage,
  evidence,
  verifiedAlerts,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  coverage: Coverage | undefined;
  evidence: QueryDnssecEvidence;
  verifiedAlerts: readonly VerifiedAlertLink[];
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  if (!evidence.shouldShow) return null;

  return (
    <Section title="DNSSEC validation">
      <h4>Exact validation for this answer</h4>
      <ExactDnssecBlock detail={detail} coverage={coverage} evidence={evidence} flagged={flagged} />

      <h4>
        Latest check for {displayText(detail.qname, flagged)} ({escapeControl(detail.qtype)})
      </h4>
      <LatestDnssecBlock detail={detail} evidence={evidence} flagged={flagged} />

      <DnssecAlertLinks links={verifiedAlerts} flagged={flagged} go={go} />
    </Section>
  );
}

type ResolvedClientTarget =
  | { kind: "link"; page: "clients" | "unifi"; id: string; label: string; meta: string }
  | { kind: "unavailable"; label: string; meta: string }
  | { kind: "none" };

interface ClientLookupInputs {
  detail: LogDetail;
  edgeName: string;
  edges: readonly EdgeView[] | undefined;
  unifiClients: readonly UnifiClientView[] | undefined;
  unifiClientsPending: boolean;
  unifiClientsError: unknown;
  knownDevices: readonly KnownDevice[] | undefined;
  knownDevicesPending: boolean;
  knownDevicesError: unknown;
}

function clientTargetFromUnifi(
  clientView: UnifiClientView,
  edgeName: string,
  fallbackName: string | null | undefined,
  fallbackId: string,
): ResolvedClientTarget {
  const label = escapeControl(clientView.name || clientView.hostname || fallbackName || clientView.mac || fallbackId);
  return { kind: "link", page: "clients", id: unifiClientRowId(clientView), label, meta: `Client · ${edgeName}` };
}

function findUnifiClientOnEdge(
  unifiClients: readonly UnifiClientView[] | undefined,
  edge: string,
  deviceId: string,
  mac: string,
): UnifiClientView | undefined {
  if (!unifiClients) return undefined;
  if (deviceId) {
    return unifiClients.find((c) => c.edge === edge && c.id?.trim() === deviceId);
  }
  if (mac) {
    return unifiClients.find((c) => c.edge === edge && c.mac?.trim().toLowerCase() === mac);
  }
  return undefined;
}

function resolveQueryClientTarget(inputs: ClientLookupInputs): ResolvedClientTarget {
  const { detail, edgeName, edges, unifiClients, knownDevices } = inputs;
  const edge = detail.edge.trim();
  if (!edge) return { kind: "none" };

  const deviceId = detail.device_id?.trim() || "";
  const mac = (detail.mac || detail.device || "").trim().toLowerCase();
  const contextName = detail.device_context?.name;
  const fallbackLabel = escapeControl(contextName || detail.mac || detail.device || deviceId || detail.source_addr);

  const unifiMatch = findUnifiClientOnEdge(unifiClients, edge, deviceId, mac);
  if (unifiMatch) return clientTargetFromUnifi(unifiMatch, edgeName, contextName, deviceId || mac);

  const verifiedKnown = resolveVerifiedDeviceTarget({
    edgeId: edge,
    deviceId: deviceId || null,
    mac: detail.mac || detail.device || null,
    knownDevices,
    edges,
  });
  if (verifiedKnown) {
    return {
      kind: "link",
      page: verifiedKnown.page,
      id: verifiedKnown.id,
      label: escapeControl(verifiedKnown.label),
      meta: `${verifiedKnown.meta} · ${edgeName}`,
    };
  }

  if (inputs.unifiClientsPending || inputs.knownDevicesPending) {
    return { kind: "none" };
  }
  if (inputs.unifiClientsError || inputs.knownDevicesError) {
    return fallbackLabel
      ? { kind: "unavailable", label: fallbackLabel, meta: `Client status unknown on ${edgeName} (could not load client list)` }
      : { kind: "none" };
  }
  return {
    kind: "unavailable",
    label: escapeControl(contextName || "Unknown device"),
    meta: `${escapeControl(detail.mac || detail.source_addr)}, not listed by UniFi on ${edgeName}`,
  };
}

function decidingFeedIdsOf(detail: LogDetail): string[] {
  const matches = detail.attribution?.matches ?? [];
  const ids: string[] = [];
  for (const m of matches) {
    if (m.role === "decisive" && m.feed && !ids.includes(m.feed)) {
      ids.push(m.feed);
    }
  }
  return ids;
}

function alertRelationMeta(link: VerifiedAlertLink): string {
  const state = `${escapeControl(link.alert.state)} · ${label(SEVERITY, asSeverity(link.alert.severity))}`;
  if (link.relation === "dnssec") return `DNSSEC alert · ${state}`;
  if (link.relation === "answer") return `Answer alert · ${state}`;
  return `Associated alert · ${state}`;
}

function RelatedNamedEntity({
  id,
  items,
  page,
  meta,
  icon,
  go,
}: Readonly<{
  id: string | undefined;
  items: readonly { id?: string; name?: string; enabled?: boolean }[] | undefined;
  page: "unifi" | "profiles" | "bundles" | "feeds";
  meta: string;
  icon: ReactNode;
  go: Go;
}>) {
  if (!id) return null;
  const found = items?.find((item) => item.id === id);
  if (found?.id) {
    return <LinkRow go={go} page={page} id={found.id} label={page === "profiles" ? <ProfileName id={found.id} /> : escapeControl(found.name || found.id)} meta={meta} disabled={found.enabled === false} icon={icon} />;
  }
  if (items === undefined) return null;
  return (
    <p>
      <strong>{escapeControl(id)}</strong> · {meta} (deleted or unavailable)
    </p>
  );
}

type AlertSearch = Pick<ReturnType<typeof useAllAlerts>, "data" | "error" | "isPending" | "refetch">;

function RelatedAlertStatus({
  search, dnssec, hasLinks, go,
}: Readonly<{ search: AlertSearch; dnssec: QueryDnssecEvidence; hasLinks: boolean; go: Go }>) {
  if (search.error) {
    return (
      <ReadErrorNote
        title="Could not load related alerts"
        error={search.error}
        onRetry={() => void search.refetch()}
      />
    );
  }
  if (search.data?.truncated || dnssec.latestTruncated || dnssec.exactTruncatedAt !== null) {
    return (
      <Note severity="warning" title="Related alert search incomplete">
        {search.data?.truncated && <p>Only {fmt(search.data.items.length)} alerts were checked, the open and most severe ones first.</p>}
        {dnssec.latestTruncated && (
          <p>Only the newest {fmt(dnssec.latestResults.length)} validations for this name and type were checked.</p>
        )}
        {dnssec.exactTruncatedAt !== null && (
          <p>Only the newest {fmt(dnssec.exactTruncatedAt)} validations for this answer ID were checked.</p>
        )}
        <a className="text-link" {...go.link("alerts", undefined, "", undefined, undefined, { area: "traffic", state: "all" })}>
          Browse traffic alerts
        </a>
      </Note>
    );
  }
  if (search.isPending || dnssec.latestPending || dnssec.exactPending) return <Loading layout="text">Checking related alerts…</Loading>;
  if (dnssec.latestError || dnssec.exactError || hasLinks) return null;
  return <p>No related alerts verified.</p>;
}

export function QueryRelatedResourcesSection({
  detail,
  edges,
  profiles,
  bundles,
  feeds,
  unifiClients,
  unifiClientsPending,
  unifiClientsError,
  knownDevices,
  knownDevicesPending,
  knownDevicesError,
  verifiedAlerts,
  alertSearch,
  dnssec,
  flagged,
  go,
}: Readonly<{
  detail: LogDetail;
  edges: readonly EdgeView[] | undefined;
  profiles: readonly ProfileDef[] | undefined;
  bundles: readonly BundleDef[] | undefined;
  feeds: readonly FeedDef[] | undefined;
  unifiClients: readonly UnifiClientView[] | undefined;
  unifiClientsPending: boolean;
  unifiClientsError: unknown;
  knownDevices: readonly KnownDevice[] | undefined;
  knownDevicesPending: boolean;
  knownDevicesError: unknown;
  verifiedAlerts: readonly VerifiedAlertLink[];
  alertSearch: AlertSearch;
  dnssec: QueryDnssecEvidence;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const edge = edges?.find((e) => e.id === detail.edge);
  const edgeName = escapeControl(edge?.name || detail.edge);
  const profileId = detail.profile?.trim() || undefined;
  const decidingBundleId = asReason(detail.reason)?.bundle;
  const decidingFeedIds = decidingFeedIdsOf(detail);
  const clientTarget = resolveQueryClientTarget({
    detail,
    edgeName,
    edges,
    unifiClients,
    unifiClientsPending,
    unifiClientsError,
    knownDevices,
    knownDevicesPending,
    knownDevicesError,
  });
  // DNSSEC alerts are rendered directly in the DNSSEC validation section so they aren't duplicated.
  const generalAlerts = verifiedAlerts.filter((link) => link.relation !== "dnssec");

  return (
    <Section title="Related">
      <RelatedNamedEntity id={detail.edge} items={edges} page="unifi" meta="Gateway" icon={<Router size={16} />} go={go} />
      <RelatedNamedEntity id={profileId} items={profiles} page="profiles" meta="Profile" icon={<Layers size={16} />} go={go} />

      {clientTarget.kind === "link" && (
        <LinkRow
          go={go}
          page={clientTarget.page}
          id={clientTarget.id}
          label={clientTarget.label}
          meta={clientTarget.meta}
          icon={<MonitorSmartphone size={16} />}
        />
      )}
      {clientTarget.kind === "unavailable" && (
        <p>
          <strong>{clientTarget.label}</strong> · {clientTarget.meta}
        </p>
      )}

      <RelatedNamedEntity
        id={decidingBundleId}
        items={bundles}
        page="bundles"
        meta="Bundle"
        icon={<Layers size={16} />}
        go={go}
      />

      {decidingFeedIds.map((feedId) => (
        <RelatedNamedEntity
          key={feedId}
          id={feedId}
          items={feeds}
          page="feeds"
          meta="Deciding feed"
          icon={<FileText size={16} />}
          go={go}
        />
      ))}

      <RelatedAlertStatus search={alertSearch} dnssec={dnssec} hasLinks={verifiedAlerts.length > 0} go={go} />
      {generalAlerts.map((link) => (
        <LinkRow
          key={link.alert.id}
          go={go}
          page="alerts"
          id={String(link.alert.id)}
          label={displayText(link.alert.title, flagged)}
          meta={alertRelationMeta(link)}
          icon={<AlertIcon severity={asSeverity(link.alert.severity)} state={link.alert.state} size={16} />}
        />
      ))}
    </Section>
  );
}
