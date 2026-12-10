import * as React from "react";
import { Link } from "@tanstack/react-router";
import { DownloadIcon } from "lucide-react";
import { Facts } from "@/components/patterns/page";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { StatusBadge, type Tone } from "@/components/patterns/status";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { client, unwrap } from "@/api/http";
import type { AnswerView, AttributionMatch, LogRecord, LogReply, LookupView, WouldBlockView } from "@/api/types";
import { formatTime } from "@/lib/format";
import { DECISION, MATCH_ROLE, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { saveBase64 } from "@/lib/bytes";

// The evidence of one query record (DESIGN §6.11): the rules that matched, the reply, the upstream
// answer, lookups, trial results and core's checks. The record view (record.tsx) puts the
// decision and its reason first and these sections after it.

const DECISION_TONE: Record<string, Tone> = { allow: "ok", block: "critical", rewrite: "info", refused: "attention", servfail: "attention" };

/** A decision in words with its tone: "Blocked", "Allowed". */
export function DecisionBadge({ decision }: { decision?: string }) {
  const t = term(DECISION, decision);
  return (
    <StatusBadge tone={DECISION_TONE[decision ?? ""] ?? "neutral"} title={t.help}>
      {escapeControl(t.label)}
    </StatusBadge>
  );
}

/** A record's `reason` (api.md §5): the ladder step, the deciding bundle or provider, the match kind. */
export function reasonText(reason: unknown): string {
  if (!reason || typeof reason !== "object") return "";
  const r = reason as { step?: number; bundle?: string; provider?: string; kind?: string; allow_id?: string };
  return [r.step !== undefined ? `step ${r.step}` : null, r.bundle ?? r.provider ?? r.allow_id ?? null, r.kind ?? null].filter(Boolean).join(" · ");
}

/** What core's checks found on a record: only the preview known, a wire mismatch, a missed cold block. */
export function RecordFlags({ r }: { r: LogRecord }) {
  return (
    <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
      {r.incomplete && <Badge variant="outline">incomplete</Badge>}
      {r.wire_check === "mismatch" && <Badge variant="warning">wire mismatch</Badge>}
      {r.cold_check === "missed" && <Badge variant="warning">cold block missed</Badge>}
    </span>
  );
}

const ROLE_TEXT: Record<string, string> = {
  decisive: "Decided the query",
  also_matched: "Also matched; another rule decided",
  overridden: "Matched, but cancelled",
  would_block: "Would have blocked (trial)",
};

const BY_TEXT: Record<string, string> = {
  exception: "by an @@ exception",
  badfilter: "by a $badfilter rule",
  rewrite_exception: "by a $dnsrewrite exception",
};

const SOURCE_TEXT: Record<string, string> = {
  response: "the reply the edge made",
  tc: "cut to the header, question and OPT (TC set)",
  answer: "the upstream answer as the edge served it",
  preview: "only the logged preview is known",
};

export function MatchList({ matches }: { matches: AttributionMatch[] }) {
  return (
    <ul className="space-y-2">
      {matches.map((m, i) => (
        <li key={i} className="rounded-md border p-2 text-body">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={m.role === "decisive" || m.role === "would_block" ? "default" : m.role === "overridden" ? "outline" : "secondary"} title={ROLE_TEXT[m.role]}>
              {escapeControl(term(MATCH_ROLE, m.role).label)}
            </Badge>
            {m.by && <span className="text-caption text-muted-foreground">{BY_TEXT[m.by] ?? `by ${escapeControl(m.by)}`}</span>}
            <Link to="/feeds/$feedId" params={{ feedId: m.feed }} className="underline underline-offset-2">
              <SafeText>{m.feed}</SafeText>
            </Link>
            <span className="text-caption text-muted-foreground">
              in <SafeText mono>{m.bundle}</SafeText>
            </span>
            {m.line !== null && m.line !== undefined && <span className="text-caption text-muted-foreground">line {m.line}</span>}
            {m.format && <span className="text-caption text-muted-foreground">{escapeControl(m.format)}</span>}
          </div>
          <SafeText mono className="mt-1 block">
            {m.text}
          </SafeText>
          <div className="mt-1 text-caption text-muted-foreground">
            {escapeControl(m.rule_type)} rule, matched <SafeText mono>{m.value}</SafeText> at the {escapeControl(m.stage)} stage
          </div>
        </li>
      ))}
    </ul>
  );
}

/** `GET logs/{id}` as the client returns it (openapi-fetch reads `decisive`'s pair as an array). */
export const fetchDetail = (id: string, signal?: AbortSignal) => unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id } }, signal }));
export type LogDetail = Awaited<ReturnType<typeof fetchDetail>>;

export function Attribution({ a }: { a: LogDetail["attribution"] }) {
  if (!a) return <p className="text-body text-muted-foreground">No attribution yet: core attributes blocks and rewrites after ingest, and an allow by no rule has none.</p>;
  const decisive = a.decisive ? `step ${a.decisive[0]}, bundle ${escapeControl(String(a.decisive[1] ?? ""))}` : null;
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-body">
        <Badge variant={a.state === "complete" ? "success" : "warning"}>{escapeControl(a.state)}</Badge>
        <span className="text-caption text-muted-foreground">
          self-check{" "}
          <Badge
            variant={a.self_check === "mismatch" ? "destructive" : a.self_check === "unverified" ? "warning" : "outline"}
            title="Replay, as the edge could evaluate it, compared with the logged decision"
          >
            {escapeControl(a.self_check)}
          </Badge>
          {a.self_check_reason && <span className="ml-1">({escapeControl(a.self_check_reason)})</span>}
        </span>
        {decisive && <span className="text-caption text-muted-foreground">replay: {decisive}</span>}
      </div>
      {a.state === "incomplete" && <p className="text-caption text-muted-foreground">Incomplete: only the logged preview is known, or a limit cut the replay short.</p>}
      {a.unavailable.length > 0 && (
        <ul className="space-y-1 text-caption">
          {a.unavailable.map((u, i) => (
            <li key={i}>
              Unavailable: {u.bundle ? <SafeText mono>{u.bundle}</SafeText> : "config"} <Mono>{escapeControl(u.head.slice(0, 16))}</Mono> — <SafeText>{u.reason}</SafeText>
            </li>
          ))}
        </ul>
      )}
      {a.matches.length === 0 ? <p className="text-body text-muted-foreground">No rule matched in replay.</p> : <MatchList matches={a.matches} />}
    </div>
  );
}

function WireButton({ wire, name, label }: { wire: string | null | undefined; name: string; label: string }) {
  if (!wire) return null;
  return (
    <Button size="sm" variant="outline" onClick={() => saveBase64(wire, name)}>
      <DownloadIcon /> {label}
    </Button>
  );
}

function Records({ records }: { records: string[] }) {
  if (records.length === 0) return <p className="text-body text-muted-foreground">No records.</p>;
  return (
    <pre className="max-h-60 overflow-auto rounded-md bg-muted p-2 font-mono text-caption whitespace-pre-wrap break-all">{records.map(escapeControl).join("\n")}</pre>
  );
}

export function Reply({ reply, id }: { reply: LogReply; id: string }) {
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-body">
        <Badge variant="outline">{escapeControl(reply.source)}</Badge>
        <span className="text-caption text-muted-foreground">{SOURCE_TEXT[reply.source] ?? ""}</span>
        {reply.rcode && <Mono>{escapeControl(reply.rcode)}</Mono>}
        {reply.tc && <Badge variant="secondary">TC</Badge>}
        {reply.incomplete && <Badge variant="warning">incomplete</Badge>}
        <WireButton wire={reply.wire} name={`reply-${id.slice(0, 24)}.bin`} label="Download wire" />
      </div>
      <Records records={reply.records} />
    </div>
  );
}

export function UpstreamAnswer({ answer }: { answer: AnswerView }) {
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-body">
        <Mono>{escapeControl(answer.id)}</Mono>
        {answer.received_at && <span className="text-caption text-muted-foreground">received {formatTime(answer.received_at)}</span>}
        {answer.age_s !== null && answer.age_s !== undefined && <span className="text-caption text-muted-foreground">served {answer.age_s} s old</span>}
        <WireButton wire={answer.wire} name={`answer-${answer.id}.bin`} label="Download wire" />
      </div>
      <Records records={answer.records} />
    </div>
  );
}

export function Lookups({ lookups }: { lookups: LookupView[] }) {
  if (lookups.length === 0) return <p className="text-body text-muted-foreground">No lookups for this query.</p>;
  return (
    <ul className="space-y-2 text-body">
      {lookups.map((l, i) => (
        <li key={i} className="rounded-md border p-2">
          <div className="flex flex-wrap items-center gap-2">
            <Mono>{escapeControl(l.provider)}</Mono>
            <Badge variant={l.verdict === "block" ? "destructive" : "secondary"}>{escapeControl(l.verdict ?? "no verdict")}</Badge>
            {l.score !== null && <span className="text-caption">score {l.score}</span>}
            <span className="text-caption text-muted-foreground">{l.source === "cache" ? "from the edge's cache or verdict set" : "from the provider"}</span>
            {l.ms !== null && <span className="text-caption text-muted-foreground">{l.ms} ms</span>}
            {l.timed_out && <Badge variant="warning">timed out</Badge>}
            {l.retry && <Badge variant="outline">retry queued</Badge>}
          </div>
          {l.reason && (
            <div className="mt-1 text-caption">
              Reason: <SafeText>{l.reason}</SafeText>
            </div>
          )}
          {l.detail !== null && (
            <div className="mt-1 space-y-1 text-caption">
              <div>Detail:</div>
              <JsonBlock value={l.detail} className="max-h-32" />
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

export function WouldBlocks({ items }: { items: WouldBlockView[] }) {
  return (
    <ul className="space-y-2">
      {items.map((w) => (
        <li key={w.bundle} className="space-y-1 text-body">
          <div className="flex flex-wrap items-center gap-2">
            <SafeText mono>{w.bundle}</SafeText>
            <Mono className="text-caption text-muted-foreground">{escapeControl(w.head.slice(0, 16))}</Mono>
            {w.key && (
              <span className="text-caption">
                key <SafeText mono>{w.key}</SafeText>
              </span>
            )}
            {w.stage && <Badge variant="outline">{escapeControl(w.stage)}</Badge>}
            {w.status && w.status !== "complete" && <Badge variant="warning">{escapeControl(w.status)}</Badge>}
          </div>
          {w.matches.length > 0 && <MatchList matches={w.matches} />}
        </li>
      ))}
    </ul>
  );
}

export function Checks({ r }: { r: LogDetail }) {
  const rows: [string, React.ReactNode][] = [
    ["Wire check", r.wire_check ? <Badge variant={r.wire_check === "mismatch" ? "warning" : "outline"}>{escapeControl(r.wire_check)}</Badge> : "not run yet"],
    ["Trial check", r.trial_check ? formatTime(r.trial_check) : "not run (or nothing to check)"],
    ["Cold check", r.cold_check ? <Badge variant={r.cold_check === "missed" ? "warning" : "outline"}>{escapeControl(r.cold_check)}</Badge> : "—"],
  ];
  if (r.cold_unchecked.length) rows.push(["Cold lookups the edge couldn't make", <SafeText mono>{r.cold_unchecked.join(", ")}</SafeText>]);
  return <Facts items={rows} />;
}

/**
 * Where the answer came from. On a cache hit the edge logs the upstream the cached answer came
 * from. A stale fallback can follow a failed upstream attempt during the current request.
 */
export function UpstreamText({ u, receivedAt, ageS }: { u: { group?: string; upstream?: string | null; ms?: number; cached?: boolean; stale?: boolean; cause?: string }; receivedAt?: string | null; ageS?: number | null }) {
  const from = (
    <SafeText mono>{[u.upstream, u.group ? `group ${u.group}` : null].filter(Boolean).join(", ")}</SafeText>
  );
  if (!u.cached)
    return (
      <span>
        {from}
        {u.upstream == null && <span> · Answering upstream unavailable</span>}
        {u.upstream != null && u.ms !== undefined && <span className="text-muted-foreground"> answered in {u.ms} ms</span>}
        {u.cause ? ` (${escapeControl(u.cause)})` : ""}
      </span>
    );
  let cache = "cache";
  if (u.stale !== undefined) cache = u.stale ? "stale cache" : "fresh cache";
  return (
    <span>
      Served from the edge&apos;s {cache}{u.cause ? ` (${escapeControl(u.cause)})` : ""}.{" "}
      {u.upstream ? <>Originally answered by {from}</> : <>Original upstream unavailable{u.group && <> · group <SafeText mono>{u.group}</SafeText></>}</>}
      {receivedAt ? `, received ${formatTime(receivedAt)}` : ""}
      {typeof ageS === "number" ? `, ${ageS} s old` : ""}.
    </span>
  );
}
