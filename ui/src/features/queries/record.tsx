import { DeviceHistory } from "@/features/unifi/history";
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useMutation, useQuery } from "@tanstack/react-query";
import { HistoryIcon, ListChecksIcon, SearchCheckIcon } from "lucide-react";
import { OutcomeNote } from "@/components/patterns/outcome";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ModeBadge, StatusBadge, TONE_SURFACE } from "@/components/patterns/status";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/api/errors";
import { useEdges } from "@/api/queries";
import { DECISION, FW_SERVFAIL, PROTO, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { useZone } from "@/components/patterns/time-range";
import { formatInstant, zoneLabel } from "@/lib/time-range";
import { cn } from "@/lib/utils";
import { Attribution, Checks, DecisionBadge, Lookups, RecordFlags, Reply, UpstreamAnswer, UpstreamText, WouldBlocks, fetchDetail, reasonText, type LogDetail } from "./evidence";
import { SinceThen, WhyProfile } from "./context";
import { DeviceName, useDeviceNames } from "@/features/devices/names";
import { edgePlace } from "@/features/edges/edge-link";
import { isIpAddress } from "@/features/network/addresses";
import { fetchExplain, outcomeText } from "./explain";
import { NameRuleButton } from "./name-rule";
import { asReason, reasonWords, stageText } from "./reason";
import { Waterfall } from "./waterfall";

const DECISION_SURFACE: Record<string, keyof typeof TONE_SURFACE> = { allow: "ok", block: "critical", rewrite: "info", refused: "attention", servfail: "attention" };

/** api.md §5 `fw` (picket-api FwInfo): what the edge's firewall did for the answer. */
export function firewallOf(fw: unknown): { added: number; servfail: string | null; helper: string | null } | null {
  if (fw === null || typeof fw !== "object") return null;
  const f = fw as { added?: unknown; servfail?: unknown; helper?: unknown };
  return { added: typeof f.added === "number" ? f.added : 0, servfail: typeof f.servfail === "string" ? f.servfail : null, helper: typeof f.helper === "string" ? f.helper : null };
}

/** The decision and why, first (DESIGN §6.11): the answer to "what happened to this query?". */
function Verdict({ r }: { r: LogDetail }) {
  const fw = firewallOf(r.fw);
  // An answer the edge's firewall replaced by a failure says so: the answer existed.
  const words = fw?.servfail
    ? { sentence: `There was an answer, but the edge's firewall was not confirmed open for it, so the device got SERVFAIL. ${term(FW_SERVFAIL, fw.servfail).help ?? ""}`.trim() }
    : reasonWords(r.decision, r.reason, r.profile);
  const d = term(DECISION, r.decision);
  return (
    <div data-slot="verdict" data-decision={r.decision} className={cn("space-y-1.5 rounded-lg border p-3", TONE_SURFACE[DECISION_SURFACE[r.decision] ?? "neutral"])}>
      <div className="flex flex-wrap items-center gap-2">
        <DecisionBadge decision={r.decision} />
        <SafeText mono className="text-section font-semibold break-all text-foreground">
          {r.qname}
        </SafeText>
        <span className="text-small text-foreground/80">{escapeControl(r.qtype)}</span>
      </div>
      <p className="text-body text-foreground">{escapeControl(words.sentence)}</p>
      <p className="text-small text-foreground/80">
        {escapeControl(d.help ?? "")} Reply code <Mono>{escapeControl(r.rcode)}</Mono>. <RecordFlags r={r} />
      </p>
    </div>
  );
}

/**
 * What the deciding bundle matched, against that bundle as its feeds stand now. Labelled apart
 * from the record: the record is what happened; this is what the lists say today (#123). A block
 * of the answer matched a name the answer pointed to or an address in it (`reason.value`), not
 * the name asked for: that is what is asked about, or the bundle would say "no rule" under a
 * record it blocked.
 */
function Today({ r }: { r: LogDetail }) {
  const reason = asReason(r.reason);
  const bundle = reason?.bundle;
  const inAnswer = !!reason?.stage && reason.stage !== "query";
  const matched = inAnswer && reason.value ? reason.value.replace(/\.$/, "") : null;
  const name = matched ?? r.qname.replace(/\.$/, "");
  const subject = matched && isIpAddress(matched) ? "this address" : "this name";
  // Rules can ask for the source address, the MAC and the profile the record was answered with.
  const m = useMutation({
    mutationFn: (id: string) => fetchExplain(id, name, r.qtype, undefined, { sourceAddr: r.source_addr, client: r.mac ?? undefined, tags: r.ctag ?? undefined }),
  });
  return (
    <Panel
      title={
        <span className="flex flex-wrap items-center gap-2">
          <ListChecksIcon className="size-4 text-muted-foreground" aria-hidden /> With today&apos;s lists
        </span>
      }
      description={matched ? "Lists change. This asks what the deciding bundle says now about what it matched in the answer; it does not change the record above." : "Lists change. This asks what the deciding bundle says about the name now; it does not change the record above."}
    >
      {!bundle ? (
        <Explain>No bundle decided this query, so there is no bundle to ask again. Checking a name against a whole profile needs core&apos;s query preview, which it does not serve yet.</Explain>
      ) : inAnswer && !matched ? (
        <Explain>The bundle matched {stageText(reason.stage)}, and the record does not hold what that was, so there is nothing to ask the bundle about again. Asking about the name asked for would answer another question.</Explain>
      ) : (
        <div className="space-y-2">
          {matched && (
            <p className="text-small text-muted-foreground">
              Asked about <SafeText mono>{matched}</SafeText>, {stageText(reason.stage)}: that is what the bundle matched, not the name asked for.
            </p>
          )}
          <Button size="sm" variant="outline" disabled={m.isPending} onClick={() => m.mutate(bundle)}>
            {m.isPending ? "Checking…" : m.data ? "Check again" : `Check ${escapeControl(bundle)} now`}
          </Button>
          {m.error && (
            <p role="alert" className="text-small text-critical-foreground">
              Could not check: {errorMessage(m.error)}
            </p>
          )}
          {m.data && (
            <div role="status" className="space-y-1.5">
              <StatusBadge tone={outcomeText(m.data).tone}>Today</StatusBadge>
              <p className="text-body">{escapeControl(outcomeText(m.data, subject).text)}</p>
              {m.data.matches.length > 0 && (
                <ul className="space-y-1 text-small">
                  {m.data.matches.map((x, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-x-2">
                      <Link to="/feeds/$feedId" params={{ feedId: x.feed }} className="underline underline-offset-2">
                        <SafeText>{x.feed}</SafeText>
                      </Link>
                      <SafeText mono>{x.rule}</SafeText>
                      {x.line !== null && x.line !== undefined && <span className="text-muted-foreground">line {x.line}</span>}
                    </li>
                  ))}
                </ul>
              )}
              <Explain>
                This reads the feeds as they stand now. Edges use it once the bundle is built, published and applied; see{" "}
                <Link to="/bundles/$bundleId" params={{ bundleId: bundle }} className="underline underline-offset-2">
                  the bundle&apos;s delivery
                </Link>
                .
              </Explain>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

function timing(us: unknown): string | null {
  if (!us || typeof us !== "object") return null;
  const t = us as { filter?: number; total?: number };
  if (typeof t.total !== "number") return null;
  const f = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(n >= 10_000 ? 0 : 1)} ms` : `${n} µs`);
  return typeof t.filter === "number" ? `${f(t.total)} in the edge, ${f(t.filter)} of it filtering` : `${f(t.total)} in the edge`;
}

/** The final reply and, for a rewrite or firewall refusal, the separate backing answer. */
function AnswerSource({ r }: { readonly r: LogDetail }) {
  // api.md §5 `upstream` (picket-api UpstreamInfo); null for an answer the edge made itself.
  const upstream = r.upstream as { group?: string; upstream?: string | null; ms?: number; cached?: boolean; stale?: boolean; cause?: string } | null | undefined;
  if (upstream) {
    const source = <UpstreamText u={upstream} receivedAt={r.received_at} ageS={r.age_s} />;
    if (firewallOf(r.fw)?.servfail) return <>Local SERVFAIL · Withheld answer · {source}</>;
    if (r.decision === "servfail" && upstream.cached === false && upstream.upstream == null) {
      return <>Local SERVFAIL · Resolution failed{upstream.group && <> in group <SafeText mono>{upstream.group}</SafeText></>}{upstream.cause ? ` (${escapeControl(upstream.cause)})` : ""}</>;
    }
    if (r.decision === "rewrite") return <>Local rewrite · Target answer · {source}</>;
    return source;
  }
  if (r.decision === "allow" && asReason(r.reason)?.kind !== "local" && r.qtype !== "ANY") return <>Source unavailable</>;
  return <>Reply constructed locally</>;
}

/** One query record: the decision and why, what was true at the time, what today's lists say, then the evidence. */
export function RecordView({ id }: { id: string }) {
  const nameOf = useDeviceNames();
  const edges = useEdges();
  const [zone] = useZone();
  const timingWatch = React.useRef<{ id: string; deadline: number; firstUpdate: number } | null>(null);
  const q = useQuery({
    queryKey: ["logs", "item", id],
    queryFn: ({ signal }) => fetchDetail(id, signal),
    refetchInterval: (query) => {
      const { data: record, dataUpdateCount } = query.state;
      const spans = record?.async_waterfall?.spans;
      if (spans?.some(s => s.outcome === "pending")) {
        timingWatch.current = null;
        return 5000;
      }
      const awaitingLinks = record?.decision === "allow" && record.profile != null && spans == null;
      if (record?.trace && (!record.trace.delivery || awaitingLinks || spans?.some(s => s.outcome === "unavailable"))) {
        const now = Date.now();
        if (timingWatch.current?.id !== id) {
          timingWatch.current = { id, deadline: now + 60_000, firstUpdate: dataUpdateCount };
        }
        const { deadline, firstUpdate } = timingWatch.current;
        if (now < deadline && dataUpdateCount - firstUpdate < 5) return 5000;
      } else {
        timingWatch.current = null;
      }
      return false;
    },
  });
  // What a rule added from here did, said under the actions.
  const [note, setNote] = React.useState<{ id: string; text: string; at: number } | null>(null);
  if (q.data === undefined) return q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={6} />;
  const r = q.data;
  const name = r.qname.replace(/\.$/, "");
  const reason = asReason(r.reason);
  const when = new Date(r.ts);
  const took = timing(r.us);
  const fw = firewallOf(r.fw);
  const sameName = { name, match: "exact" as const };
  // What matched when it was not the name asked for: a name the answer pointed to, or an address in it.
  const matchedElsewhere = reason?.stage && reason.stage !== "query" ? { what: stageText(reason.stage), value: reason.value } : null;
  const blocked = r.decision === "block";
  const answered = r.decision === "allow" || r.decision === "rewrite";
  return (
    <div className="space-y-4" data-slot="query-record">
      {q.error && <RefetchError error={q.error} onRetry={() => void q.refetch()} />}
      <Verdict r={r} />
      <Waterfall key={r.id} record={r} />

      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Actions for this name">
        {/* Only what fits the decision: a blocked name can be allowed, an answered one blocked. */}
        {blocked && <NameRuleButton key={`${r.id}:allow`} action="allow" name={name} label="Allow permanently" onDone={(text) => setNote({ id: r.id, text, at: Date.now() })} />}
        {answered && <NameRuleButton key={`${r.id}:block`} action="block" name={name} label="Block this name" onDone={(text) => setNote({ id: r.id, text, at: Date.now() })} />}
        {r.profile && (
          <Button asChild size="sm" variant="ghost">
            <Link to="/check" search={{ name, qtype: r.qtype && r.qtype !== "A" ? r.qtype : undefined, profile: r.profile }}>
              <SearchCheckIcon /> Check against today&apos;s lists
            </Link>
          </Button>
        )}
        <Button asChild size="sm" variant="ghost">
          <Link to="/queries" search={sameName}>
            <HistoryIcon /> Other queries for this name
          </Link>
        </Button>
      </div>
      {note && note.id === r.id && <OutcomeNote outcome={{ state: "done", text: note.text, at: note.at }} onDismiss={() => setNote(null)} />}
      {blocked && matchedElsewhere && (
        <Explain>
          The block matched {matchedElsewhere.what}
          {matchedElsewhere.value ? (
            <>
              {" "}
              (<SafeText mono>{matchedElsewhere.value}</SafeText>)
            </>
          ) : null}
          , not the name asked for. Allowing the name asked for skips the checks of its answer only while the profile&apos;s answer checks are set to skip after an allow; otherwise allow the name that matched.
        </Explain>
      )}
      {blocked && (
        <Explain>
          Allow permanently adds an allow rule to a manual list, and names the profiles it reaches first. A temporary allow is made by the device itself, from the block page or the browser extension, where its profile permits it (the
          profile&apos;s Settings, Temporary allows); the ones in force are on{" "}
          {r.device_id ? (
            <Link to="/client-devices/$id" params={{ id: r.device_id }} className="underline underline-offset-2">
              the device&apos;s page
            </Link>
          ) : (
            "the device's page"
          )}{" "}
          in Client Devices.
        </Explain>
      )}

      <Panel title="At the time" description="What the edge reported when it answered. This does not change when lists or settings change later.">
        <div className="space-y-3">
          <PairBadges label="What decided">
            {reason?.bundle && (
              <PairBadge k="Bundle" to="/bundles/$bundleId" params={{ bundleId: reason.bundle }} mono>
                {reason.bundle}
              </PairBadge>
            )}
            {reason?.provider && (
              <PairBadge k="Lookup provider" to="/lookup-providers/$providerId" params={{ providerId: reason.provider }} mono>
                {reason.provider}
              </PairBadge>
            )}
            {r.profile && (
              <PairBadge k="Profile" to="/profiles/$profileId" params={{ profileId: r.profile }} mono>
                {r.profile}
              </PairBadge>
            )}
            {r.device && (
              <PairBadge k="Device" {...(r.device_id ? { to: "/devices/$id", params: { id: r.device_id } } : { to: "/queries", search: { source: r.source_addr } })}>
                {nameOf(r.device, r.edge)}
              </PairBadge>
            )}
            <PairBadge k="Edge" {...edgePlace(edges.data, r.edge)}>
              {r.edge}
            </PairBadge>
          </PairBadges>
          <Facts
            items={[
              [
                "Time",
                <span>
                  {Number.isNaN(when.getTime()) ? escapeControl(r.ts) : formatInstant(when, zone, { date: true })} <span className="text-muted-foreground">{zoneLabel(zone, when)}</span>
                </span>,
              ],
              ["Name", <SafeText mono>{r.qname}</SafeText>],
              ["Type", escapeControl(r.qtype)],
              ["Decision", <span className="flex flex-wrap items-center gap-1">{label(DECISION, r.decision)} <Mono>{escapeControl(r.rcode)}</Mono></span>],
              ["Technical reason", reasonText(r.reason) ? <SafeText mono>{reasonText(r.reason)}</SafeText> : "—"],
              ["Source address", <SafeText mono>{r.source_addr}</SafeText>],
              ["Device", r.device ? <span><DeviceName mac={r.device} edge={r.edge} />{nameOf(r.device, r.edge) !== r.device && <> <SafeText mono className="text-muted-foreground">{r.device}</SafeText></>}</span> : <span className="text-muted-foreground">Not identified: only the source address is known</span>],
              ["Profile", r.profile ? <SafeText mono>{r.profile}</SafeText> : <span className="text-muted-foreground">None applied</span>],
              ["Edge", <SafeText>{r.edge}</SafeText>],
              [
                "Listener",
                <span>
                  <SafeText mono>{r.listener}</SafeText> ({escapeControl(label(PROTO, r.proto))}){r.do ? ", DO set" : ""}
                </span>,
              ],
              ["Answer source", <AnswerSource key="answer-source" r={r} />],
              ...(fw?.servfail
                ? ([
                    [
                      "Edge firewall",
                      <span>
                        Failed the query: {escapeControl(label(FW_SERVFAIL, fw.servfail).toLowerCase())}
                        {fw.helper ? (
                          <>
                            {" "}
                            (the helper said <SafeText mono>{fw.helper}</SafeText>)
                          </>
                        ) : null}
                      </span>,
                    ],
                  ] as [React.ReactNode, React.ReactNode][])
                : fw && fw.added > 0
                  ? ([["Edge firewall", `Opened for ${fw.added} ${fw.added === 1 ? "address" : "addresses"}`]] as [React.ReactNode, React.ReactNode][])
                  : []),
              ...(took ? ([["Time taken", <span>{took} <span className="text-muted-foreground">(the parts can overlap)</span></span>]] as [React.ReactNode, React.ReactNode][]) : []),
            ]}
          />
        </div>
      </Panel>

      <WhyProfile r={r} />
      {r.device_context && <DeviceHistory context={r.device_context} />}
      <Today key={`today:${r.id}`} r={r} />
      <SinceThen r={r} />

      <Panel title="Rules that matched" description="Every rule of the bundle versions used that matched, as it stood at those runs, with its role.">
        <Attribution a={r.attribution} />
      </Panel>
      <Panel title="Reply the device got">
        <Reply reply={r.response} id={r.id} />
      </Panel>
      {r.answer && (
        <Panel title="Upstream answer" description="The answer the record references, as logged (scrubbed): separate evidence, never rebuilt as the reply.">
          <UpstreamAnswer answer={r.answer} />
        </Panel>
      )}
      <Panel title="Lookups">
        <Lookups lookups={r.lookups} />
      </Panel>
      {r.would_blocks.length > 0 && (
        <Panel
          title={
            <span className="flex flex-wrap items-center gap-2">
              Trial results <ModeBadge mode="observing" />
            </span>
          }
          description="Bundles on trial in the profile that would have blocked this query. They did not change the reply."
        >
          <WouldBlocks items={r.would_blocks} />
        </Panel>
      )}
      <Panel title="Checks" description="Core's own checks of this record after it arrived.">
        <Checks r={r} />
      </Panel>
      {r.versions !== undefined && r.versions !== null && (
        <Panel title="Versions" description="The configuration version and bundle versions the edge had applied when it answered.">
          <JsonBlock value={r.versions} />
        </Panel>
      )}
    </div>
  );
}
