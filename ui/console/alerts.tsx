import { timestamp, relativeTime } from "./time";
import { parseActivationDetails } from "../src/lib/activation-details";
import { escapeControl } from "../src/lib/text";
import { ruleReach, type RuleReach } from "../src/features/bundles/rule";
import { CheckResults } from "./checks";
import { useState } from "react";
import { CloudDownload, Puzzle, Network, Download, ArrowUpRight, Check, ShieldBan, RotateCcw, Layers, Shield, Globe, Files, Search } from "lucide-react";
import { ActionHint, Action, PanelAction, HeldActions, QuickActions, UnavailableAction } from "./actions";
import { capitalise, Pagination, useListPage } from "./table";
import { saveFile } from "./recovery";
import { CheckLists, CurrentLists, manualDnsFeedIssue, RuleReachDetails } from "./query";
import { assignmentAtQuery, matchesUpdate, fmt, type Data } from "./model";
import {
  FeedLink,
  Panels,
  Outcome,
  AlertIcon,
  alertColour,
  DeviceLabel,
  GatewayLabel,
  Section,
  Identity,
  FactList,
  LinkRow,
  Note,
  State,
  ProfileLabel,
  withUniqueKeys,
  type FactRow,
} from "./shared";
import { diagEdgeRouteId, queryTime, type Go } from "./routes";
import { WINDOWS, WINDOW_SECONDS } from "../src/features/diagnostics/search";
import type { DetailProps } from "./inventory";

function overlapExplanation(warning: boolean, hasBundle: boolean, open: boolean) {
  if (warning && !hasBundle) {
    return open
      ? "This feed is unassigned. These entries have no current impact on DNS traffic."
      : "This feed was unassigned when checked. The entries had no impact on DNS traffic.";
  }
  if (warning) return "The reference list flags these entries for review. It does not change the block.";
  return "The allow rule takes precedence in profiles that use both bundles.";
}

function Overlap({ alert, ctx }: Readonly<{ alert: Data["alerts"][number]; ctx: DetailProps }>) {
  const { data, go } = ctx;
  const findings = alert.overlaps ?? [];
  const first = findings[0];
  if (!first) return null;
  const warning = alert.kind === "safety_finding";
  function side(title: string, feedId?: string | null, bundleId?: string | null) {
    const feed = data.feeds.find((f) => f.id === feedId);
    const bundle = data.bundles.find((b) => b.id === bundleId);
    return (
      <Section title={title}>
        {feed && <FeedLink feed={feed} go={go} showType />}
        {bundle && <LinkRow go={go} showType page="bundles" id={bundle.id} label={bundle.name} icon={<Layers />} />}
      </Section>
    );
  }
  return (
    <>
      <Section
        title="Overlapping entries"
        action={
          <small>
            {findings.length > 5 ? "Showing 5 of " : ""}
            {findings.length}
          </small>
        }
      >
        <p>{overlapExplanation(warning, !!first.bundle, alert.state === "open")}</p>
        {withUniqueKeys(findings.slice(0, 5), (f) => `${f.value}\0${f.feed}\0${f.by_feed}`).map(({ item: f, key }) => (
          <LinkRow
            key={key}
            page="queries"
            go={go}
            search={"name:" + f.value}
            label={data.display(f.value)}
            meta="Queries"
            icon={<Globe />}
          />
        ))}
      </Section>
      {side(first.bundle ? "Block rule" : "Unassigned feed", first.feed, first.bundle)}
      {side(warning ? "Also listed in" : "Allowed by", first.by_feed, first.by_bundle)}
    </>
  );
}

type AlertProps = { alert: Data["alerts"][number]; ctx: DetailProps };
type Evidence = ReturnType<DetailProps["demo"]["evidence"]>;
type AlertHistoryEntry = Data["alerts"][number]["history"][number];

type AlertDetailsPayload = {
  edge?: string;
  name?: string;
  names?: { name: string }[];
  qname?: string;
  profile?: string;
  device?: string;
  record?: string;
  network?: string;
  family?: string;
  unprotected_from?: string;
  protected_at?: string;
  detected_at?: string;
  verified_at?: string;
  uninterrupted_protection?: boolean;
  rule?: string;
  reason?: string;
  steps?: string | string[];
  feeds?: { feed: string; category?: string }[];
  add_to_manual_block?: { feed: string; line: string };
  status?: string;
  run?: number;
  pending_update?: { changes: NonNullable<Data["feeds"][number]["status"]["pending_update"]>["changes"] };
  skipped?: string[];
  unrecorded_answers?: number;
  observed?: number;
  window_s?: number;
  over?: string;
  count?: number;
  limit?: number;
  provider?: string;
  paused_until?: string | null;
  paused_on_core?: boolean;
  paused_on_edges?: string[];
  breaker_open_on_core?: boolean;
  breaker_open_on_edges?: string[];
};

export function AlertInspector(props: Readonly<AlertProps>) {
  const { alert, ctx } = props;
  const evidence = ctx.demo.evidence(alert.id);
  const hasEvidence = !!(evidence.items.length || evidence.answers.length || evidence.examples.length);
  return (
    <Panels
      tab={ctx.tab}
      setTab={ctx.setTab}
      items={[
        { label: "Overview", content: <AlertOverview {...props} /> },
        {
          label: hasEvidence ? "Recorded evidence" : "History",
          content: (
            <>
              {hasEvidence && <RecordedEvidence {...props} evidence={evidence} />}
              <AlertHistory {...props} evidence={evidence} />
            </>
          ),
        },
      ]}
    />
  );
}

/** The shortest range of the logs that goes back to a time. */
function logWindow(at: string) {
  const age = (Date.now() - Date.parse(at)) / 1000;
  return { window: WINDOWS.find((w) => w === "all" || WINDOW_SECONDS[w] > age) ?? "all" };
}

/** Where the log lines about an alert are: its gateway's own log, or Core's searched for what it is about. */
function alertLog(edge: Data["edges"][number] | undefined, alert: Data["alerts"][number], go: Go) {
  // Core writes the line for late confirmations.
  const late = alert.kind === "edge_fw_ack_late";
  const own = edge?.online && !late;
  const search = own ? "" : edge?.id || alert.feed_provider || alert.feed || "";
  const filters = { ...logWindow(alert.first_seen), ...(late ? { component: "gateways" } : {}) };
  return go.link("diagnostics", own ? diagEdgeRouteId(edge.id) : "core", search, undefined, undefined, filters);
}

function isRedirectRepairKind(kind: string) {
  return kind === "dns_redirect_repaired" || kind === "dns_redirect_exposure";
}

function raisedEventLabel(alert: Data["alerts"][number], entry: AlertHistoryEntry, isEarliest: boolean) {
  if (isRedirectRepairKind(alert.kind)) return "Redirect missing";
  if (alert.kind === "category_blocked") return "Blocked query";
  if (alert.kind === "category_answered") return "Feed match";
  if (alert.kind === "edge_fw_ack_late") {
    const observed = (entry.detail as { observed?: number } | null)?.observed;
    if (observed) return `${observed} late confirmations in 5 min`;
  }
  return isEarliest && entry.change === "raised" ? "Alert opened" : "Detected again";
}

function historyEventLabel(alert: Data["alerts"][number], entry: AlertHistoryEntry, isEarliest: boolean) {
  if (entry.change === "repair_verified") return "Repair verified";
  if (entry.change === "raised" || entry.change === "repeated") return raisedEventLabel(alert, entry, isEarliest);
  if (entry.change === "resolved") {
    if (alert.kind === "edge_fw_ack_late" && !alert.resolved_by_hand) return "Recovered";
    if (isRedirectRepairKind(alert.kind) && alert.type === "operational") return "Repair verified";
    return "Resolved";
  }
  return "Reopened";
}

function AlertHistory({ alert, ctx, evidence }: Readonly<AlertProps & { evidence: Evidence }>) {
  const edge = ctx.data.edges.find((e) => e.id === alert.edge);
  const events = alert.history.toReversed();
  const dropped = (alert as { history_dropped?: number }).history_dropped ?? 0;
  if (
    isRedirectRepairKind(alert.kind) &&
    !(alert.kind === "dns_redirect_repaired" && events.some((e) => e.change === "resolved"))
  ) {
    const details = alert.details as { protected_at?: string; verified_at?: string } | null;
    const restored = details?.protected_at ?? details?.verified_at;
    if (restored) events.splice(-1, 0, { at: restored, change: "repair_verified" });
  }
  const { items, start, pager } = useListPage(events, "events", 6);
  const logs = alertLog(edge, alert, ctx.go);
  return (
    <Section title="History" action={<a className="text-link" {...logs}>View logs <ArrowUpRight size={14} /></a>}>
      <FactList rows={[
        { label: "First seen", value: relativeTime(alert.first_seen) },
        { label: alert.kind === "edge_fw_ack_late" ? "Detections" : "Occurrences", value: alert.count },
        { label: "Type", value: alert.type === "security" ? "Security" : "Operational" },
      ]} />
      {dropped > 0 && (
        <p>{fmt(dropped)} earlier history {dropped === 1 ? "entry was" : "entries were"} omitted between the first occurrence and the latest entries.</p>
      )}
      <div className="check-history">
        <ol>
          {items.map((entry, i) => {
            const recordId = (entry.detail as { record?: string } | null)?.record;
            const inEvidence = recordId ? evidence.items.find((q) => q.id === recordId) : undefined;
            const query = inEvidence ? ctx.data.queries.find((q) => q.id === inEvidence.id) : undefined;
            const event = historyEventLabel(alert, entry, start + i === events.length - 1);
            // One change of a feed finds several earlier queries at once. Only their times tell them apart.
            const label = query && alert.kind === "category_answered" ? event + " · " + queryTime(query.ts) : event;
            return (
              <li key={start + i} className="row">
                {query ? <a className="text-link" {...ctx.go.link("queries", query.id)}>
                  {label} <ArrowUpRight size={14} />
                </a> : label}
                {relativeTime(entry.at)}
              </li>
            );
          })}
        </ol>
        {pager}
      </div>
    </Section>
  );
}

function RecordedEvidence({ alert, ctx, evidence }: AlertProps & { evidence: Evidence }) {
  const [checking, setChecking] = useState(false);
  const { items, answers, examples } = evidence;
  // The copy is in the address, so Back from its query returns to it.
  const index = Math.max(0, items.findIndex((q) => q.id === ctx.copy));
  const record = items[index];
  const profile = ctx.data.profiles.find((p) => p.id === record?.profile);
  const live = record && ctx.data.queries.some((q) => q.id === record.id);
  const match = record?.match;
  function download() {
    saveFile("picket-alert-" + alert.id + ".json", JSON.stringify({ exported_at: new Date().toISOString(), alert: { ...alert, name: alert.title }, evidence }, null, 2), "application/json");
  }
  const keyedExamples = withUniqueKeys(
    examples,
    (example) => `${example.at}\0${example.kind}\0${(example.record as { qname?: string }).qname ?? ""}`,
  );
  return (
    <>
      <Section title="Recorded evidence">
        {evidence.total > 0 && evidence.total < alert.count && (
          <p>{fmt(alert.count)} occurrences · {fmt(evidence.total)} {evidence.total === 1 ? "copy" : "copies"} available</p>
        )}
        {record && (
          <>
            {items.length > 1 && (
              <Pagination count={items.length} total={items.length} start={index} pageSize={1}
                setPage={(i) => {
                  const next = items[i];
                  if (next) ctx.selectCopy?.(next.id);
                  setChecking(false);
                }} noun="copies" />
            )}
            <div className="evidence-record">
              <div>
                <h3>{ctx.data.display(record.qname)}</h3>
                <small>{timestamp(record.ts)} · {record.qtype}</small>
              </div>
              <Outcome l={record} />
            </div>
            <FactList rows={[
              { label: "Client", value: record.clientName ?? record.source_addr },
              ...(record.clientName ? [{ label: "Source IP", value: record.source_addr }] : []),
              { label: "Profile", value: record.profileName ?? record.profile },
              { label: "Assignment", value: assignmentAtQuery(record) },
              { label: "Response", value: record.rcode },
              { label: "Answer", value: record.answers.map(ctx.data.display).join(", ") || "—" },
              ...(match ? [
                { label: "Block bundle", value: match.bundleName },
                { label: "Matching feed", value: match.feedName },
              ] : []),
            ]} />
            {match && <code className="rule">{escapeControl(match.rule)}</code>}
            {!live && <p>The original query is no longer in the log.</p>}
          </>
        )}
        <p>Evidence stays with this alert when the query log expires.</p>
      </Section>
      {answers.map((answer) => (
        <Section key={answer.answer_id} title={answer.source === "validator" ? "DNSSEC validator" : "Recorded answer"}>
          {withUniqueKeys(answer.records, (line) => line).map(({ item: line, key }) => (
            <code className="rule" key={key}>{ctx.data.display(line)}</code>
          ))}
        </Section>
      ))}
      {keyedExamples.map(({ item: example, key }) => (
        <Section key={key} title="Answer mismatch">
          <small>{relativeTime(example.at)}</small>
          <FactList rows={[
            { label: "Query", value: ctx.data.display((example.record as { qname?: string }).qname ?? "") },
            { label: "Mismatch", value: example.kind },
          ]} />
        </Section>
      ))}
      <QuickActions>
        {live && (
          <ActionHint hint="Open the original request in Queries.">
            <a className="action secondary" {...ctx.go.link("queries", record.id)}><Globe /> View query</a>
          </ActionHint>
        )}
        {profile && <CheckLists checking={checking} toggle={() => setChecking(!checking)} />}
        <ActionHint hint="Download the alert and all retained evidence as a JSON file. Captured DNS replies are included as Base64.">
          <button type="button" className="action secondary" onClick={download}><Download /> Export evidence</button>
        </ActionHint>
      </QuickActions>
      {record && profile && checking && <CurrentLists ctx={ctx} profile={profile} log={record} />}
    </>
  );
}

function alertGuidanceText(a: Data["alerts"][number], d: AlertDetailsPayload): string | undefined {
  switch (a.kind) {
    case "guard_missing":
      return "Install Picket Guard on this gateway. Check that its self-test passes and the status changes to Enforcing. Resolving this alert alone leaves the gateway unprotected by Guard.";
    case "edge_offline":
      return "Check power and connectivity at the site, then check when the edge last reported. Resolving this alert won’t reconnect the edge. The demo raises it again after eight seconds if still offline.";
    case "category_blocked":
      return d.feeds?.some((f) => f.category === "security")
        ? "A security feed blocked this DNS request. Review the recorded reply and check the device for repeated attempts."
        : "The request was blocked. Check the query and the matching feed before deciding whether the device needs attention.";
    case "category_answered":
      return d.unrecorded_answers
        ? "No full query was retained. Review the provider’s suggested rule before applying it."
        : "Check the device and its DNS profile. The feed now lists the requested domain.";
    case "dnssec_bogus":
      return "Check the domain’s signatures and compare recent queries for validation failures.";
    case "wire_mismatch":
      return "Compare the edge release and the logged answer. Check for further mismatches before resolving.";
    case "feed_added":
      return !d.skipped
        ? "Review the new files together. Add the ones you want to a bundle or ignore them."
        : "The feed limit prevented this check from creating some feeds. You can still select these files. Review capacity under Settings → Feed limits.";
    default:
      return undefined;
  }
}

const ALERT_CHANGE_MESSAGES = {
  delete: "Alert deleted",
  resolve: "Alert resolved",
  reopen: "Alert reopened",
} as const;

function alertStateLabel(open: boolean, resolvedByHand: boolean) {
  if (open) return "Open";
  return resolvedByHand ? "Resolved" : "Cleared automatically";
}

function firewallDelayMessage(open: boolean, resolvedByHand: boolean) {
  if (open) return "Check firewall helper load and the gateway’s acknowledgement timeout.";
  return resolvedByHand ? "Resolved manually." : "The gateway reported five minutes without a late confirmation.";
}

function crosscheckMessage(open: boolean, status?: string) {
  if (open) return "Choose a separate provider for independent checks or finish changing device DNS. Checks resume automatically.";
  if (status === "disabled") return "Independent checks were turned off.";
  return "The providers are separate again. Independent checks resumed automatically.";
}

function senderNames(data: Data, onCore?: boolean, edgeIds?: string[]) {
  const names: string[] = [];
  if (onCore) names.push("Core");
  for (const id of edgeIds ?? []) {
    names.push(escapeControl(data.edges.find((e) => e.id === id)?.name ?? id));
  }
  return names.join(", ");
}

function LookupAlertSection({ d, data }: Readonly<{ d: AlertDetailsPayload; data: Data }>) {
  const pausedSenders = senderNames(data, d.paused_on_core, d.paused_on_edges);
  const breakerSenders = senderNames(data, d.breaker_open_on_core, d.breaker_open_on_edges);
  const rows: FactRow[] = [
    ...(pausedSenders ? [{ label: "Paused senders", value: pausedSenders }] : []),
    ...(breakerSenders ? [{ label: "Breaker open", value: breakerSenders }] : []),
  ];
  return (
    <Section title="Lookup provider unavailable">
      <p>Lookups are paused or their circuit breaker is open. Cached verdicts remain available.</p>
      {rows.length > 0 && <FactList rows={rows} />}
      {d.paused_until && <p>Scheduled retry · {timestamp(d.paused_until)}</p>}
    </Section>
  );
}

function AlertResolutionButton({
  open,
  resolvedByHand,
  onChange,
}: Readonly<{
  open: boolean;
  resolvedByHand: boolean;
  onChange: (action: "resolve" | "reopen") => void;
}>) {
  if (open) {
    return (
      <ActionHint hint="Mark this alert as resolved. It can return if the problem continues.">
        <button className="action secondary" onClick={() => onChange("resolve")}>
          <Check /> Resolve
        </button>
      </ActionHint>
    );
  }
  if (resolvedByHand) {
    return (
      <ActionHint hint="Move this alert back to the open list for further investigation.">
        <button className="action secondary" onClick={() => onChange("reopen")}>
          <RotateCcw /> Reopen
        </button>
      </ActionHint>
    );
  }
  return (
    <UnavailableAction reason="Only alerts resolved by hand can be reopened.">
      <RotateCcw /> Reopen
    </UnavailableAction>
  );
}

function activationFactRows(details: unknown): { reason?: string; rows: FactRow[] } {
  const activation = parseActivationDetails(details);
  const rows: FactRow[] = [];
  if (activation.stage) rows.push({ label: "Stage", value: escapeControl(activation.stage) });
  if (activation.part) rows.push({ label: "Part", value: escapeControl(activation.part) });
  if (activation.target?.bundle) rows.push({ label: "Bundle", value: escapeControl(activation.target.bundle) });
  if (activation.target?.verdict_set) {
    rows.push({ label: "Lookup provider", value: escapeControl(activation.target.verdict_set) });
  }
  if (activation.target?.config) {
    rows.push({ label: "Config", value: escapeControl(activation.target.config.slice(0, 16)) });
  }
  if (activation.target?.head) {
    rows.push({ label: "Version", value: escapeControl(activation.target.head.slice(0, 16)) });
  }
  return { reason: activation.reason, rows };
}

function edgeLogAction(edge: Data["edges"][number] | undefined, since: string, go: DetailProps["go"]) {
  if (!edge) return undefined;
  const source = edge.online ? diagEdgeRouteId(edge.id) : "core";
  const search = edge.online ? "" : edge.id;
  return (
    <a className="text-link" {...go.link("diagnostics", source, search, undefined, undefined, logWindow(since))}>
      View logs <ArrowUpRight size={14} />
    </a>
  );
}

function EdgeActivationFailedSection({
  details,
  open,
  edge,
  since,
  go,
}: Readonly<{
  details: unknown;
  since: string;
  open: boolean;
  edge?: Data["edges"][number];
  go: DetailProps["go"];
}>) {
  const { reason, rows } = activationFactRows(details);
  const summary = open
    ? "Check the gateway logs for the failed change."
    : "The gateway later confirmed the settings were active.";
  return (
    <Section title="Application failure" action={edgeLogAction(edge, since, go)}>
      {reason && <p>{escapeControl(reason)}</p>}
      {rows.length > 0 && <FactList rows={rows} />}
      <p>{summary}</p>
    </Section>
  );
}

function DnsRedirectActionSection({
  a,
  d,
  open,
}: Readonly<{
  a: Data["alerts"][number];
  d: AlertDetailsPayload;
  open: boolean;
}>) {
  const familyLabel = d.family === "ipv6" ? "IPv6" : "IPv4";
  const from = d.unprotected_from ?? d.detected_at;
  const until = d.protected_at ?? d.verified_at;
  const deltaMs = from && until ? Date.parse(until) - Date.parse(from) : Number.NaN;
  const durationS = Number.isFinite(deltaMs) && deltaMs >= 0 ? Math.round(deltaMs / 1000) : null;
  const exposure =
    a.kind === "dns_redirect_exposure" ||
    a.type === "security" ||
    d.uninterrupted_protection === false ||
    Boolean(d.unprotected_from);
  const rows: FactRow[] = [
    { label: "Family", value: familyLabel },
    ...(from ? [{ label: exposure ? "Protection lost" : "Detection time", value: timestamp(from) }] : []),
    ...(until ? [{ label: exposure ? "Protection restored" : "Verification time", value: timestamp(until) }] : []),
  ];
  const exposureSummary =
    durationS === null
      ? `Picket restored the ${familyLabel} DNS redirect without confirmed uninterrupted gateway firewall protection.`
      : `Picket restored the ${familyLabel} DNS redirect after ${durationS} seconds without verified uninterrupted gateway firewall protection.`;
  return (
    <Section title="Action taken">
      {d.rule && <code className="rule">{escapeControl(d.rule)}</code>}
      {exposure ? (
        <>
          <p>{exposureSummary}</p>
          <p>DNS requests could have reached the gateway unfiltered. Traffic during this interval is unknown.</p>
          <FactList rows={rows} />
          {open && <p>Review UniFi traffic logs for this interval before resolving the alert.</p>}
        </>
      ) : (
        <>
          <p>Picket recreated the missing UniFi rule and verified the redirect. The firewall blocked direct DNS requests throughout the repair.</p>
          <FactList rows={rows} />
        </>
      )}
    </Section>
  );
}

function AlertStepsSection({ steps }: Readonly<{ steps?: string | string[] }>) {
  let list: string[];
  if (Array.isArray(steps)) {
    list = steps.filter((s) => s.trim().length > 0);
  } else if (typeof steps === "string" && steps.trim().length > 0) {
    list = [steps];
  } else {
    list = [];
  }
  if (list.length === 0) return null;
  return (
    <Section title="Recorded steps">
      <ol>
        {withUniqueKeys(list, (step) => step).map(({ item: step, key }) => (
          <li key={key}>{escapeControl(step)}</li>
        ))}
      </ol>
    </Section>
  );
}

function AlertSpecificSections({
  a,
  d,
  ctx,
  edge,
}: Readonly<{
  a: Data["alerts"][number];
  d: AlertDetailsPayload;
  ctx: DetailProps;
  edge?: Data["edges"][number];
}>) {
  const { data, go } = ctx;
  const open = a.state === "open";
  switch (a.kind) {
    case "temporary_allow_refused":
      return (
        <Section title="Temporary allow refused">
          <p>{data.display(d.name ?? "")} · {escapeControl(d.reason ?? "")}</p>
          <p>Check the device’s current network before requesting access again.</p>
        </Section>
      );
    case "edge_fw_ack_late":
      return (
        <Section title="Firewall delay" action={edge && (
          <a className="text-link" {...alertLog(edge, a, go)}>View logs <ArrowUpRight size={14} /></a>
        )}>
          <p>{d.observed} late confirmations in {(d.window_s ?? 300) / 60} minutes. DNS replied before the firewall confirmed access. Some devices may have had to retry.</p>
          <p>{firewallDelayMessage(open, a.resolved_by_hand)}</p>
        </Section>
      );
    case "crosscheck_paused":
      return (
        <Section title="Provider conflict" action={
          <a className="text-link" {...go.link("settings", "crosscheck")}>Settings <ArrowUpRight /></a>
        }>
          <p>{escapeControl(d.reason ?? "")}. Device DNS continued to work.</p>
          <p>{crosscheckMessage(open, d.status)}</p>
        </Section>
      );
    case "lookup_provider_down":
      return <LookupAlertSection d={d} data={data} />;
    case "safety_check_incomplete":
      return (
        <Section title="Check skipped">
          <p>The reference bundle holds {fmt(d.count ?? 0)} {d.over === "ip_rules" ? "IP rules" : "patterns"}. The limit is {fmt(d.limit ?? 0)}. No results were recorded for this comparison. DNS filtering continues.</p>
          {open && <p>Reduce the size of the reference bundle before the next check.</p>}
        </Section>
      );
    case "network_cleanup_failed":
      return (
        <Section title="Network cleanup">
          <p>{escapeControl(d.reason ?? "")}</p>
          {open && <p>Check the gateway’s UniFi write permissions. Picket will retry automatically.</p>}
        </Section>
      );
    case "edge_activation_failed":
      return <EdgeActivationFailedSection details={a.details} since={a.first_seen} open={open} edge={edge} go={go} />;
    case "dns_redirect_repaired":
    case "dns_redirect_exposure":
      return <DnsRedirectActionSection a={a} d={d} open={open} />;
    default:
      return null;
  }
}

function AlertCheckSection({
  a,
  open,
  rejected,
}: Readonly<{
  a: Data["alerts"][number];
  open: boolean;
  rejected?: NonNullable<Data["feeds"][number]["status"]["latest_run"]>;
}>) {
  const parseFacts: FactRow[] = rejected?.parse ? [
    { label: "Feed update", value: `#${rejected.id}` },
    { label: "Unreadable lines", value: fmt(rejected.parse.errors ?? 0) + " of " + fmt(rejected.parse.rule_lines ?? 0) },
  ] : [];
  const advice = rejected
    ? "Check the file format and correct the source before retrying."
    : "Open the provider and select Check now. A successful check clears this alert.";
  return (
    <CheckResults
      title={rejected ? "Feed check" : "Provider check"}
      rows={a.checks ?? []}
      failure={rejected ? "Rejected" : "Failed"}
      facts={[{ label: "Checked", value: relativeTime(a.last_seen) }, ...parseFacts]}
      details={<>
        {rejected?.parse?.error_samples?.map((line) => (
          <div className="rejected-line" key={line.line_no}>
            <small>Line {line.line_no} · {escapeControl(line.reason)}</small>
            <code className="rule">{escapeControl(line.text)}</code>
          </div>
        ))}
        {open && <p className="check-advice">{advice}</p>}
      </>}
    />
  );
}

function HeldUpdateSection({
  d,
  held,
}: Readonly<{
  d: AlertDetailsPayload;
  held?: NonNullable<Data["feeds"][number]["status"]["pending_update"]>;
}>) {
  const changes = d.pending_update?.changes ?? held?.changes ?? [];
  return (
    <Section title={held ? "Review held update" : "Update at time of alert"} action={d.run && <small>Feed update #{d.run}</small>}>
      {changes.map((c) => (
        <div key={c.rule_type}>
          <div className="figures">
            <div>
              <small>{c.rule_type.toUpperCase()} rules added</small>
              <strong className="green">+{fmt(c.added)}</strong>
            </div>
            <div>
              <small>Removed</small>
              <strong className="red">−{fmt(c.removed)}</strong>
            </div>
          </div>
          <FactList rows={[
            { label: "Total changes", value: fmt(c.added + c.removed) },
            { label: "Change limit", value: fmt(c.limit) },
            { label: "Previous total", value: fmt(c.previous) },
            { label: "Proposed total", value: fmt(c.previous + c.added - c.removed) },
          ]} />
        </div>
      ))}
      {held && <p>The previous list is still active. Resolving the alert alone leaves the update on hold.</p>}
    </Section>
  );
}

function AlertCheckOrGuidance({
  a,
  d,
  held,
  rejected,
  saved,
}: Readonly<{
  a: Data["alerts"][number];
  d: AlertDetailsPayload;
  held?: NonNullable<Data["feeds"][number]["status"]["pending_update"]>;
  rejected?: NonNullable<Data["feeds"][number]["status"]["latest_run"]>;
  saved?: boolean;
}>) {
  const open = a.state === "open";
  if (a.checks) return <AlertCheckSection a={a} open={open} rejected={rejected} />;
  if (a.kind === "feed_held" && d.status === "held") return <HeldUpdateSection d={d} held={held} />;
  const advice = open ? alertGuidanceText(a, d) : undefined;
  if (!advice) return null;
  return (
    <Section title="Recommended action">
      <p>{advice}</p>
      {a.kind === "feed_added" &&
        d.skipped?.map((path) => (
          <code key={path} className="rule">
            {escapeControl(path)}
          </code>
        ))}
      {saved && <p className="green">Rule added to manual block feed</p>}
    </Section>
  );
}

function collectRelatedLinkTitles(params: {
  a: Data["alerts"][number];
  lookup?: Data["lookups"][number];
  failedProvider?: Data["providers"][number];
  network?: Data["networks"][number];
  device?: Data["clients"][number];
  profile?: Data["profiles"][number];
  recorded?: Data["queries"][number];
  relatedFeeds: Data["feeds"];
  plugin?: string;
  waiting: readonly { id: string }[];
  waitingPage: "lookups" | "providers";
}) {
  const { a, lookup, failedProvider, network, device, profile, recorded, relatedFeeds, plugin, waiting, waitingPage } = params;
  const titles: string[] = [];
  if (plugin) titles.push("Plugin");
  titles.push(...waiting.map(() => (waitingPage === "lookups" ? "Related lookup provider" : "Related feed provider")));
  if (lookup) titles.push("Related lookup provider");
  if (failedProvider) titles.push("Related feed provider");
  if (a.edge) titles.push("Affected device");
  if (network) titles.push("Affected network");
  if (device) titles.push("Affected device");
  if (a.feed) titles.push("Related feed");
  if (a.bundle) titles.push("Related bundle");
  if (profile) titles.push("Related profile");
  if (recorded) titles.push("Related query");
  titles.push(...relatedFeeds.map(() => "Related feed"));
  return titles;
}

/** The plugin that an alert is about, and the providers that wait for it. */
function pluginAlert({ kind, details }: Data["alerts"][number]) {
  if (kind !== "plugin_missing" && kind !== "built_in_module") return { plugin: undefined, waiting: [] };
  const { module, runs, providers = [] } = details as { module: string; runs?: string; providers?: { id: string; name: string }[] };
  // The built-in module has taken over: there is no plugin any more.
  if (runs === "built_in") return { plugin: undefined, waiting: [] };
  return { plugin: module, waiting: providers };
}

function AlertRelatedSection({
  a,
  ctx,
  edge,
  network,
  feed,
  bundle,
  device,
  profile,
  failedProvider,
  lookup,
  relatedFeeds,
  recorded,
  query,
}: Readonly<{
  a: Data["alerts"][number];
  ctx: DetailProps;
  edge?: Data["edges"][number];
  network?: Data["networks"][number];
  feed?: Data["feeds"][number];
  bundle?: Data["bundles"][number];
  device?: Data["clients"][number];
  profile?: Data["profiles"][number];
  failedProvider?: Data["providers"][number];
  lookup?: Data["lookups"][number];
  relatedFeeds: Data["feeds"];
  recorded?: Data["queries"][number];
  query?: string;
}>) {
  const { data, go } = ctx;
  if (a.overlaps) return <Overlap alert={a} ctx={ctx} />;
  const { plugin, waiting } = pluginAlert(a);
  const waitingPage = data.plugins.find((p) => p.module === plugin)?.kind === "lookup" ? "lookups" : "providers";
  const linkTitles = collectRelatedLinkTitles({ a, lookup, failedProvider, network, device, profile, recorded, relatedFeeds, plugin, waiting, waitingPage });
  if (!linkTitles.length) return null;
  const related = { go, showType: linkTitles.length > 1 };
  const disabledProviders = new Set(data.providers.filter((p) => p.values.enabled === "No").map((p) => p.id));
  return (
    <Section title={linkTitles.length === 1 ? linkTitles[0] : "Related items"}>
      {plugin && <LinkRow {...related} page="plugins" id={plugin} label={escapeControl(data.plugins.find((p) => p.module === plugin)?.name ?? plugin)} icon={<Puzzle />} />}
      {waiting.map((p) => (
        <LinkRow key={p.id} {...related} page={waitingPage} id={p.id} label={escapeControl(p.name)} disabled={disabledProviders.has(p.id)} icon={waitingPage === "lookups" ? <Globe /> : <CloudDownload />} />
      ))}
      {lookup && <LinkRow {...related} page="lookups" id={lookup.id} label={lookup.name} icon={<Globe />} />}
      {failedProvider && (
        <LinkRow {...related} page="providers" id={failedProvider.id} label={failedProvider.name} disabled={disabledProviders.has(failedProvider.id)} icon={<CloudDownload />} />
      )}
      {feed && <FeedLink feed={feed} {...related} />}
      {bundle && <LinkRow {...related} page="bundles" id={bundle.id} label={bundle.name} icon={<Layers />} />}
      {edge && <LinkRow {...related} page="unifi" id={edge.gatewayId} label={<GatewayLabel data={data} edge={edge.id} />} />}
      {network && <LinkRow {...related} page="networks" id={network.id} label={network.name} meta="Network" disabled={network.enabled === false} icon={<Network />} />}
      {device && <LinkRow {...related} page="clients" id={device.id} label={<DeviceLabel device={device} />} />}
      {profile && (
        <LinkRow
          {...related}
          page="profiles"
          id={profile.id}
          label={<ProfileLabel data={data} id={profile.id} />}
          icon={<Shield />}
        />
      )}
      {relatedFeeds.map((f) => (
        <FeedLink key={f.id} feed={f} {...related} />
      ))}
      {recorded && query && <LinkRow {...related} page="queries" id={recorded.id} label={data.display(query)} icon={<Globe />} />}
      {a.edge && !edge && <p>Gateway removed</p>}
      {a.feed && !feed && <p>Feed removed</p>}
      {a.bundle && !bundle && <p>Bundle removed</p>}
    </Section>
  );
}

type ManualBlockSuggestionState =
  | { eligible: true; target: Data["feeds"][number]; reach: RuleReach; saved: boolean }
  | { eligible: false; target?: Data["feeds"][number]; saved: boolean; reason: string };

export function checkManualBlockSuggestion(
  data: Pick<Data, "feeds" | "dnsBundles" | "profiles" | "rules">,
  suggestion: { feed: string; line: string },
): ManualBlockSuggestionState {
  const target = data.feeds.find((f) => f.id === suggestion.feed);
  const saved = data.rules.some((r) => r.feed === suggestion.feed && r.text === suggestion.line);
  if (!target) return { eligible: false, saved, reason: "The suggested manual block feed is no longer available." };
  const issue = manualDnsFeedIssue(target);
  if (issue) return { eligible: false, target, saved, reason: issue };
  const reach = ruleReach("block", target.id, data.dnsBundles, data.profiles);
  if (!reach.bundles.length) {
    return { eligible: false, target, saved, reason: `${target.name} isn’t active for DNS blocking in any block bundle.` };
  }
  if (!reach.profiles.length) {
    return { eligible: false, target, saved, reason: `${target.name} doesn’t currently cover any profile for DNS blocking.` };
  }
  return { eligible: true, target, reach, saved };
}

function ManualBlockSuggestionAction({
  suggestion,
  ctx,
}: Readonly<{
  suggestion: { feed: string; line: string };
  ctx: DetailProps;
}>) {
  const { data, demo, changed } = ctx;
  const [panelOpen, setPanelOpen] = useState(false);
  const status = checkManualBlockSuggestion(data, suggestion);
  if (status.saved && !panelOpen) return null;
  if (!status.eligible && !panelOpen) {
    return (
      <UnavailableAction reason={status.reason}>
        <ShieldBan />
        Add to manual block feed
      </UnavailableAction>
    );
  }
  return (
    <PanelAction
      label="Add to manual block feed"
      hint="Review a rule to block the domain and its subdomains and see which profiles it affects."
      icon={<ShieldBan />}
      title="New block rule"
      submit="Add rule"
      submitDisabled={!status.eligible || status.saved}
      onOpenChange={setPanelOpen}
      apply={() => {
        const latest = checkManualBlockSuggestion(demo.read(), suggestion);
        if (!latest.eligible) throw new Error(latest.reason);
        if (latest.saved) throw new Error(`This rule is already in ${latest.target.name}.`);
        const warnings = demo.addRule(suggestion.feed, suggestion.line);
        changed(["Rule added to manual block feed", ...warnings].join(". "), warnings.length > 0);
      }}
    >
      <code className="rule">{escapeControl(suggestion.line)}</code>
      {!status.eligible && (
        <Note severity="warning" title="Destination unavailable">
          {status.reason}
        </Note>
      )}
      {status.eligible && status.saved && <p>This rule is already in {status.target.name}.</p>}
      {status.eligible && !status.saved && (
        <>
          <FactList
            rows={[
              { label: "Save to", value: status.target.name },
            ]}
          />
          <RuleReachDetails data={data} action="block" block reach={status.reach} uncovered={[]} />
          <p>
            The rule covers the domain and its subdomains. Resolve the alert separately after review.
          </p>
        </>
      )}
    </PanelAction>
  );
}

function resolveAlertContext(a: Data["alerts"][number], d: AlertDetailsPayload, data: Data) {
  const open = a.state === "open";
  const repaired = isRedirectRepairKind(a.kind);
  const feed = data.feeds.find((f) => f.id === a.feed);
  const suggestion = d.add_to_manual_block;
  const domain = d.name || d.names?.[0]?.name || d.qname;
  const query = domain && !d.unrecorded_answers ? domain : undefined;
  const alertEdge = d.edge ?? a.edge;
  return {
    open,
    network: repaired ? data.networks.find((n) => n.edge === a.edge && n.id === d.network) : undefined,
    edge: data.edges.find((e) => e.id === alertEdge),
    feed,
    bundle: data.bundles.find((b) => b.id === a.bundle),
    device: alertEdge
      ? data.clients.find((c) => c.edge === alertEdge && c.mac === d.device)
      : data.clients.find((c) => c.mac === d.device),
    profile: data.profiles.find((p) => p.id === d.profile),
    suggestion,
    saved: !!suggestion && data.rules.some((r) => r.feed === suggestion.feed && r.text === suggestion.line),
    held: feed?.status.pending_update?.status === "held" && matchesUpdate(a, feed, feed.status.pending_update.run) ? feed.status.pending_update : undefined,
    rejected: feed && d.status === "rejected" && matchesUpdate(a, feed, feed.status.latest_run?.id) ? (feed.status.latest_run ?? undefined) : undefined,
    relatedFeeds: data.feeds.filter((f) => f.id !== feed?.id && (d.feeds?.some((m) => m.feed === f.id) || f.id === suggestion?.feed)),
    query,
    recorded: query && d.record ? data.queries.find((q) => q.id === d.record) : undefined,
    provider: open && a.kind === "feed_added" ? data.providers.find((p) => p.id === a.feed_provider) : undefined,
    failedProvider: a.kind === "feed_provider_down" ? data.providers.find((p) => p.id === a.feed_provider) : undefined,
    lookup: data.lookups.find((p) => p.id === d.provider),
  };
}

function AlertOverview({ alert: a, ctx }: Readonly<AlertProps>) {
  const { data, demo, changed, go } = ctx;
  const d = (a.details ?? {}) as AlertDetailsPayload;
  const crosscheck = a.kind === "crosscheck_paused";
  const late = a.kind === "edge_fw_ack_late";
  const repaired = isRedirectRepairKind(a.kind);
  const {
    open, network, edge, feed, bundle, device, profile, suggestion, saved, held, rejected,
    relatedFeeds, query, recorded, provider, failedProvider, lookup,
  } = resolveAlertContext(a, d, data);
  const showQuickActions = !late && !crosscheck && (!repaired || a.type === "security");
  const canDelete = !((late || crosscheck) && open);
  function change(action: "resolve" | "reopen" | "delete") {
    demo.updateAlert(a.id, action);
    if (action === "delete") go.list();
    changed(ALERT_CHANGE_MESSAGES[action]);
  }
  return (
    <>
      <Identity
        icon={<div className={"emblem " + alertColour(a)}><AlertIcon severity={a.severity} state={a.state} /></div>}
        title={a.name}
      >
        <State tone={open ? "amber" : "green"}>{alertStateLabel(open, a.resolved_by_hand)}</State>{" "}
        · {capitalise(a.severity)} · {relativeTime(a.last_seen)}
      </Identity>
      <AlertSpecificSections a={a} d={d} ctx={ctx} edge={edge} />
      <AlertStepsSection steps={d.steps} />
      <AlertCheckOrGuidance a={a} d={d} held={held} rejected={rejected} saved={saved} />
      {showQuickActions && (
        <QuickActions>
          {provider && (
            <ActionHint hint={"Open " + provider.name + " files to create feeds, assign them to a bundle or ignore them."}>
              <a className="action secondary" {...go.link("providers", provider.id, "", "Files")}>
                <Files /> Review files
              </a>
            </ActionHint>
          )}
          {query && !recorded && (
            <ActionHint hint={"Find queries for " + data.display(query) + (device ? " from " + device.name : "") + " in the query log."}>
              <a className="action secondary" {...go.link("queries", undefined, query, undefined, undefined, device && { device: device.id })}>
                <Search /> Search queries
              </a>
            </ActionHint>
          )}
          {held && feed && <HeldActions feed={feed} ctx={ctx} />}
          {open && suggestion && <ManualBlockSuggestionAction key={a.id} suggestion={suggestion} ctx={ctx} />}
          <AlertResolutionButton open={open} resolvedByHand={a.resolved_by_hand} onChange={change} />
        </QuickActions>
      )}
      <AlertRelatedSection
        a={a} ctx={ctx} edge={edge} network={network} feed={feed} bundle={bundle}
        device={device} profile={profile} failedProvider={failedProvider} lookup={lookup}
        relatedFeeds={relatedFeeds} recorded={recorded} query={query}
      />
      {canDelete && (
        <div className="delete-row">
          <Action danger label="Delete" title="Delete this alert?" submit="Delete alert" apply={() => change("delete")}>
            <p>{a.name}</p>
            <p>Its history and evidence will be removed. The cause can still trigger another alert.</p>
          </Action>
        </div>
      )}
    </>
  );
}
