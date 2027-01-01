import { useMemo, useState, type ReactNode } from "react";
import { Check, ChevronDown, Clock3 } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useSettings } from "@/api/queries/core";
import {
  useAcceptFeedRun,
  useDiscardFeedRun,
  useFeedRun,
  useFeedRuns,
  useFeedSummaries,
  useReplayFeedParser,
} from "@/api/queries/lists";
import type {
  ErrorSample,
  FeedDailySummary,
  FeedStatus,
  ParseSummary,
  PolicyDrop,
  Resolution,
  RunRow,
  TypeChange,
  UpdateGates,
} from "@/api/types";
import { sum } from "@/features/feeds/state";
import { allRulesOf, type AllOptions } from "@/lib/feed-formats";
import { formatExactDuration, parseCoreDuration } from "@/lib/duration";
import { formatSeconds } from "@/lib/format";
import { RULE_TYPE, UPDATE_GATE, UPDATE_KIND, UPDATE_STATUS } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ChangeChart, interval, type ChangeSeriesPoint } from "../../console/charts";
import { Action, Choice, FactList, HeaderLink, Note, Section, State, type FactRow } from "../../console/primitives";
import { countLabel, fmt, type Go } from "../../console/routes";
import { CursorPagination, useListPage } from "../../console/table";
import { fieldPath } from "../../console/setting-focus";
import { dayText, relativeTime, timestamp } from "../../console/time";
import { ChartLoading } from "./chart-loading";
import { describeConflictField } from "./intent-conflict";
import { Loading } from "./loading";
import { useLiveSession } from "./provider";
import { ReadErrorNote, useAlreadyShown } from "./read-note";
import { mapWriteError } from "./write-feedback";

const RUNS_PAGE_LIMIT = 30;

const POLICY_OPTION_LABELS: Record<string, string> = {
  redirects: "Redirects",
  client_rules: "Client rules",
  browser_changes: "Browser changes",
};

function isoDayDaysAgo(days: number, now: number): string {
  return new Date(now - days * 86_400_000).toISOString().slice(0, 10);
}

export function runStatusTone(statusKey: string): string {
  if (statusKey === "accepted") return "green";
  if (statusKey === "rejected") return "red";
  if (statusKey === "held") return "amber";
  return "gray";
}

export function runTimestamp(row: RunRow): string | null | undefined {
  if (row.kind === "replay") return row.replayed_at ?? row.confirmed_at;
  if (row.kind === "expire" || row.kind === "reingest") {
    return row.confirmed_at ?? row.downloaded_at ?? row.updated_at;
  }
  return row.updated_at ?? row.downloaded_at ?? row.confirmed_at;
}

function gateLabel(gate: string | null | undefined): string | null {
  if (!gate) return null;
  return UPDATE_GATE[gate]?.label ?? escapeControl(gate);
}

function ruleTypeLabel(ruleType: string): string {
  return RULE_TYPE[ruleType]?.label ?? escapeControl(ruleType);
}

function policyOptionLabel(option: string): string {
  return option
    .split(",")
    .map((part) => {
      const trimmed = part.trim();
      return POLICY_OPTION_LABELS[trimmed] ?? escapeControl(trimmed);
    })
    .join(", ");
}

/** Whether a check of the content stopped the run, or something else ended it. */
const gateTerm = (run: RunRow) => (run.gate_kind === "outcome" ? "Outcome" : "Gate");

export function resolutionSummary(res: Resolution): ReactNode {
  const byMap: Record<string, string> = {
    check: "a confirming check",
    download: "a newer download",
    admin: "an administrator",
    settings_changed: "a settings change",
    replay: "a new reading of the file",
  };
  const by = byMap[res.by] ?? escapeControl(res.by);
  const when = timestamp(res.at);
  if (res.how === "accepted") return <>Accepted via {by} ({when})</>;
  if (res.how === "discarded") return <>Discarded by {by} ({when})</>;
  if (res.how === "superseded") return <>Superseded by run #{res.run} via {by} ({when})</>;
  if (res.how === "rejected") {
    const g = gateLabel(res.gate);
    return <>Rejected{g ? ` (${g})` : ""} via {by} ({when})</>;
  }
  return <>{escapeControl(res.how)} via {by} ({when})</>;
}

function runCountsLine(row: RunRow): string {
  const added = sum(row.added);
  const removed = sum(row.removed);
  const parts = [`+${fmt(added)} / −${fmt(removed)}`];
  const parseErrors = row.parse?.errors ?? 0;
  if (parseErrors > 0) parts.push(`${fmt(parseErrors)} unreadable`);
  const dropped = Object.values(row.policy_dropped).reduce((a, b) => a + b, 0);
  if (dropped > 0) parts.push(`${fmt(dropped)} policy dropped`);
  const sigAdded = row.sig_added ?? 0;
  const sigRemoved = row.sig_removed ?? 0;
  if (sigAdded > 0 || sigRemoved > 0) {
    parts.push(`IDS +${fmt(sigAdded)} / −${fmt(sigRemoved)}`);
  }
  return parts.join(" · ");
}

function SampleList({ title, samples }: Readonly<{ title: string; samples: readonly ErrorSample[] }>) {
  if (samples.length === 0) return null;
  return (
    <div className="run-detail-block">
      <strong>{title}</strong>
      <ul className="sample-list">
        {samples.map((s, idx) => (
          <li key={`${s.line_no}-${s.reason}-${idx}`}>
            <span className="sample-meta">
              Line {fmt(s.line_no)} · {escapeControl(s.reason)}
            </span>
            <code>{escapeControl(s.text)}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

function PolicyDropList({ drops }: Readonly<{ drops: readonly PolicyDrop[] }>) {
  if (drops.length === 0) return null;
  return (
    <div className="run-detail-block">
      <strong>Dropped rule samples ({fmt(drops.length)})</strong>
      <ul className="sample-list">
        {drops.map((d) => (
          <li key={d.id}>
            <span className="sample-meta">
              {policyOptionLabel(d.option)} · {escapeControl(d.status)}
            </span>
            <code>{escapeControl(d.raw)}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

function formatCountRecord(counts: Record<string, number> | undefined): string {
  if (!counts) return "";
  return Object.entries(counts)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `${escapeControl(k)}: ${fmt(n)}`)
    .join(" · ");
}

function rebuildSummaryText(rb: NonNullable<ParseSummary["rebuild"]>): string {
  const parts: string[] = [];
  if (rb.why) parts.push(escapeControl(rb.why));
  if (rb.entries_read !== undefined || rb.entries_before !== undefined) {
    parts.push(`entries ${fmt(rb.entries_read ?? 0)}/${fmt(rb.entries_before ?? 0)}`);
  }
  if (rb.records_read !== undefined || rb.records_expected !== undefined) {
    parts.push(`records ${fmt(rb.records_read ?? 0)}/${fmt(rb.records_expected ?? 0)}`);
  }
  if (rb.downloads !== undefined) parts.push(`downloads applied: ${fmt(rb.downloads)}`);
  if (rb.downloads_skipped) parts.push(`downloads skipped: ${fmt(rb.downloads_skipped)}`);
  return parts.join(" · ");
}

/** How many bare names a file has, by example, and which of them never cover their subdomains. */
export function bareNamesText(bare: NonNullable<ParseSummary["bare_names"]>): string {
  const some = (names: readonly string[] | undefined) => (names?.length ? ` (${names.map(escapeControl).join(", ")}…)` : "");
  const parts = [`${fmt(bare.names ?? 0)}${some(bare.samples)}`];
  if (bare.suffixes) {
    parts.push(`${fmt(bare.suffixes)} single labels or public suffixes, always matched exactly${some(bare.suffix_samples)}`);
  }
  return parts.join(" · ");
}

/** Warns that a list gives no DNS or IP rule and doesn't look like one for browsers. */
export function NothingForDnsNote() {
  return (
    <Note severity="warning" title="This list blocks nothing in DNS">
      <p>
        None of its lines gives a rule for a name or an address. It may be in a format that Picket doesn&apos;t read. If it is
        meant for browsers only, let its bundle take only its browser rules.
      </p>
    </Note>
  );
}

/** Warns that a list has rules in other files, by name: Picket doesn't fetch them. */
export function IncludedFilesNote({ includes }: Readonly<{ includes: ParseSummary["includes"] }>) {
  if (!includes?.files) return null;
  const names = includes.names ?? [];
  const more = includes.files > names.length;
  return (
    <Note severity="warning" title="This list includes files that Picket doesn't fetch">
      <p>
        Their rules are missing: {names.map(escapeControl).join(", ")}
        {more && "…"}. Add each file as a feed of its own to use them.
      </p>
    </Note>
  );
}

type AllRules = NonNullable<ParseSummary["all_rules"]>;

/** How many `||name^` rules with `$all`, `$document` or `$popup` of a file an option turns on, by example ({@link allRulesOf}). Null for none. */
export function allRulesText(all: AllRules | undefined, option: "all_as_dns" | "important_all_as_dns", on: AllOptions): string | null {
  const { count, samples } = allRulesOf(all ?? {}, option, on);
  if (!count) return null;
  const examples = samples.length ? ` (${samples.map(escapeControl).join(", ")}…)` : "";
  return `${fmt(count)}${examples}`;
}

/** Both kinds of `||name^` rules with `$all`, `$document` or `$popup`, those that outrank ordinary exceptions apart. */
function bothKindsText(all: AllRules): string {
  const both = { all_as_dns: true, important_all_as_dns: true };
  const important = allRulesText(all, "important_all_as_dns", both);
  return [allRulesText(all, "all_as_dns", both), important && `${important} with $important`].filter(Boolean).join(" · ");
}

/** The lines whose reading the feed's settings decide: names and addresses by themselves, rules for whole pages. */
function bareLineRows(parse: ParseSummary): FactRow[] {
  const rows: FactRow[] = [];
  const bare = parse.bare_names;
  if (bare?.names || bare?.suffixes) {
    rows.push({ label: "Lines that are only a name", value: bareNamesText(bare) });
  }
  if (parse.bare_ips) {
    const ignored = parse.warnings?.BareIp ?? 0;
    const counts = [fmt(parse.bare_ips), ...(ignored > 0 ? [`${fmt(ignored)} ignored`] : [])];
    rows.push({ label: "Lines that are only an address", value: counts.join(" · ") });
  }
  const all = parse.all_rules && bothKindsText(parse.all_rules);
  if (all) rows.push({ label: "$all, $document and $popup rules for a whole name", value: all });
  return rows;
}

function parseDetailRows(parse: ParseSummary): FactRow[] {
  const rows: FactRow[] = [];
  if (parse.lines !== undefined || parse.rule_lines !== undefined) {
    rows.push({
      label: "Lines / rule lines",
      value: `${fmt(parse.lines ?? 0)} / ${fmt(parse.rule_lines ?? 0)}`,
    });
  }
  if (parse.kept !== undefined) rows.push({ label: "Entries kept", value: fmt(parse.kept) });
  if (parse.errors !== undefined) rows.push({ label: "Unreadable lines", value: fmt(parse.errors) });
  if (parse.misp_type) rows.push({ label: "MISP warninglist type", value: escapeControl(parse.misp_type) });
  if (parse.expires_secs != null && parse.expires_secs > 0) {
    rows.push({ label: "Declared expiry", value: formatSeconds(parse.expires_secs) });
  }
  rows.push(...bareLineRows(parse));
  const warningText = formatCountRecord(parse.warnings);
  if (warningText) rows.push({ label: "Parse warnings", value: warningText });
  const noticeText = formatCountRecord(parse.notices);
  if (noticeText) rows.push({ label: "Parse notices", value: noticeText });
  if (parse.suffix_snapshot) rows.push({ label: "Public suffix snapshot", value: escapeControl(parse.suffix_snapshot) });
  if (parse.root_snapshot) rows.push({ label: "IANA root snapshot", value: escapeControl(parse.root_snapshot) });
  if (parse.import_skipped && sum(parse.import_skipped) > 0) {
    rows.push({
      label: "Skipped import types",
      value: `DNS ${fmt(parse.import_skipped.dns ?? 0)} · IP ${fmt(parse.import_skipped.ip ?? 0)} · Browser ${fmt(parse.import_skipped.browser ?? 0)}`,
    });
  }
  const rebuildText = parse.rebuild ? rebuildSummaryText(parse.rebuild) : "";
  if (rebuildText) rows.push({ label: "Rebuild summary", value: rebuildText });
  return rows;
}

type ParserStatus = NonNullable<FeedStatus["parser"]>;
type ReplaySummary = NonNullable<ParseSummary["replay"]>;
type RuleChange = NonNullable<ReplaySummary["added"]>[number];

const RULE_MATCHES: Record<string, string> = {
  name: "this name",
  subdomains: "its subdomains",
  name_and_subdomains: "this name and its subdomains",
};

function RuleChangeList({ title, rules }: Readonly<{ title: string; rules: readonly RuleChange[] }>) {
  if (rules.length === 0) return null;
  return (
    <div className="run-detail-block">
      <strong>{title}</strong>
      <ul className="sample-list">
        {rules.map((r) => (
          <li key={`${r.rule_type}-${r.matches}-${r.value}-${r.line}`}>
            <span className="sample-meta">
              {ruleTypeLabel(r.rule_type)} · {escapeControl(r.value)} · {RULE_MATCHES[r.matches] ?? escapeControl(r.matches)}
            </span>
            <code>{escapeControl(r.line)}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What reading a feed with a changed parser adds and removes, by example. */
function ReplayChanges({ replay }: Readonly<{ replay: ReplaySummary }>) {
  return (
    <>
      <RuleChangeList title="Would let more through (examples)" rules={replay.widened_samples ?? []} />
      <RuleChangeList title="Rules added (examples)" rules={replay.added ?? []} />
      <RuleChangeList title="Rules removed (examples)" rules={replay.removed ?? []} />
    </>
  );
}

/** Approves a held replay or tries a rejected one again; nothing while none is stopped. */
export function FeedParserAction({ feedId, parser }: Readonly<{ feedId: string; parser: ParserStatus }>) {
  const { notify } = useLiveSession();
  const replay = useReplayFeedParser();
  const held = parser.state === "held";
  const run = parser.replay;
  if (!held && parser.state !== "rejected") return null;

  async function apply() {
    try {
      await replay.mutateAsync({ id: feedId, ...(held && run ? { approve: run.id } : {}) });
      notify(held ? "The feed is being read again with these changes" : "The feed is being read again");
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return held ? (
    <Action
      label="Approve changes"
      hint="Put the listed rule changes into use."
      title="Approve these changes?"
      submit="Approve changes"
      icon={<Check size={15} />}
      apply={apply}
    >
      <p>Picket reads the feed&apos;s current file again and applies every change listed, including those that let more through.</p>
    </Action>
  ) : (
    <Action
      label="Try again"
      hint="Read Picket’s copy of this feed again, without asking the provider."
      title="Read the feed again?"
      submit="Try again"
      apply={apply}
    >
      <p>Picket reads its copy of the feed&apos;s current file again. The provider is not asked.</p>
    </Action>
  );
}

/** What Picket's current parser has not read of a feed's entries, and what that waits for. */
export function FeedParserNote({
  parser,
  onInspectRun,
}: Readonly<{ parser: ParserStatus; onInspectRun: (runId: number) => void }>) {
  const run = parser.replay;
  const left = parser.unreprocessed;
  const stopped = parser.state === "held" || parser.state === "rejected";
  const heldTitle = parser.settings ? "The changed settings need your approval" : "A Picket update needs your approval";
  return (
    <>
      {(parser.state === "running" || parser.state === "waiting") && (
        <Note title="Reading the feed again">
          <p>
            {parser.settings ? "The feed's settings read its list differently." : "A Picket update reads lists differently."}{" "}
            Picket is applying that to its copy of this feed&apos;s current file.
          </p>
        </Note>
      )}
      {stopped && run && (
        <Note
          severity="warning"
          title={parser.state === "held" ? heldTitle : "Could not read the feed again"}
          action={<HeaderLink label={`View run #${run.id} details`} onClick={() => onInspectRun(run.id)} />}
        >
          <p>{escapeControl(run.error || UPDATE_GATE[run.gate ?? ""]?.help || "")}</p>
          <p className="under">
            The feed keeps its entries as {parser.settings ? "its earlier settings" : "an earlier version"} read them. DNS +{fmt(run.added.dns ?? 0)} / −
            {fmt(run.removed.dns ?? 0)} · IP +{fmt(run.added.ip ?? 0)} / −{fmt(run.removed.ip ?? 0)}
          </p>
          {run.parse?.replay && <ReplayChanges replay={run.parse.replay} />}
        </Note>
      )}
      {left && (
        <Note title={`${fmt(sum(left.count))} entries may be out of date`}>
          <p>
            An earlier Picket version read them, and neither the feed&apos;s current file nor their own lines show what they
            would be now.{" "}
            {left.never_expire
              ? "They stay until the provider lists them again or the feed's format or entry handling changes."
              : "They stay until the provider lists them again or they expire."}
          </p>
          <ul className="sample-list">
            {[...new Set(left.samples)].map((line) => (
              <li key={line}>
                <code>{escapeControl(line)}</code>
              </li>
            ))}
          </ul>
        </Note>
      )}
    </>
  );
}

function ParseDetailsBlock({ parse }: Readonly<{ parse: ParseSummary }>) {
  const rows = parseDetailRows(parse);
  const errorSamples = parse.error_samples ?? [];
  const warningSamples = parse.warning_samples ?? [];
  const noticeSamples = parse.notice_samples ?? [];
  if (rows.length === 0 && errorSamples.length === 0 && warningSamples.length === 0 && noticeSamples.length === 0 && !parse.replay) return null;

  return (
    <div className="run-detail-block">
      <strong>Parse summary</strong>
      {rows.length > 0 && <FactList rows={rows} />}
      <SampleList title={`Unreadable line samples (${fmt(errorSamples.length)})`} samples={errorSamples} />
      <SampleList title={`Skipped rule samples (${fmt(warningSamples.length)})`} samples={warningSamples} />
      <SampleList title={`Parse notice samples (${fmt(noticeSamples.length)})`} samples={noticeSamples} />
      {parse.replay && <ReplayChanges replay={parse.replay} />}
    </div>
  );
}

export function acceptOutcomeMessage(outcome: { state?: string; reason?: string | null; gate?: string | null }): {
  error?: string;
  notice?: string;
} {
  if (outcome.state === "accepted") return { notice: "Held update accepted" };
  if (outcome.state === "queued") return { notice: "Held update queued for re-evaluation" };
  if (outcome.state === "running") return { notice: "Held update is currently applying" };
  if (outcome.state === "rejected") {
    return {
      error: outcome.reason ? `Held update was rejected: ${outcome.reason}` : "Held update was rejected by another gate.",
    };
  }
  return { notice: "Held update submitted" };
}

export function FeedPendingReviewActions({
  feedId,
  feedLabel,
  pending,
  onError,
}: Readonly<{
  feedId: string;
  feedLabel: string;
  pending: NonNullable<FeedStatus["pending_update"]>;
  onError: (message: string) => void;
}>) {
  const { notify } = useLiveSession();
  const acceptRun = useAcceptFeedRun();
  const discardRun = useDiscardFeedRun();

  async function handleAccept() {
    if (!pending.blob) return;
    onError("");
    try {
      const outcome = await acceptRun.mutateAsync({ id: feedId, run: pending.run, blob: pending.blob });
      const msg = acceptOutcomeMessage(outcome);
      if (msg.error) {
        onError(msg.error);
        throw new Error(msg.error);
      }
      if (msg.notice) notify(msg.notice);
    } catch (e) {
      const message = mapWriteError(e).message;
      onError(message);
      throw new Error(message, { cause: e });
    }
  }

  async function handleDiscard() {
    onError("");
    try {
      await discardRun.mutateAsync({ id: feedId, run: pending.run });
      notify("Pending update discarded");
    } catch (e) {
      const message = mapWriteError(e).message;
      onError(message);
      throw new Error(message, { cause: e });
    }
  }

  const canAccept = pending.actions.includes("accept") && Boolean(pending.blob);
  const canDiscard = pending.actions.includes("discard");

  return (
    <>
      {canAccept && (
        <Action
          label="Accept update"
          hint="Put the held update into use in place of the current entries."
          title="Accept held update?"
          submit="Accept update"
          icon={<Check size={15} />}
          apply={handleAccept}
        >
          <p>
            Apply run #{pending.run} as the active version of {escapeControl(feedLabel)}.
          </p>
        </Action>
      )}
      {canDiscard && (
        <Action
          label="Discard update"
          hint="Keep the current entries and drop the held update. Later checks go on."
          title="Discard pending update?"
          submit="Discard"
          apply={handleDiscard}
        >
          <p>Discard run #{pending.run}. The current active entries remain unchanged.</p>
        </Action>
      )}
    </>
  );
}

export function TypeChangeSummaryList({ changes }: Readonly<{ changes: readonly TypeChange[] }>) {
  if (changes.length === 0) return null;
  return (
    <ul className="sample-list">
      {changes.map((c) => {
        const delta = c.added + c.removed;
        return (
          <li key={c.rule_type}>
            <span>
              <strong>{ruleTypeLabel(c.rule_type)}</strong>: +{fmt(c.added)} / −{fmt(c.removed)} ({fmt(delta)} changes
              vs limit {fmt(c.limit)}, previous {fmt(c.previous)})
            </span>
          </li>
        );
      })}
    </ul>
  );
}

/** The threshold that held back or rejected a feed's newest update, if one did. */
export function stoppingThreshold(pending: FeedStatus["pending_update"]): keyof UpdateGates | undefined {
  switch (pending?.gate) {
    case "change_ratio":
      return "max_change_ratio";
    case "parse_errors":
      return "max_parse_error_ratio";
    case "drop":
      return "reject_drop_ratio";
    case "entries":
      // Core's reason names the limit.
      return pending.reason?.includes("max_entries") ? "max_entries" : "min_entries";
    default:
      return undefined;
  }
}

export function FeedPendingUpdateBanner({
  feedId,
  pending,
  relatedAlertId,
  go,
  onInspectRun,
}: Readonly<{
  feedId: string;
  pending: NonNullable<FeedStatus["pending_update"]>;
  relatedAlertId: number | undefined;
  go: Go;
  onInspectRun?: (runId: number) => void;
}>) {
  const gateInfo = pending.gate ? UPDATE_GATE[pending.gate] : undefined;
  const when = pending.since ?? pending.downloaded_at;
  const threshold = stoppingThreshold(pending);
  const errorSamples = pending.parse?.error_samples ?? [];
  const warningSamples = pending.parse?.warning_samples ?? [];
  const noticeSamples = pending.parse?.notice_samples ?? [];

  return (
    <Note
      severity={pending.status === "rejected" ? "critical" : "warning"}
      title={
        <>
          {pending.status === "rejected" ? "Update rejected" : "Update held"}
          {gateInfo ? ` · ${gateInfo.label}` : ""}
          {when ? <> · {relativeTime(when)}</> : null}
        </>
      }
      action={
        <span className="note-actions">
          {onInspectRun && (
            <HeaderLink label={`View run #${pending.run} details`} onClick={() => onInspectRun(pending.run)} />
          )}
          {relatedAlertId !== undefined && (
            <HeaderLink link={go.link("alerts", String(relatedAlertId))} label="View alert" />
          )}
          {threshold && (
            <HeaderLink
              link={go.link("feeds", feedId, undefined, "Settings", fieldPath(describeConflictField("feed", `update_gates.${threshold}`)))}
              label="Change threshold"
            />
          )}
        </span>
      }
    >
      <p>{escapeControl(pending.reason || gateInfo?.help || "The previous active version stays in use.")}</p>
      {pending.in_use && (
        <p className="under">
          Active version in use: run #{pending.in_use.run} ({fmt(sum(pending.in_use.total))} entries
          {pending.in_use.at ? <>, active {relativeTime(pending.in_use.at)}</> : null}).
        </p>
      )}
      {pending.next.explanation && <p className="under">{escapeControl(pending.next.explanation)}</p>}
      {pending.next.earliest && (
        <p className="under">Earliest confirmation: {timestamp(pending.next.earliest)}</p>
      )}
      {pending.accept && (
        <p className="under">
          {pending.accept === "running"
            ? "Accepted update is applying now."
            : "Accepted update is queued. It is applied when it can run."}
        </p>
      )}
      {pending.regate_queued && (
        <p className="under">Re-evaluation after a settings change is queued.</p>
      )}
      {pending.last_judged && (
        <p className="under">Last evaluation: {resolutionSummary(pending.last_judged)}</p>
      )}
      <TypeChangeSummaryList changes={pending.changes} />
      {pending.parse && (pending.parse.errors ?? 0) > 0 && (
        <p className="under">
          Parse errors: {fmt(pending.parse.errors ?? 0)} unreadable
          {pending.parse.rule_lines !== undefined ? ` of ${fmt(pending.parse.rule_lines)} rule lines` : ""}.
        </p>
      )}
      <SampleList title={`Unreadable line samples (${fmt(errorSamples.length)})`} samples={errorSamples} />
      <SampleList title={`Skipped rule samples (${fmt(warningSamples.length)})`} samples={warningSamples} />
      <SampleList title={`Parse notice samples (${fmt(noticeSamples.length)})`} samples={noticeSamples} />
      {pending.parse?.replay && <ReplayChanges replay={pending.parse.replay} />}
    </Note>
  );
}

/**
 * Each day of the range that Core still keeps, oldest first. Core writes a summary with every update, so a day
 * without one had no change.
 */
function dailyChanges(days: number, keptS: number | null, now: number, summaries: readonly FeedDailySummary[]): ChangeSeriesPoint[] {
  const byDay = new Map(summaries.map((row) => [row.day, row]));
  // Core deletes the days before the one that the retention reaches back to.
  const oldest = keptS === null ? "" : isoDayDaysAgo(keptS / 86_400, now);
  const range = Array.from({ length: days }, (_, i) => isoDayDaysAgo(days - 1 - i, now)).filter((day) => day >= oldest);
  return range.map((day) => {
    const row = byDay.get(day);
    return {
      // Core's days are UTC days. Read as a local one, the chart names the same date everywhere.
      time: Date.parse(`${day}T00:00:00`),
      added: row?.added ?? 0,
      removed: row?.removed ?? 0,
      total: row && row.active_total + row.active_signatures,
    };
  });
}

function DailyList({ summaries }: Readonly<{ summaries: readonly FeedDailySummary[] }>) {
  const { items, pager } = useListPage(summaries, "days", 14);
  return (
    <details className="record-counts">
      <summary>
        Day by day <ChevronDown size={14} aria-hidden />
      </summary>
      <div className="check-history">
        <ol>
          {items.map((row) => (
            <li key={row.day}>
              <div className="row">
                <strong>{escapeControl(dayText(row.day))}</strong>
                <span>
                  {fmt(row.active_total)} active
                  {row.active_signatures > 0 ? ` · ${fmt(row.active_signatures)} IDS` : ""}
                </span>
              </div>
              <div className="under">
                +{fmt(row.added)} / −{fmt(row.removed)} · {fmt(row.applied_runs)} applied
                {row.held_runs > 0 ? ` · ${fmt(row.held_runs)} held` : ""}
                {row.rejected_runs > 0 ? ` · ${fmt(row.rejected_runs)} rejected` : ""}
                {row.parse_errors > 0 ? ` · ${fmt(row.parse_errors)} parse errors` : ""}
              </div>
            </li>
          ))}
        </ol>
      </div>
      {pager}
    </details>
  );
}

function RecordChangesSection({ feedId }: Readonly<{ feedId: string }>) {
  const [days, setDays] = useState(30);
  const [now] = useState(() => Date.now());
  // Core's `from` is inclusive and summary days are UTC days, so N days end with today.
  const from = isoDayDaysAgo(days - 1, now);
  const summariesQuery = useFeedSummaries(feedId, { from });
  const sorted = useMemo(
    () => [...(summariesQuery.data ?? [])].sort((a, b) => b.day.localeCompare(a.day)),
    [summariesQuery.data],
  );
  const keptS = parseCoreDuration(useSettings().data?.settings.retention?.long_term ?? "");
  // A summary of a day that began since the tab was opened moves the chart on.
  const newest = sorted[0] ? Date.parse(sorted[0].day) : 0;
  const series = dailyChanges(days, keptS, Math.max(newest, now), sorted);
  const shown = series.length;
  const last = series.at(-1);
  const hasSignatures = sorted.some((row) => row.active_signatures > 0);
  const hasRecords = sorted.some((row) => row.active_total + row.added + row.removed > 0) || (sorted.length > 0 && !hasSignatures);

  return (
    <Section
      title="Record changes"
      action={
        <Choice
          small
          icon={Clock3}
          label="Record changes range"
          value={String(days)}
          onChange={(v) => setDays(Number(v))}
          options={[
            { value: "7", label: "7 days" },
            { value: "30", label: "30 days" },
            { value: "90", label: "90 days" },
          ]}
        />
      }
    >
      {summariesQuery.isPending && <ChartLoading layout="change" message="Loading record changes…" />}
      {summariesQuery.error && (
        <ReadErrorNote
          title="Could not load record changes"
          error={summariesQuery.error}
          inCard={!summariesQuery.data}
          onRetry={() => void summariesQuery.refetch()}
        />
      )}
      {summariesQuery.data && sorted.length === 0 && <p className="muted">No update in the last {countLabel(shown, "day")}.</p>}
      {hasRecords && (
        <>
          <ChangeChart key={days} series={series} label={`Record changes in the last ${shown} days`} />
          <div className="ticks">
            {/* Core's day can be another than the browser's, so the last one isn't called today. */}
            <span>{series[0] && interval(series[0])}</span>
            <span>{last && interval(last)}</span>
          </div>
        </>
      )}
      {hasSignatures && <p className="muted">Changes of Suricata signatures aren’t counted by day. Each update below says them.</p>}
      {summariesQuery.data && keptS !== null && shown < days && <p className="muted">Changes are kept for {formatExactDuration(keptS)}.</p>}
      {sorted.length > 0 && <DailyList summaries={sorted} />}
    </Section>
  );
}

function runMetaRows(run: RunRow): FactRow[] {
  const statusKey = run.status ?? "";
  const kindKey = run.kind ?? "";
  const statusLabel = statusKey ? (UPDATE_STATUS[statusKey]?.label ?? escapeControl(statusKey)) : "Unknown";
  const kindLabel = kindKey ? (UPDATE_KIND[kindKey]?.label ?? escapeControl(kindKey)) : "Update";
  const gLabel = gateLabel(run.gate);
  const rows: FactRow[] = [
    { label: "Status", value: <State tone={runStatusTone(statusKey)}>{statusLabel}</State> },
    { label: "Kind", value: kindLabel },
  ];
  if (gLabel) rows.push({ label: gateTerm(run), value: gLabel });
  if (run.source_run) rows.push({ label: "Applied from run", value: `#${run.source_run}` });
  if (run.resolution) rows.push({ label: "Resolution", value: resolutionSummary(run.resolution) });
  if (run.updated_at) rows.push({ label: "Source updated", value: timestamp(run.updated_at) });
  if (run.downloaded_at) rows.push({ label: "Downloaded / read", value: timestamp(run.downloaded_at) });
  if (run.confirmed_at) rows.push({ label: "Applied / confirmed", value: timestamp(run.confirmed_at) });
  if (run.replayed_at) rows.push({ label: "Read again", value: timestamp(run.replayed_at) });
  if (run.version) rows.push({ label: "Version", value: <code>{escapeControl(run.version.slice(0, 16))}</code> });
  return rows;
}

function runCountRows(run: RunRow): FactRow[] {
  const formatDelta = (added: number, removed: number, total: number) =>
    `+${fmt(added)} / −${fmt(removed)} (${fmt(total)} total)`;
  const rows: FactRow[] = [
    { label: RULE_TYPE.dns?.label ?? "DNS", value: formatDelta(run.added.dns ?? 0, run.removed.dns ?? 0, run.total.dns ?? 0) },
    { label: RULE_TYPE.ip?.label ?? "IP", value: formatDelta(run.added.ip ?? 0, run.removed.ip ?? 0, run.total.ip ?? 0) },
    {
      label: RULE_TYPE.browser?.label ?? "Browser",
      value: formatDelta(run.added.browser ?? 0, run.removed.browser ?? 0, run.total.browser ?? 0),
    },
  ];
  const sigAdded = run.sig_added ?? 0;
  const sigRemoved = run.sig_removed ?? 0;
  const sigTotal = run.sig_total ?? 0;
  if (sigAdded > 0 || sigRemoved > 0 || sigTotal > 0) {
    rows.push({ label: "Suricata signatures", value: formatDelta(sigAdded, sigRemoved, sigTotal) });
  }
  return rows;
}

const intoView = (el: HTMLElement | null) => el?.scrollIntoView({ block: "nearest" });

function FeedRunDetailPanel({
  feedId,
  runId,
  reveal,
  onClose,
}: Readonly<{
  feedId: string;
  runId: number;
  /** Scrolls to it, as it was asked for on another tab. */
  reveal: boolean;
  onClose: () => void;
}>) {
  const detailQuery = useFeedRun(feedId, runId);
  const alreadyShown = useAlreadyShown(detailQuery.error);

  if (detailQuery.isPending) {
    return (
      <div className="run-detail">
        <Loading>Loading run #{runId} details…</Loading>
      </div>
    );
  }

  if (detailQuery.error && !alreadyShown) {
    const expired = detailQuery.error instanceof ApiError && detailQuery.error.status === 404;
    return (
      <div className="run-detail">
        <Note
          severity={expired ? undefined : "warning"}
          title={expired ? `Run #${runId} details expired` : `Could not load run #${runId} details`}
          action={
            <button type="button" className="text-link" onClick={onClose}>
              Dismiss
            </button>
          }
        >
          <p>
            {expired
              ? "Short-term run details are no longer kept for this run. The daily totals stay under Record changes."
              : errorMessage(detailQuery.error)}
          </p>
        </Note>
      </div>
    );
  }

  if (!detailQuery.data) return <p className="muted">Not available</p>;

  const { run, policy_drops } = detailQuery.data;
  const gateHelp = run.gate ? UPDATE_GATE[run.gate]?.help : undefined;
  const policyCounts = Object.entries(run.policy_dropped).filter(([, count]) => count > 0);

  return (
    <section ref={reveal ? intoView : undefined} className="run-detail" aria-label={`Run #${run.id} details`}>
      <div className="row run-detail-head">
        <strong>Run #{run.id} details</strong>
        <button type="button" className="text-link" onClick={onClose}>
          Close details
        </button>
      </div>
      {run.error && (
        <Note severity={run.status === "rejected" ? "critical" : "warning"}>
          <p>{escapeControl(run.error)}</p>
          {gateHelp && <p className="under">{gateHelp}</p>}
        </Note>
      )}
      <FactList rows={runMetaRows(run)} />
      <div className="run-detail-block">
        <strong>Entry counts</strong>
        <FactList rows={runCountRows(run)} />
      </div>
      {run.parse && <ParseDetailsBlock parse={run.parse} />}
      {(policyCounts.length > 0 || policy_drops.length > 0) && (
        <div className="run-detail-block">
          <strong>Rule policy drops</strong>
          {policyCounts.length > 0 && (
            <FactList
              rows={policyCounts.map(([option, count]) => ({
                label: policyOptionLabel(option),
                value: fmt(count),
              }))}
            />
          )}
          <PolicyDropList drops={policy_drops} />
        </div>
      )}
    </section>
  );
}

export function FeedHistoryTab({
  feedId,
  selectedRunId,
  onSelectRun,
}: Readonly<{
  feedId: string;
  selectedRunId: number | null;
  onSelectRun: (runId: number | null) => void;
}>) {
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [askedFor] = useState(selectedRunId);
  const cursor = cursorStack.at(-1);
  const runsQuery = useFeedRuns(feedId, {
    limit: RUNS_PAGE_LIMIT,
    ...(cursor ? { cursor } : {}),
  });

  const runs = runsQuery.data?.items ?? [];
  const selectedInPage = selectedRunId !== null && runs.some((r) => r.id === selectedRunId);

  return (
    <>
      <RecordChangesSection feedId={feedId} />
      <Section title="Update history">
        {runsQuery.isPending && <Loading rows={6}>Loading update history…</Loading>}
        {runsQuery.error && (
          <ReadErrorNote
            title="Could not load update history"
            error={runsQuery.error}
            inCard={runs.length === 0}
            onRetry={() => void runsQuery.refetch()}
          />
        )}
        {selectedRunId !== null && !selectedInPage && !runsQuery.isPending && (
          <FeedRunDetailPanel feedId={feedId} runId={selectedRunId} reveal={askedFor === selectedRunId} onClose={() => onSelectRun(null)} />
        )}
        {!runsQuery.isPending && !runsQuery.error && runs.length === 0 && (
          <p className="muted">
            No details of updates are kept for this feed. Any daily totals are under Record changes.
          </p>
        )}
        {runs.length > 0 && (
          <div className="check-history">
            <ol>
              {runs.map((row) => {
                const statusKey = row.status ?? "";
                const kindKey = row.kind ?? "";
                const statusLabel = statusKey
                  ? (UPDATE_STATUS[statusKey]?.label ?? escapeControl(statusKey))
                  : "Unknown";
                const kindLabel = kindKey ? (UPDATE_KIND[kindKey]?.label ?? escapeControl(kindKey)) : "Update";
                const gLabel = gateLabel(row.gate);
                const when = runTimestamp(row);
                const expanded = selectedRunId === row.id;
                return (
                  <li key={row.id}>
                    <div className="row run-row">
                      <span>
                        <strong>#{row.id}</strong> · {kindLabel}
                        {when ? <> · {timestamp(when)}</> : null}
                      </span>
                      <span className="run-row-end">
                        <State tone={runStatusTone(statusKey)}>{statusLabel}</State>
                        <button
                          type="button"
                          className="text-link"
                          aria-expanded={expanded}
                          aria-label={`Details for run #${row.id}`}
                          onClick={() => onSelectRun(expanded ? null : row.id)}
                        >
                          Details <ChevronDown size={14} aria-hidden />
                        </button>
                      </span>
                    </div>
                    <div className="under">
                      {runCountsLine(row)}
                      {gLabel ? ` · ${gateTerm(row)}: ${gLabel}` : ""}
                    </div>
                    {row.error && <div className="under">{escapeControl(row.error)}</div>}
                    {expanded && (
                      <FeedRunDetailPanel
                        feedId={feedId}
                        runId={row.id}
                        reveal={askedFor === row.id}
                        onClose={() => onSelectRun(null)}
                      />
                    )}
                  </li>
                );
              })}
            </ol>
            <CursorPagination
              noun="history"
              stack={cursorStack}
              nextCursor={runsQuery.data?.next_cursor}
              onChange={setCursorStack}
            />
          </div>
        )}
      </Section>

    </>
  );
}
