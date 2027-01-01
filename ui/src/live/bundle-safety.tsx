import { useMemo, useRef, useState, type ReactNode } from "react";
import { Layers } from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEntities } from "@/api/queries/entities";
import { useBundleSafetyFindings } from "@/api/queries/lists";
import type { BundleDef, BundleDetail, FeedDef, SafetyCheck, SafetyFinding } from "@/api/types";
import { disabledLabel } from "@/features/feeds/state";
import { SAFETY_CHECK_OVER, SAFETY_CHECK_PENDING, SAFETY_CHECK_STATE, SAFETY_FINDING } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Choice, DisabledMark, FactList, type FactRow, HeaderLink, LinkRow, Note, Section, State } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { CursorPagination, useListPage } from "../../console/table";
import { relativeTime } from "../../console/time";
import { useView } from "../../console/view-state";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";
import { RecordEntry, RecordTable } from "./record-table";
import { ResourceAlertsSection } from "./references";

const FINDINGS_PAGE = 50;
const SAFETY_ALERTS = new Set(["safety_finding", "allow_override", "safety_check_incomplete"]);

type Names = Readonly<{ bundles: ReadonlyMap<string, string>; feeds: ReadonlyMap<string, string>; marks: ReadonlyMap<string, string | undefined>; bundlesRead: boolean; feedsRead: boolean }>;

function namesOf(items: readonly (BundleDef | FeedDef)[] | undefined): ReadonlyMap<string, string> {
  return new Map((items ?? []).flatMap((item) => (item.id ? [[item.id, item.name || item.id] as const] : [])));
}

/** A bundle or feed by name. One that is gone keeps its id and isn't a link. */
function EntityRef({ kind, id, names, go }: Readonly<{ kind: "bundle" | "feed"; id: string; names: Names; go: Go }>) {
  const bundle = kind === "bundle";
  const name = (bundle ? names.bundles : names.feeds).get(id);
  if (name === undefined) {
    const read = bundle ? names.bundlesRead : names.feedsRead;
    return (
      <span>
        {escapeControl(id)}
        {read && <small className="muted"> (deleted {kind})</small>}
      </span>
    );
  }
  const mark = bundle ? undefined : names.marks.get(id);
  const link = bundle ? go.link("bundles", id) : go.link("feeds", id, undefined, "Records");
  return (
    <>
      <a className="text-link" {...link}>
        {escapeControl(name)}
      </a>
      {mark && <DisabledMark>{mark}</DisabledMark>}
    </>
  );
}

function checkStatus(check: SafetyCheck): ReactNode {
  if (check.state === "checked") return check.checked_at ? relativeTime(check.checked_at) : "";
  if (check.state === "pending") return (check.pending && SAFETY_CHECK_PENDING[check.pending]?.label) || "Waiting";
  if (check.over) return `Over ${SAFETY_CHECK_OVER[check.over]?.label ?? check.over} limit (${fmt(check.limit ?? 0)})`;
  return escapeControl(check.reason ?? "Skipped");
}

function checkTone(state: string): string {
  if (state === "checked") return "green";
  return state === "skipped" ? "amber" : "blue";
}

/** One check, named after the bundle at its other end. */
function CheckRow({ check, bundleId, names, go }: Readonly<{ check: SafetyCheck; bundleId: string; names: Names; go: Go }>) {
  const nameOf = (id: string) => escapeControl(names.bundles.get(id) ?? id);
  const blocks = check.unassigned || !check.bundle ? "Unassigned feeds" : nameOf(check.bundle);
  const raisedHere = check.reference === bundleId;
  const blocking = check.unassigned ? null : check.bundle;
  const other = raisedHere ? blocking : check.reference;
  const kind = check.kind === "allow" ? "Allow bundle" : "Reference bundle";
  const label = (
    <span className="related-name">
      {raisedHere ? blocks : nameOf(check.reference)}
      <small>
        {raisedHere ? "Blocks checked against this bundle" : kind}
        {!raisedHere && check.bundle !== bundleId && ` · ${blocks}`}
        {" · "}
        {checkStatus(check)}
      </small>
    </span>
  );
  const state = (
    <State tone={checkTone(check.state)}>{SAFETY_CHECK_STATE[check.state]?.label ?? escapeControl(check.state)}</State>
  );
  if (other && names.bundles.has(other)) {
    return <LinkRow go={go} page="bundles" id={other} label={label} meta={state} icon={<Layers size={16} />} />;
  }
  return (
    <div className="linkrow static">
      <Layers size={16} aria-hidden />
      {label}
      <small>{state}</small>
    </div>
  );
}

function FindingDetails({ finding, bundleId, names, go }: Readonly<{ finding: SafetyFinding; bundleId: string; names: Names; go: Go }>) {
  const ref = (kind: "bundle" | "feed", id: string): ReactNode => <EntityRef kind={kind} id={id} names={names} go={go} />;
  const allow = finding.kind === "allow";
  const rows: FactRow[] = [];
  if (finding.raw) rows.push({ label: "Rule", value: <code>{escapeControl(finding.raw)}</code> });
  if (finding.feed) rows.push({ label: "Blocked by feed", value: ref("feed", finding.feed) });
  if (finding.bundle && finding.bundle !== bundleId) rows.push({ label: "In bundle", value: ref("bundle", finding.bundle) });
  if (finding.by_bundle && finding.by_bundle !== bundleId) {
    rows.push({ label: allow ? "Allowed by" : "Also in", value: ref("bundle", finding.by_bundle) });
  }
  if (finding.by_feed) rows.push({ label: allow ? "Allowing feed" : "Reference feed", value: ref("feed", finding.by_feed) });
  rows.push({ label: "First seen", value: relativeTime(finding.first_seen) });
  if (finding.last_seen !== finding.first_seen) rows.push({ label: "Last seen", value: relativeTime(finding.last_seen) });
  return (
    <>
      <p>{SAFETY_FINDING[finding.kind]?.help}</p>
      <FactList rows={rows} />
    </>
  );
}

type FindingKind = "" | "warn" | "allow";

function SafetyFindings({ bundleId, names, go }: Readonly<{ bundleId: string; names: Names; go: Go }>) {
  const [finding, setFinding] = useView("finding");
  const kind: FindingKind = finding === "warn" || finding === "allow" ? finding : "";
  const [stack, setStack] = useState<string[]>([]);
  const [expanded, setExpanded] = useState<number | null>(null);
  const top = useRef<HTMLDivElement>(null);
  const cursor = stack.at(-1);
  const query = useBundleSafetyFindings(bundleId, {
    limit: FINDINGS_PAGE,
    ...(kind ? { kind } : {}),
    ...(cursor ? { cursor } : {}),
  });
  const items = query.data?.findings.items ?? [];
  const counts = query.data?.counts;
  const total = counts && counts.warn + counts.allow;
  const count = (n: number | undefined) => (n === undefined ? "" : ` (${fmt(n)})`);

  return (
    <div className="feed-records" ref={top}>
      <div className="record-tools safety-tools">
        <h3>Findings</h3>
        {total !== 0 && <Choice
          small
          label="Finding type"
          value={kind}
          onChange={(next) => {
            setFinding(next);
            setStack([]);
          }}
          options={[
            { value: "", label: `All${count(total)}` },
            { value: "warn", label: `On a reference list${count(counts?.warn)}` },
            { value: "allow", label: `Overridden by an allow${count(counts?.allow)}` },
          ]}
        />}
      </div>
      {query.error && (
        <ReadErrorNote
          title="Could not load safety findings"
          error={query.error}
          inCard={items.length === 0}
          onRetry={() => void query.refetch()}
        />
      )}
      <div className="grid-scroll">
        {items.length > 0 && (
          <RecordTable label="Safety findings" columns={["Blocked name", "Finding"]} expandable>
            {items.map((finding) => (
              <RecordEntry
                key={finding.id}
                text={escapeControl(finding.value)}
                detail={finding.feed && escapeControl(names.feeds.get(finding.feed) ?? finding.feed)}
                status={finding.kind === "allow" ? "Overridden" : "Reference"}
                tone={finding.kind === "allow" ? "blue" : "amber"}
                open={expanded === finding.id}
                onToggle={() => setExpanded(expanded === finding.id ? null : finding.id)}
              >
                <FindingDetails finding={finding} bundleId={bundleId} names={names} go={go} />
              </RecordEntry>
            ))}
          </RecordTable>
        )}
        {query.isPending && <Loading layout="list">Loading safety findings…</Loading>}
        {query.isSuccess && items.length === 0 && <p className="log-empty">No open findings.</p>}
      </div>
      <CursorPagination
        noun="findings"
        always
        stack={stack}
        nextCursor={query.data?.findings.next_cursor}
        shown={query.isSuccess ? items.length : undefined}
        onChange={(next) => {
          setStack(next);
          top.current?.scrollIntoView({ block: "start" });
        }}
      />
    </div>
  );
}

export function BundleSafetyTab({ bundleId, detail, error, onRetry, go }: Readonly<{ bundleId: string; detail: BundleDetail | undefined; error: unknown; onRetry: () => void; go: Go }>) {
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const alerts = useBundleSafetyFindings(bundleId, { limit: FINDINGS_PAGE }).data?.alerts ?? [];
  const providers = useEntities("feed-providers").data;
  const names = useMemo<Names>(
    () => ({
      bundles: namesOf(bundlesQuery.data),
      feeds: namesOf(feedsQuery.data),
      marks: new Map(feedsQuery.data?.map((f) => [f.id ?? "", disabledLabel(f, providers)])),
      bundlesRead: bundlesQuery.isSuccess,
      feedsRead: feedsQuery.isSuccess,
    }),
    [bundlesQuery.data, bundlesQuery.isSuccess, feedsQuery.data, feedsQuery.isSuccess, providers],
  );
  const checks = detail?.safety_checks ?? [];
  const checkPage = useListPage(checks, "checks");
  return (
    <>
      <Section title="Checks" action={<HeaderLink link={go.link("settings", "safety")} label="Safety settings" />}>
        {checks.some((c) => c.state === "skipped") && (
          <Note severity="warning" title="Safety check incomplete">
            <p>At least one bundle could not be compared, so findings may be missing. Each check below says why.</p>
          </Note>
        )}
        {Boolean(error) && <ReadErrorNote title="Could not load safety checks" error={error} inCard={!detail} onRetry={onRetry} />}
        {!detail && !error && <Loading>Loading safety checks…</Loading>}
        {detail && checks.length === 0 && <p className="muted">No safety checks apply to this bundle.</p>}
        {checkPage.items.map((check) => (
          <CheckRow
            key={`${check.bundle ?? "unassigned"}:${check.reference}:${check.kind}`}
            check={check}
            bundleId={bundleId}
            names={names}
            go={go}
          />
        ))}
        {checkPage.pager}
      </Section>
      <ResourceAlertsSection alerts={alerts.filter((a) => SAFETY_ALERTS.has(a.kind))} go={go} title="Safety alerts" />
      <SafetyFindings key={bundleId} bundleId={bundleId} names={names} go={go} />
    </>
  );
}

/** On Overview: how the checks stand, and the way to their tab. */
export function BundleSafetySummary({ bundleId, detail, go }: Readonly<{ bundleId: string; detail: BundleDetail | undefined; go: Go }>) {
  const { data, error, refetch } = useBundleSafetyFindings(bundleId, { limit: FINDINGS_PAGE });
  const checks = detail?.safety_checks ?? [];
  const open = data ? data.counts.warn + data.counts.allow : 0;
  if (checks.length === 0 && open === 0 && !error) return null;
  const unfinished = checks.find((c) => c.state === "skipped") ?? checks.find((c) => c.state === "pending");
  const state = unfinished?.state ?? "checked";
  return (
    <Section
      title="Safety checks"
      action={<HeaderLink link={go.link("bundles", bundleId, undefined, "Safety")} label="View findings" />}
    >
      {error && <ReadErrorNote title="Could not load safety findings" error={error} inCard onRetry={() => void refetch()} />}
      <FactList
        rows={[
          ...(checks.length > 0
            ? [{ label: "Status", value: <State tone={checkTone(state)}>{SAFETY_CHECK_STATE[state]?.label ?? escapeControl(state)}</State> }]
            : []),
          ...(data
            ? [
                { label: "On a reference list", value: fmt(data.counts.warn) },
                { label: "Overridden by an allow", value: fmt(data.counts.allow) },
              ]
            : []),
        ]}
      />
    </Section>
  );
}

/** Open alerts about the bundle itself. Those of its safety checks are on the Safety tab. */
export function BundleAlerts({ bundleId, go }: Readonly<{ bundleId: string; go: Go }>) {
  const alerts = (useOpenAlerts().data ?? []).filter((a) => a.bundle === bundleId && !SAFETY_ALERTS.has(a.kind));
  return <ResourceAlertsSection alerts={alerts} go={go} title="Open alerts" />;
}
