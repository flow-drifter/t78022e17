import { type ReactNode } from "react";
import {
  FolderGit2,
  KeyRound,
  Layers,
  List,
  Router,
  Settings,
  ShieldAlert,
} from "lucide-react";
import { ApiError } from "@/api/errors";
import type { EntityKind } from "@/api/entities";
import { useEntities } from "@/api/queries/entities";
import { useBundleSafetyFindings, useFeedStatus } from "@/api/queries/lists";
import type { Alert, AlertKindView, BundleDef, EdgeView, FeedStatus, ProfileDef } from "@/api/types";
import { ruleFor, ruleSafe } from "@/features/bundles/rule";
import { underZone } from "@/features/check/preview";
import { WINDOW_SECONDS } from "@/features/diagnostics/search";
import { stageText } from "@/features/queries/reason";
import { displayText } from "@/lib/defang";
import { formatBytes } from "@/lib/format";
import { isIpAddress } from "@/lib/ip";
import { UPDATE_GATE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  FactList,
  type FactRow,
  HeaderLink,
  LinkRow,
  Note,
  Section,
  State,
} from "../../console/primitives";
import { CopyValue } from "../../console/copy";
import { fmt, type Go, type LiveFilters, type Page } from "../../console/routes";
import { timestamp } from "../../console/time";
import { Loading } from "./loading";
import { BundleCancellations, CAUSES } from "./alert-cancellations";
import { PublicSuffixGuardrail } from "./alert-public-suffixes";
import { FeedPendingReviewActions, FeedPendingUpdateBanner, TypeChangeSummaryList } from "./feed-history";
import { asRecord, numField, strArrayField } from "./helpers";
import {
  LivePermanentRule,
  type PermanentRuleLogContext,
  type PermanentRuleTargetChoice,
} from "./permanent-rule";
import { EntityName, useNamed } from "./entity-name";
import { ReadErrorNote } from "./read-note";

type PendingUpdate = NonNullable<FeedStatus["pending_update"]>;

const POLICY_OPTION_LABELS: Record<string, string> = {
  redirects: "Redirects",
  client_rules: "Client rules",
  browser_changes: "Browser changes",
};

const MAX_DISPLAY_SAMPLES = 10;

export function strVal(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined;
}

export function boolVal(obj: Record<string, unknown>, key: string): boolean | undefined {
  const v = obj[key];
  return typeof v === "boolean" ? v : undefined;
}

export function objArray(obj: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const v = obj[key];
  return Array.isArray(v)
    ? v.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object" && !Array.isArray(x))
    : [];
}

export function formatZoneDisplay(zone: string | undefined, flagged: ReadonlySet<string>): string | undefined {
  if (!zone) return undefined;
  if (zone === ".") return ". (root zone)";
  return displayText(zone, flagged);
}

export function formatAlertEdgeName(edges: EdgeView[] | undefined, edgeId: string): string {
  const edge = edges?.find((e) => e.id === edgeId);
  return escapeControl(edge?.name || edgeId);
}

export function VerifiedEntityRow({
  kind,
  id,
  page,
  meta,
  tab,
  fallbackName,
  icon,
  go,
}: Readonly<{
  kind: EntityKind;
  id: string;
  page: Page;
  meta: string;
  tab?: NonNullable<Parameters<Go>[3]>;
  fallbackName?: string;
  icon: ReactNode;
  go: Go;
}>) {
  const { query, found } = useNamed(kind, id);

  if (query.isSuccess && !found) {
    return (
      <Note title={`${meta} · ${escapeControl(fallbackName || id)}`}>
        <p>This {meta.toLowerCase()} is no longer present in Picket.</p>
      </Note>
    );
  }

  const name = found?.name || fallbackName;
  const label = !name && query.isPending ? <Loading layout="text">Loading name…</Loading> : escapeControl(name || id);
  return <LinkRow go={go} page={page} id={id} tab={tab} label={label} meta={meta} disabled={found?.enabled === false} icon={icon} />;
}

/** The range that the logs need to reach back to the alert's first time. */
export function alertLogRange(alert: Alert): LiveFilters | undefined {
  const age = (Date.now() - Date.parse(alert.first_seen)) / 1000;
  if (age > WINDOW_SECONDS["72h"]) return { window: "all" };
  return age > WINDOW_SECONDS["24h"] ? { window: "72h" } : undefined;
}

export function AlertLogsLink({ go, alert, search }: Readonly<{ go: Go; alert: Alert; search: string }>) {
  return (
    <HeaderLink
      link={go.link("diagnostics", "core", search, undefined, undefined, alertLogRange(alert))}
      label="View logs"
    />
  );
}

/** Nothing of its state while the gateways couldn't be read. */
function gatewayMeta(edge: EdgeView | undefined): string {
  if (!edge) return "Gateway";
  return edge.status?.online ? "Gateway · Online" : "Gateway · Offline";
}

export function AlertGatewayRow({
  edgeId,
  edges,
  go,
}: Readonly<{
  edgeId: string;
  edges: EdgeView[] | undefined;
  go: Go;
}>) {
  const edge = edges?.find((e) => e.id === edgeId);
  if (edges !== undefined && !edge) {
    return (
      <Note title={`Gateway · ${escapeControl(edgeId)}`}>
        <p>This gateway has been removed from Picket.</p>
      </Note>
    );
  }
  return (
    <LinkRow
      go={go}
      page="unifi"
      id={edgeId}
      label={formatAlertEdgeName(edges, edgeId)}
      meta={gatewayMeta(edge)}
      icon={<Router size={16} />}
    />
  );
}

export function ResolutionHint({ kindInfo }: Readonly<{ kindInfo: AlertKindView | undefined }>) {
  if (!kindInfo) return null;
  if (kindInfo.resolves.how === "by_hand") {
    return <p>Resolves manually after review. A later matching event can reopen it.</p>;
  }
  if (kindInfo.resolves.when) {
    return <p>Automatic recovery: {escapeControl(kindInfo.resolves.when)}</p>;
  }
  return null;
}

function BoundedSamples({
  title,
  items,
  total,
  flagged,
}: Readonly<{
  title: string;
  items: readonly string[];
  total?: number;
  flagged?: ReadonlySet<string>;
}>) {
  if (items.length === 0) return null;
  const shown = items.slice(0, MAX_DISPLAY_SAMPLES);
  const effectiveTotal = total !== undefined && total > items.length ? total : items.length;
  const countLabel =
    effectiveTotal > shown.length
      ? `Showing ${fmt(shown.length)} of ${fmt(effectiveTotal)}`
      : `${fmt(shown.length)} recorded`;
  return (
    <div className="run-detail-block">
      <strong>
        {title} ({countLabel})
      </strong>
      <ul className="sample-list">
        {shown.map((entry, idx) => (
          <li key={`${entry}-${idx}`}>
            <code>{flagged ? displayText(entry, flagged) : escapeControl(entry)}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

function parsePendingUpdate(raw: unknown): PendingUpdate | undefined {
  const rec = asRecord(raw);
  if (typeof rec.run !== "number" || typeof rec.status !== "string") return undefined;
  if (!Array.isArray(rec.changes) || !Array.isArray(rec.actions)) return undefined;
  if (!rec.next || typeof rec.next !== "object") return undefined;
  return rec as unknown as PendingUpdate;
}

function pendingMatchesAlert(
  livePending: PendingUpdate | null | undefined,
  alertRun: number | undefined,
  recordedPending: PendingUpdate | undefined,
): livePending is PendingUpdate {
  if (!livePending || alertRun === undefined || !recordedPending) return false;
  if (livePending.run !== alertRun) return false;
  if ((livePending.blob ?? null) !== (recordedPending.blob ?? null)) return false;
  if (livePending.actions.includes("accept") && !recordedPending.blob) return false;
  return true;
}

function feedGateLabel(gate: string | undefined): string | undefined {
  if (!gate) return undefined;
  return UPDATE_GATE[gate]?.label ?? escapeControl(gate);
}

function feedOutcomeLabel(status: string | undefined): string | undefined {
  if (status === "held") return "Held";
  if (status === "rejected") return "Rejected";
  return status ? escapeControl(status) : undefined;
}

function buildFeedHeldFacts(
  feedLabel: string | undefined,
  runId: number | undefined,
  status: string | undefined,
  gate: string | undefined,
  reason: string | undefined,
): FactRow[] {
  const rows: FactRow[] = [];
  if (feedLabel) rows.push({ label: "Feed", value: escapeControl(feedLabel) });
  if (runId !== undefined) rows.push({ label: "Run", value: `#${fmt(runId)}` });
  const outcome = feedOutcomeLabel(status);
  if (outcome) rows.push({ label: "Outcome", value: outcome });
  const gateText = feedGateLabel(gate);
  if (gateText) rows.push({ label: "Gate", value: gateText });
  if (reason) rows.push({ label: "Reason", value: escapeControl(reason) });
  return rows;
}

function FeedHeldPendingMismatchNotice({
  runId,
  livePending,
  recordedPending,
}: Readonly<{
  runId: number | undefined;
  livePending: PendingUpdate;
  recordedPending: PendingUpdate | undefined;
}>) {
  if (!recordedPending) {
    return (
      <Note title="Review on feed page">
        <p>
          This alert did not record a pending update snapshot, so inline actions are disabled. Review the live pending
          update on the feed page.
        </p>
      </Note>
    );
  }
  const runDesc = runId !== undefined ? `Run #${fmt(runId)}` : "This recorded update";
  const sameRunDifferentBlob = runId !== undefined && livePending.run === runId;
  const currentDesc = sameRunDifferentBlob
    ? "a different content revision is now pending"
    : `run #${fmt(livePending.run)} is currently ${escapeControl(livePending.status)}`;
  return (
    <Note severity="warning" title="Update superseded">
      <p>
        {runDesc} is no longer the pending update on this feed ({currentDesc}). Review the newer update on the feed
        page so this alert does not act on a different run.
      </p>
    </Note>
  );
}

function FeedHeldStatusNotice({
  feedId,
  runId,
  statusQuery,
  recordedPending,
  matchesLive,
}: Readonly<{
  feedId: string | undefined;
  runId: number | undefined;
  statusQuery: ReturnType<typeof useFeedStatus>;
  recordedPending: PendingUpdate | undefined;
  matchesLive: boolean;
}>) {
  if (!feedId) {
    return (
      <Note title="Feed unavailable">
        <p>This alert does not identify a feed, so review actions are unavailable.</p>
      </Note>
    );
  }
  if (statusQuery.isPending) {
    return <Loading layout="text">Checking whether run {runId !== undefined ? `#${fmt(runId)}` : ""} is still pending…</Loading>;
  }
  if (statusQuery.error instanceof ApiError && statusQuery.error.status === 404) {
    return (
      <Note title="Feed no longer exists">
        <p>
          Feed {escapeControl(feedId)} has been removed from Picket; this recorded update can no longer be accepted or
          discarded.
        </p>
      </Note>
    );
  }
  if (statusQuery.error) {
    return (
      <ReadErrorNote
        title="Could not check current feed status"
        error={statusQuery.error}
        onRetry={() => void statusQuery.refetch()}
      />
    );
  }
  if (matchesLive) return null;
  const livePending = statusQuery.data.pending_update;
  if (livePending) {
    return (
      <FeedHeldPendingMismatchNotice runId={runId} livePending={livePending} recordedPending={recordedPending} />
    );
  }
  const runDesc = runId !== undefined ? `Run #${fmt(runId)}` : "This recorded update";
  return (
    <Note title="No longer pending">
      <p>{runDesc} is no longer pending on this feed (it was already accepted, discarded, or cleared).</p>
    </Note>
  );
}

/** The update that the alert is about, and whether it still waits on its feed. */
function useHeldUpdate(alert: Alert) {
  const d = asRecord(alert.details);
  const feedId = alert.feed ?? strVal(d, "feed");
  const recordedPending = parsePendingUpdate(d.pending_update);
  const runId = numField(d, "run") ?? recordedPending?.run;
  const statusQuery = useFeedStatus(feedId);
  const livePending = statusQuery.isSuccess ? statusQuery.data.pending_update : undefined;
  const waiting = pendingMatchesAlert(livePending, runId, recordedPending) ? livePending : undefined;
  return { feedId, recordedPending, runId, statusQuery, waiting };
}

/** What can be done with the update of a `feed_held` alert while it waits. */
export function FeedHeldAlertActions({ alert, onError }: Readonly<{ alert: Alert; onError: (message: string) => void }>) {
  const { feedId, statusQuery, waiting } = useHeldUpdate(alert);
  if (!waiting || !feedId) return null;
  return (
    <FeedPendingReviewActions
      feedId={feedId}
      feedLabel={statusQuery.data?.name || feedId}
      pending={waiting}
      onError={onError}
    />
  );
}

export function FeedHeldAlertSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const { feedId, recordedPending, runId, statusQuery, waiting } = useHeldUpdate(alert);
  const recordedStatus = strVal(d, "status") ?? recordedPending?.status;
  const recordedGate = strVal(d, "gate") ?? recordedPending?.gate ?? undefined;
  const recordedReason = strVal(d, "reason") ?? recordedPending?.reason ?? undefined;

  const feedDeleted = statusQuery.error instanceof ApiError && statusQuery.error.status === 404;
  const feedLabel = statusQuery.data?.name || feedId;

  const facts = buildFeedHeldFacts(feedLabel, runId, recordedStatus, recordedGate, recordedReason);
  const sectionTitle = recordedStatus === "rejected" ? "Rejected feed update" : "Held feed update";

  return (
    <>
      {waiting && feedId && (
        <FeedPendingUpdateBanner feedId={feedId} pending={waiting} relatedAlertId={undefined} go={go} />
      )}

      <FeedHeldStatusNotice
        feedId={feedId}
        runId={runId}
        statusQuery={statusQuery}
        recordedPending={recordedPending}
        matchesLive={waiting !== undefined}
      />

      <Section
        title={sectionTitle}
        action={
          <AlertLogsLink go={go} alert={alert} search={feedId ?? ""} />
        }
      >
        <FactList rows={facts} />
        {!waiting && recordedPending && recordedPending.changes.length > 0 && (
          <TypeChangeSummaryList changes={recordedPending.changes} />
        )}
        {!waiting && recordedPending?.parse && (recordedPending.parse.errors ?? 0) > 0 && (
          <p className="under">
            Recorded parse errors: {fmt(recordedPending.parse.errors ?? 0)} unreadable
            {recordedPending.parse.rule_lines !== undefined
              ? ` of ${fmt(recordedPending.parse.rule_lines)} rule lines`
              : ""}
            .
          </p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>

      {feedId && !feedDeleted && (
        <Section title="Related">
          <LinkRow
            go={go}
            page="feeds"
            id={feedId}
            label={escapeControl(feedLabel || feedId)}
            meta="Feed"
            disabled={statusQuery.data?.enabled === false}
            icon={<List size={16} />}
          />
        </Section>
      )}
    </>
  );
}

function policyDropSampleText(sample: Record<string, unknown>, flagged: ReadonlySet<string>): string {
  const line = numField(sample, "line") ?? numField(sample, "line_no");
  const option = strVal(sample, "option");
  const raw = strVal(sample, "text") ?? strVal(sample, "rule") ?? strVal(sample, "raw");
  const parts: string[] = [];
  if (line !== undefined) parts.push(`Line ${fmt(line)}`);
  if (option) parts.push(POLICY_OPTION_LABELS[option] ?? escapeControl(option));
  if (raw) parts.push(displayText(raw, flagged));
  return parts.join(" · ");
}

function formatRuleSampleItems(
  rawSamples: unknown,
  flagged: ReadonlySet<string>,
): string[] {
  if (!Array.isArray(rawSamples)) return [];
  const out: string[] = [];
  for (const item of rawSamples) {
    if (typeof item === "string" && item.length > 0) {
      out.push(displayText(item, flagged));
    } else if (item && typeof item === "object" && !Array.isArray(item)) {
      const formatted = policyDropSampleText(item as Record<string, unknown>, flagged);
      if (formatted) out.push(formatted);
    }
  }
  return out;
}

/** Rules that an update brought and left off, because an own list blocks the name (`picket_rules_off`). */
export function PicketRulesOffSection({
  alert,
  kindInfo,
  go,
}: Readonly<{ alert: Alert; kindInfo: AlertKindView | undefined; go: Go }>) {
  const listed = asRecord(alert.details).rules;
  const rules = (Array.isArray(listed) ? listed : []).map(asRecord);
  const own = [...new Set(rules.flatMap((r) => strVal(r, "feed") ?? []))];
  return (
    <>
      <Section title="New Picket rules that are off">
        <p>
          An update added these names to the ones Picket allows. Allowing a name overrides every block, so each rule stays off until you
          decide. To keep it off, resolve this alert.
        </p>
        <FactList
          rows={rules.map((r) => ({
            label: escapeControl(strVal(r, "name") ?? ""),
            value: strVal(r, "why") === "blocked" ? "You block it" : "Your list may block it",
          }))}
        />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        {alert.feed && (
          <VerifiedEntityRow kind="feeds" id={alert.feed} page="feeds" tab="Records" meta="Picket’s list" icon={<List size={16} />} go={go} />
        )}
        {own.map((id) => (
          <VerifiedEntityRow key={id} kind="feeds" id={id} page="feeds" tab="Records" meta="Your list" icon={<List size={16} />} go={go} />
        ))}
      </Section>
    </>
  );
}

export function FeedRulesDroppedSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const feedId = alert.feed ?? strVal(d, "feed");
  const runId = numField(d, "run");
  const byOption = asRecord(d.new_by_option);
  const optionEntries = Object.entries(byOption).filter(([, v]) => typeof v === "number" && v > 0);
  const samples = formatRuleSampleItems(d.samples, flagged);

  const facts: FactRow[] = [];
  if (runId !== undefined) facts.push({ label: "Run", value: `#${fmt(runId)}` });
  for (const [opt, count] of optionEntries) {
    facts.push({ label: POLICY_OPTION_LABELS[opt] ?? escapeControl(opt), value: `${fmt(count as number)} dropped` });
  }
  if (facts.length === 0) facts.push({ label: "Policy drops", value: "Details not recorded" });

  return (
    <>
      <Section
        title="Rules dropped by feed policy"
        action={
          <AlertLogsLink go={go} alert={alert} search={feedId ?? ""} />
        }
      >
        <FactList rows={facts} />
        <BoundedSamples title="Dropped rule samples" items={samples} />
        <p>
          Review the feed's rule policy in Settings to confirm whether these rules should stay dropped or be enabled.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {(feedId || alert.feed_provider) && (
        <Section title="Related">
          {feedId && (
            <VerifiedEntityRow kind="feeds" id={feedId} page="feeds" tab="Settings" meta="Feed policy" icon={<List size={16} />} go={go} />
          )}
          {alert.feed_provider && (
            <VerifiedEntityRow
              kind="feed-providers"
              id={alert.feed_provider}
              page="providers"
              meta="Feed provider"
              icon={<FolderGit2 size={16} />}
              go={go}
            />
          )}
        </Section>
      )}
    </>
  );
}

export function FeedRedirectAddedSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const feedId = alert.feed ?? strVal(d, "feed");
  const runId = numField(d, "run");
  const added = numField(d, "added");
  const samples = formatRuleSampleItems(d.samples, flagged);

  const facts: FactRow[] = [];
  if (runId !== undefined) facts.push({ label: "Run", value: `#${fmt(runId)}` });
  if (added !== undefined) facts.push({ label: "Redirects added", value: fmt(added) });
  if (facts.length === 0) facts.push({ label: "Redirects", value: "Details not recorded" });

  return (
    <>
      <Section
        title="Redirect rules added to feed"
        action={
          <AlertLogsLink go={go} alert={alert} search={feedId ?? ""} />
        }
      >
        <FactList rows={facts} />
        <BoundedSamples title="Redirect rule samples" items={samples} total={added} />
        <p>
          Verify that the redirected destinations belong to this feed's intended purpose before resolving this alert.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {(feedId || alert.feed_provider) && (
        <Section title="Related">
          {feedId && (
            <VerifiedEntityRow kind="feeds" id={feedId} page="feeds" meta="Feed" icon={<List size={16} />} go={go} />
          )}
          {alert.feed_provider && (
            <VerifiedEntityRow
              kind="feed-providers"
              id={alert.feed_provider}
              page="providers"
              meta="Feed provider"
              icon={<FolderGit2 size={16} />}
              go={go}
            />
          )}
        </Section>
      )}
    </>
  );
}

function broadScopeLabel(scope: string | undefined): string | undefined {
  if (scope === "everyone") return "All devices";
  if (scope === "selected_audience") return "Selected audience ($client / $ctag)";
  return scope ? escapeControl(scope) : undefined;
}

/** The bundle, the feed and the profile an alert is about, as far as it names them. */
function RelatedPolicyItems({
  bundleId,
  feedId,
  profileId,
  go,
}: Readonly<{ bundleId?: string; feedId?: string; profileId?: string; go: Go }>) {
  if (!bundleId && !feedId && !profileId) return null;
  return (
    <Section title="Related">
      {bundleId && (
        <VerifiedEntityRow kind="bundles" id={bundleId} page="bundles" meta="Bundle" icon={<Layers size={16} />} go={go} />
      )}
      {feedId && (
        <VerifiedEntityRow kind="feeds" id={feedId} page="feeds" meta="Feed" icon={<List size={16} />} go={go} />
      )}
      {profileId && (
        <VerifiedEntityRow kind="profiles" id={profileId} page="profiles" meta="Profile" icon={<Settings size={16} />} go={go} />
      )}
    </Section>
  );
}

export function BroadRuleSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const bundleId = alert.bundle ?? strVal(d, "bundle");
  const feedId = alert.feed ?? strVal(d, "feed");
  const scope = broadScopeLabel(strVal(d, "scope"));
  const rule = strVal(d, "rule");
  const line = numField(d, "line");
  const note = strVal(d, "note");
  const isAllow = alert.kind === "broad_allow";

  const facts: FactRow[] = [];
  if (scope) facts.push({ label: "Scope", value: scope });
  if (rule) facts.push({ label: "Rule", value: <code>{displayText(rule, flagged)}</code> });
  if (line !== undefined) facts.push({ label: "Line", value: fmt(line) });
  if (facts.length === 0) {
    facts.push({ label: "Finding", value: isAllow ? "Broad allow rule" : "Broad block rule" });
  }

  return (
    <>
      <Section
        title={isAllow ? "Broad allow rule" : "Broad block rule"}
        action={
          <AlertLogsLink go={go} alert={alert} search={bundleId || feedId || ""} />
        }
      >
        <FactList rows={facts} />
        {note && <p>{escapeControl(note)}</p>}
        <p>
          {isAllow
            ? "Inspect the feed rule and bundle to ensure this allow rule does not bypass intended blocks."
            : "Inspect the feed rule and bundle to confirm whether blocking this broadly is intentional."}
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <RelatedPolicyItems bundleId={bundleId} feedId={feedId} go={go} />
    </>
  );
}

export function UiAuthFailuresSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const ip = strVal(d, "ip");
  const failures = numField(d, "failures");
  const windowLabel = strVal(d, "window");

  const facts: FactRow[] = [];
  if (ip) facts.push({ label: "Source address", value: <code>{escapeControl(ip)}</code> });
  if (failures !== undefined) facts.push({ label: "Failed attempts", value: fmt(failures) });
  if (windowLabel) facts.push({ label: "Window", value: escapeControl(windowLabel) });
  facts.push({ label: "Occurrences", value: fmt(alert.count) });

  return (
    <>
      <Section
        title="Repeated UI sign-in failures"
        action={
          <AlertLogsLink go={go} alert={alert} search={ip ?? ""} />
        }
      >
        <FactList rows={facts} />
        <p>
          Confirm whether sign-in attempts from this address were expected, inspect Core logs, and rotate the admin
          password or review session limits if unauthorized access was attempted.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        <LinkRow
          go={go}
          page="admin"
          label="Administration · Password & sessions"
          meta="Administration"
          icon={<KeyRound size={16} />}
        />
      </Section>
    </>
  );
}

export function EdgeKeyMismatchSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strVal(d, "edge");
  const claimedName = strVal(d, "claimed_name");
  const keyFp = strVal(d, "key");
  const addr = strVal(d, "addr");

  const facts: FactRow[] = [];
  if (claimedName) facts.push({ label: "Claimed gateway name", value: escapeControl(claimedName) });
  if (keyFp) facts.push({ label: "Presented key", value: <CopyValue label="Copy key fingerprint" value={keyFp} /> });
  if (addr) facts.push({ label: "Source address", value: <code>{escapeControl(addr)}</code> });
  if (edgeId) facts.push({ label: "Registered gateway", value: formatAlertEdgeName(edges, edgeId) });

  return (
    <>
      <Section
        title="Gateway key mismatch"
        action={
          <AlertLogsLink go={go} alert={alert} search={edgeId ?? claimedName ?? ""} />
        }
      >
        <FactList rows={facts} />
        <p>
          Verify whether this gateway was freshly reinstalled or replaced. If not, another host presented a different
          client key claiming this gateway's name.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {edgeId && (
        <Section title="Related">
          <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />
        </Section>
      )}
    </>
  );
}

export function UpstreamInvalidSpikeSection({
  alert,
  edges,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strVal(d, "edge");
  const invalid = numField(d, "invalid");
  const misses = numField(d, "misses");

  const facts: FactRow[] = [];
  if (edgeId) facts.push({ label: "Gateway", value: formatAlertEdgeName(edges, edgeId) });
  if (invalid !== undefined) facts.push({ label: "Invalid upstream answers", value: fmt(invalid) });
  if (misses !== undefined) facts.push({ label: "Cache misses", value: fmt(misses) });
  if (invalid !== undefined && misses !== undefined && misses > 0) {
    facts.push({ label: "Invalid share", value: `${((invalid / misses) * 100).toFixed(2)}%` });
  }

  return (
    <>
      <Section
        title="Invalid upstream answers spike"
        action={
          <AlertLogsLink go={go} alert={alert} search={edgeId ?? ""} />
        }
      >
        <FactList rows={facts} />
        <p>
          Upstream servers returned malformed or mismatched DNS responses above the 1% threshold. Inspect gateway logs
          and upstream health to identify the affected server.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        {edgeId && <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />}
        <LinkRow go={go} page="upstreams" label="Upstreams" meta="Configuration" icon={<Settings size={16} />} />
      </Section>
    </>
  );
}

function buildTransitionFacts(
  d: Record<string, unknown>,
  edgeId: string | undefined,
  edges: EdgeView[] | undefined,
  isFalseAllow: boolean,
): FactRow[] {
  const countKey = isFalseAllow ? "false_allows" : "false_blocks";
  const findingCount = numField(d, countKey);
  const checked = numField(d, "checked");
  const determined = numField(d, "determined");
  const indeterminate = numField(d, "indeterminate");
  const notKept = numField(d, "not_kept");
  const facts: FactRow[] = [];
  if (edgeId) facts.push({ label: "Gateway", value: formatAlertEdgeName(edges, edgeId) });
  if (findingCount !== undefined) {
    facts.push({ label: isFalseAllow ? "False allows" : "False blocks", value: fmt(findingCount) });
  }
  if (checked !== undefined) facts.push({ label: "Queries checked", value: fmt(checked) });
  if (determined !== undefined) facts.push({ label: "Determined", value: fmt(determined) });
  if (indeterminate !== undefined) facts.push({ label: "Indeterminate", value: fmt(indeterminate) });
  if (notKept !== undefined && notKept > 0) facts.push({ label: "Not retained in log", value: fmt(notKept) });
  return facts;
}

function buildTransitionWindowFacts(d: Record<string, unknown>): FactRow[] {
  const windowKind = strVal(d, "window_kind");
  const closeReason = strVal(d, "close_reason");
  const startedAt = strVal(d, "started_at");
  const closedAt = strVal(d, "closed_at");
  const mixedState = boolVal(d, "mixed_state");
  const facts: FactRow[] = [];
  if (windowKind) facts.push({ label: "Transition window", value: escapeControl(windowKind) });
  if (closeReason) facts.push({ label: "Window status", value: escapeControl(closeReason) });
  if (mixedState) facts.push({ label: "Mixed state", value: "Yes — leftover revisions served during transition" });
  if (startedAt) facts.push({ label: "Window started", value: timestamp(startedAt) });
  if (closedAt) facts.push({ label: "Window closed", value: timestamp(closedAt) });
  return facts;
}

export function TransitionFindingSection({
  alert,
  edges,
  kindInfo,
  keepsEvidence,
  go,
}: Readonly<{
  alert: Alert;
  edges: EdgeView[] | undefined;
  kindInfo: AlertKindView | undefined;
  keepsEvidence: boolean;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const edgeId = alert.edge ?? strVal(d, "edge");
  const isFalseAllow = alert.kind === "transition_false_allow";
  const leftovers = strArrayField(d, "leftover_revisions");
  const facts = [...buildTransitionFacts(d, edgeId, edges, isFalseAllow), ...buildTransitionWindowFacts(d)];

  return (
    <>
      <Section
        title={isFalseAllow ? "False allows during activation transition" : "False blocks during activation transition"}
        action={
          <AlertLogsLink go={go} alert={alert} search={edgeId ?? ""} />
        }
      >
        <FactList rows={facts} />
        <BoundedSamples title="Leftover revisions" items={leftovers} />
        {keepsEvidence && (
          <p>Preserved query copies for this transition window are available in the Recorded evidence tab.</p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {edgeId && (
        <Section title="Related">
          <AlertGatewayRow edgeId={edgeId} edges={edges} go={go} />
        </Section>
      )}
    </>
  );
}

function buildFeedAddedFacts(
  d: Record<string, unknown>,
  isLimitReached: boolean,
  skippedTotal: number | undefined,
  sampleLength: number,
): FactRow[] {
  const facts: FactRow[] = [];
  const file = strVal(d, "file");
  if (file) facts.push({ label: "File", value: <code>{escapeControl(file)}</code> });
  if (isLimitReached) {
    const feedsInUse = numField(d, "feeds");
    const limit = numField(d, "limit");
    if (feedsInUse !== undefined && limit !== undefined) {
      facts.push({ label: "Feeds in use", value: `${fmt(feedsInUse)} of ${fmt(limit)}` });
    }
  }
  if (skippedTotal !== undefined) {
    facts.push({ label: "Skipped files (total)", value: fmt(skippedTotal) });
  }
  if (sampleLength > 0 && skippedTotal !== undefined && skippedTotal !== sampleLength) {
    facts.push({ label: "Recorded sample size", value: `${fmt(sampleLength)} of ${fmt(skippedTotal)}` });
  }
  return facts;
}

function feedAddedHeading(isLimitReached: boolean, hasSkipped: boolean): string {
  if (isLimitReached) return "Feed limit reached";
  return hasSkipped ? "Provider files skipped at limit" : "New feed added";
}

function ProviderFilesLinkRow({
  providerId,
  isFeedAdded,
  hasSkipped,
  go,
}: Readonly<{
  providerId: string;
  isFeedAdded: boolean;
  hasSkipped: boolean;
  go: Go;
}>) {
  const query = useEntities("feed-providers");
  const found = query.data?.find((item) => item.id === providerId);
  if (query.isSuccess && !found) {
    return (
      <Note title={`Feed provider · ${escapeControl(providerId)}`}>
        <p>This feed provider is no longer present in Picket.</p>
      </Note>
    );
  }
  const label = escapeControl(found?.name || providerId);
  const showFilesLink = isFeedAdded || hasSkipped;
  const filesLabel = hasSkipped ? `Review skipped files · ${label}` : "Review discovered feeds";
  const filesMeta = hasSkipped ? "Provider · Files" : "Provider Files";
  return (
    <>
      <LinkRow go={go} page="providers" id={providerId} label={label} meta="Feed provider" disabled={found?.enabled === false} icon={<FolderGit2 size={16} />} />
      {showFilesLink && (
        <LinkRow
          go={go}
          page="providers"
          id={providerId}
          tab="Files"
          label={filesLabel}
          meta={filesMeta}
          icon={<FolderGit2 size={16} />}
        />
      )}
    </>
  );
}

export function FeedAddedSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const isLimitReached = alert.kind === "feed_limit_reached";
  const providerId = alert.feed_provider ?? strVal(d, "provider");
  const feedId = alert.feed ?? strVal(d, "feed");
  const guidance = strVal(d, "guidance");
  const skippedFiles = isLimitReached ? strArrayField(d, "files") : strArrayField(d, "skipped");
  const skippedTotal = isLimitReached ? numField(d, "skipped") : numField(d, "count");
  const hasSkipped = skippedTotal !== undefined || skippedFiles.length > 0;
  const facts = buildFeedAddedFacts(d, isLimitReached, skippedTotal, skippedFiles.length);
  const sectionTitle = feedAddedHeading(isLimitReached, hasSkipped);

  return (
    <>
      <Section
        title={sectionTitle}
        action={
          <AlertLogsLink go={go} alert={alert} search={providerId || feedId || ""} />
        }
      >
        <FactList rows={facts} />
        <BoundedSamples title="Skipped files sample" items={skippedFiles} total={skippedTotal} />
        {guidance && <p>{escapeControl(guidance)}</p>}
        {hasSkipped && !guidance && (
          <p>
            Review skipped files in the provider's Files tab to adjust selection patterns or remove unused feeds.
          </p>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {(feedId || providerId) && (
        <Section title="Related">
          {feedId && (
            <VerifiedEntityRow kind="feeds" id={feedId} page="feeds" meta="Feed" icon={<List size={16} />} go={go} />
          )}
          {providerId && (
            <ProviderFilesLinkRow
              providerId={providerId}
              isFeedAdded={alert.kind === "feed_added"}
              hasSkipped={hasSkipped}
              go={go}
            />
          )}
        </Section>
      )}
    </>
  );
}

function previousBuildRetentionLabel(previous: string | undefined): string {
  if (previous === "version") return "Previous published bundle version retained";
  if (previous === "build") return "Earlier bundle build retained";
  if (previous === "none") return "No previous build retained (no build has succeeded yet)";
  return previous ? escapeControl(previous) : "Not recorded";
}

export function BundleBuildFailedSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const bundleId = alert.bundle ?? strVal(d, "bundle");
  const buildError = strVal(d, "error");
  const previous = strVal(d, "previous");

  const facts: FactRow[] = [
    { label: "Previous build", value: previousBuildRetentionLabel(previous) },
  ];
  if (bundleId) facts.push({ label: "Bundle", value: <EntityName kind="bundles" id={bundleId} noun="bundle" /> });

  return (
    <>
      {buildError && (
        <Note severity={alert.state === "open" ? "warning" : undefined} title="Recorded build error">
          <p>{escapeControl(buildError)}</p>
        </Note>
      )}
      <Section
        title="Bundle build failure"
        action={
          <AlertLogsLink go={go} alert={alert} search={bundleId ?? ""} />
        }
      >
        <FactList rows={facts} />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      {bundleId && (
        <Section title="Related">
          <VerifiedEntityRow kind="bundles" id={bundleId} page="bundles" meta="Bundle" icon={<Layers size={16} />} go={go} />
        </Section>
      )}
    </>
  );
}

function AffectedBlockBundleRows({
  byBundle,
  feedId,
  excludeBundleId,
  go,
}: Readonly<{
  byBundle: string;
  feedId: string;
  excludeBundleId: string | null | undefined;
  go: Go;
}>) {
  const findingsQuery = useBundleSafetyFindings(byBundle, { feed: feedId, kind: "warn", limit: 100 });
  const affectedIds = [
    ...new Set(
      (findingsQuery.data?.findings.items ?? [])
        .map((item) => item.bundle)
        .filter((id): id is string => Boolean(id) && id !== byBundle && id !== excludeBundleId),
    ),
  ];
  const isNotFound = findingsQuery.error instanceof ApiError && findingsQuery.error.status === 404;

  return (
    <>
      {findingsQuery.error && !isNotFound && (
        <ReadErrorNote
          title="Could not load affected block bundles"
          error={findingsQuery.error}
          onRetry={() => void findingsQuery.refetch()}
        />
      )}
      {affectedIds.map((bundleId) => (
        <VerifiedEntityRow
          key={bundleId}
          kind="bundles"
          id={bundleId}
          page="bundles"
          meta="Affected block bundle"
          icon={<Layers size={16} />}
          go={go}
        />
      ))}
    </>
  );
}

function buildSafetyFindingFacts(params: {
  isAllowOverride: boolean;
  byBundle: string | undefined;
  feedId: string | undefined;
  blockBundleId: string | null | undefined;
  newCount: number | undefined;
  openFindings: number | undefined;
}): FactRow[] {
  const { isAllowOverride, byBundle, feedId, blockBundleId, newCount, openFindings } = params;
  const findingTone = isAllowOverride ? "blue" : "amber";
  const findingLabel = isAllowOverride ? "Allow override" : "Warning finding";
  const byBundleLabel = isAllowOverride ? "Allow bundle" : "Reference bundle";
  const facts: FactRow[] = [
    {
      label: "Finding type",
      value: <State tone={findingTone}>{findingLabel}</State>,
    },
  ];
  if (byBundle) facts.push({ label: byBundleLabel, value: <EntityName kind="bundles" id={byBundle} noun="bundle" /> });
  if (feedId) facts.push({ label: "Affected feed", value: <EntityName kind="feeds" id={feedId} noun="feed" /> });
  if (blockBundleId) facts.push({ label: "Overridden block bundle", value: <EntityName kind="bundles" id={blockBundleId} noun="bundle" /> });
  if (newCount !== undefined) facts.push({ label: "New findings", value: fmt(newCount) });
  if (openFindings !== undefined) facts.push({ label: "Open findings", value: fmt(openFindings) });
  return facts;
}

export function SafetyFindingSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const isAllowOverride = alert.kind === "allow_override";
  const byBundle = strVal(d, "by_bundle");
  const pair = strVal(d, "pair");
  const feedId = isAllowOverride ? alert.feed ?? strVal(d, "feed") : alert.feed ?? pair;
  const blockBundleId = isAllowOverride ? alert.bundle ?? pair : alert.bundle;
  const newCount = numField(d, "new");
  const openFindings = numField(d, "open_findings");
  const sample = strArrayField(d, "sample");
  const sectionTitle = isAllowOverride ? "Allow bundle overrides block rules" : "Safety check finding";
  const byBundleMeta = isAllowOverride ? "Allow bundle" : "Reference bundle";
  const facts = buildSafetyFindingFacts({ isAllowOverride, byBundle, feedId, blockBundleId, newCount, openFindings });

  return (
    <>
      <Section
        title={sectionTitle}
        action={
          <AlertLogsLink go={go} alert={alert} search={feedId || byBundle || ""} />
        }
      >
        <FactList rows={facts} />
        <BoundedSamples title="Matching rule samples" items={sample} total={openFindings ?? newCount} flagged={flagged} />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        {!isAllowOverride && (
          <LinkRow
            go={go}
            page="settings"
            id="safety"
            label="Safety checks settings"
            meta="Settings · Safety checks"
            icon={<ShieldAlert size={16} />}
          />
        )}
        {feedId && (
          <VerifiedEntityRow kind="feeds" id={feedId} page="feeds" meta="Feed" icon={<List size={16} />} go={go} />
        )}
        {byBundle && (
          <VerifiedEntityRow
            kind="bundles"
            id={byBundle}
            page="bundles"
            meta={byBundleMeta}
            icon={<Layers size={16} />}
            go={go}
          />
        )}
        {blockBundleId && blockBundleId !== byBundle && (
          <VerifiedEntityRow
            kind="bundles"
            id={blockBundleId}
            page="bundles"
            meta="Block bundle"
            icon={<Layers size={16} />}
            go={go}
          />
        )}
        {!isAllowOverride && byBundle && feedId && (
          <AffectedBlockBundleRows
            byBundle={byBundle}
            feedId={feedId}
            excludeBundleId={blockBundleId}
            go={go}
          />
        )}
      </Section>
    </>
  );
}

function safetyIncompleteReasonLabel(reason: string | undefined): string {
  if (reason === "reference_too_large") return "Reference bundle exceeded the matcher limit";
  return reason ? escapeControl(reason) : "Check skipped";
}

export function SafetyCheckIncompleteSection({
  alert,
  kindInfo,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const reference = alert.bundle ?? strVal(d, "reference");
  const reason = strVal(d, "reason");
  const over = strVal(d, "over");
  const count = numField(d, "count");
  const limit = numField(d, "limit");

  const facts: FactRow[] = [
    { label: "Reason", value: safetyIncompleteReasonLabel(reason) },
  ];
  if (over) facts.push({ label: "Exceeded", value: escapeControl(over) });
  if (count !== undefined) facts.push({ label: "Measured count", value: fmt(count) });
  if (limit !== undefined) facts.push({ label: "Limit", value: fmt(limit) });

  return (
    <>
      <Section
        title="Safety check skipped"
        action={
          <AlertLogsLink go={go} alert={alert} search={reference ?? ""} />
        }
      >
        <FactList rows={facts} />
        <p>
          Reduce the reference bundle size or adjust reference bundle assignments in Safety checks settings so safety
          checks can run completely.
        </p>
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <Section title="Related">
        <LinkRow
          go={go}
          page="settings"
          id="safety"
          label="Safety checks settings"
          meta="Settings · Safety checks"
          icon={<ShieldAlert size={16} />}
        />
        {reference && (
          <VerifiedEntityRow
            kind="bundles"
            id={reference}
            page="bundles"
            meta="Reference bundle"
            icon={<Layers size={16} />}
            go={go}
          />
        )}
      </Section>
    </>
  );
}

function crossFeedCancellationFacts(d: Record<string, unknown>): FactRow[] {
  const rows: FactRow[] = [{ label: "Finding", value: "Cross-feed rule cancellation" }];
  const cancellers = numField(d, "cancellers");
  const cancellations = numField(d, "cancellations");
  const unproven = numField(d, "unproven");
  const exhaustive = boolVal(d, "exhaustive");
  if (cancellers !== undefined) rows.push({ label: "Cancelling rules", value: fmt(cancellers) });
  if (cancellations !== undefined) {
    rows.push({
      label: "Cancelled rules",
      value: exhaustive === false ? `At least ${fmt(cancellations)}` : fmt(cancellations),
    });
  }
  if (unproven !== undefined && unproven > 0) {
    rows.push({ label: "Unproven within scan limits", value: fmt(unproven) });
  }
  if (exhaustive !== undefined) {
    rows.push({ label: "Scan coverage", value: exhaustive ? "Exhaustive" : "Lower bound (hit scan limit)" });
  }
  return rows;
}

function unsupportedExceptionFacts(d: Record<string, unknown>): FactRow[] {
  const rows: FactRow[] = [{ label: "Finding", value: "Exceptions this block bundle can't fully apply" }];
  const exceptions = numField(d, "cancellers");
  const blocks = numField(d, "cancellations");
  const own = numField(d, "own_name");
  if (exceptions !== undefined) rows.push({ label: "Exceptions", value: fmt(exceptions) });
  if (own !== undefined) rows.push({ label: "Whose own name stays blocked", value: fmt(own) });
  if (blocks !== undefined) {
    rows.push({
      label: "Blocks left in place",
      value: boolVal(d, "exhaustive") === false ? `At least ${fmt(blocks)}` : fmt(blocks),
    });
  }
  return rows;
}

function publicSuffixGuardrailFacts(d: Record<string, unknown>): FactRow[] {
  const rows: FactRow[] = [{ label: "Finding", value: "Public suffix rules blocked" }];
  const section = strVal(d, "section");
  const suffixes = numField(d, "suffixes");
  const rules = numField(d, "rules");
  const addedCount = numField(d, "added_count");
  if (section) rows.push({ label: "PSL section", value: escapeControl(section) });
  const count = (n: number) => (boolVal(d, "at_least") ? `At least ${fmt(n)}` : fmt(n));
  if (suffixes !== undefined) rows.push({ label: "Blocked suffixes", value: count(suffixes) });
  if (rules !== undefined) rows.push({ label: "Matching rules", value: count(rules) });
  if (addedCount !== undefined && addedCount > 0) rows.push({ label: "Newly added suffixes", value: fmt(addedCount) });
  return rows;
}

function patternBudgetFacts(d: Record<string, unknown>): FactRow[] {
  const min = numField(d, "minimum_mib");
  const recommended = numField(d, "recommended_mib");
  const rows: FactRow[] = [
    { label: "Pattern budget", value: `${numField(d, "budget_mib")} MiB` },
    { label: "Usable allowance", value: formatBytes(numField(d, "allowance_bytes")) },
    { label: "Admitted cost", value: `${formatBytes(numField(d, "admitted_bytes"))} (${numField(d, "used_percent")?.toFixed(1)}%)` },
    { label: "Patterns omitted", value: fmt(numField(d, "count") ?? 0) },
    { label: "Estimated minimum for all buildable patterns", value: min == null ? "Incomplete · some costs unknown" : `${fmt(min)} MiB` },
  ];
  if (min != null) {
    rows.push({
      label: "Budget to stay below 80%",
      value: recommended == null ? "Above the 1,024 MiB maximum" : `${fmt(recommended)} MiB`,
    });
  }
  return rows;
}

function patternsPastLimitsFacts(d: Record<string, unknown>): FactRow[] {
  const rows: FactRow[] = [{ label: "Rules without effect", value: fmt(numField(d, "count") ?? 0) }];
  const feed = strVal(d, "feed");
  if (feed) {
    rows.push({
      label: "Most of them in feed",
      value: (
        <>
          <EntityName kind="feeds" id={feed} noun="feed" /> ({fmt(numField(d, "feed_count") ?? 0)} of {fmt(numField(d, "feed_patterns") ?? 0)})
        </>
      ),
    });
  }
  rows.push(
    { label: "Why", value: escapeControl(strVal(d, "why") ?? "") },
    { label: "What can help", value: escapeControl(strVal(d, "help") ?? "") },
  );
  return rows;
}

function genericGuardrailFacts(
  warning: string | undefined,
  d: Record<string, unknown>,
  flagged: ReadonlySet<string>,
): FactRow[] {
  const rows: FactRow[] = [];
  if (warning) rows.push({ label: "Warning", value: escapeControl(warning) });
  const patterns = numField(d, "patterns");
  const mappings = numField(d, "mappings");
  const count = numField(d, "count");
  const limit = numField(d, "limit") ?? numField(d, "cap");
  const rule = strVal(d, "rule");
  const detail = strVal(d, "detail");
  if (patterns !== undefined) rows.push({ label: "Patterns", value: fmt(patterns) });
  if (mappings !== undefined) rows.push({ label: "Host-IP mappings", value: fmt(mappings) });
  if (count !== undefined) rows.push({ label: "Measured count", value: fmt(count) });
  if (limit !== undefined) rows.push({ label: "Limit", value: fmt(limit) });
  for (const [key, label] of [["hot_shards", "Hot shards"], ["cold_shards", "Cold shards"]] as const) {
    const shards = d[key];
    if (Array.isArray(shards) && shards.length > 0) rows.push({ label, value: escapeControl(shards.join(", ")) });
  }
  if (rule) rows.push({ label: "Rule", value: <code>{displayText(rule, flagged)}</code> });
  if (detail) rows.push({ label: "Detail", value: escapeControl(detail) });
  return rows;
}

function buildGuardrailFacts(
  warning: string | undefined,
  d: Record<string, unknown>,
  flagged: ReadonlySet<string>,
): FactRow[] {
  if (warning === "patterns_over_budget") return patternBudgetFacts(d);
  if (warning === "patterns_past_limits") return patternsPastLimitsFacts(d);
  if (warning === "cancel_scan_skipped") {
    const limit = numField(d, "limit");
    return [
      { label: "Check", value: "Exception scan skipped" },
      ...(limit !== undefined ? [{ label: "Exception limit", value: fmt(limit) }] : []),
    ];
  }
  if (warning === "cancel_scan_incomplete") {
    return [{ label: "Check", value: "Exception scan incomplete" }];
  }
  if (warning === "cross_feed_cancellation") return crossFeedCancellationFacts(d);
  if (warning === "unsupported_exception") return unsupportedExceptionFacts(d);
  if (warning === "public_suffix") return publicSuffixGuardrailFacts(d);
  return genericGuardrailFacts(warning, d, flagged);
}

/** The major sites a feed blocks, each with a rule that does. */
function MajorSites({ sites }: Readonly<{ sites: unknown }>) {
  const rows = (Array.isArray(sites) ? sites : []).map(asRecord).flatMap((site) => {
    const name = strVal(site, "name");
    if (!name) return [];
    const line = numField(site, "line");
    return [
      {
        label: escapeControl(name),
        value: (
          <>
            <code>{escapeControl(strVal(site, "rule") ?? "")}</code>
            {line !== undefined && ` (line ${fmt(line)})`}
          </>
        ),
      },
    ];
  });
  return (
    <Section title="Major sites blocked">
      <FactList rows={rows} />
      <p className="under">
        *.name stands for the names below it in general. To unblock one, add an exception for it to an allow bundle, or
        to the feed itself if you write it. If the blocks are meant, turn off the warning under Settings, Safety checks.
      </p>
    </Section>
  );
}

export function BundleGuardrailSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const warning = strVal(d, "warning");
  const bundleId = alert.bundle ?? strVal(d, "bundle");
  const feedId = alert.feed ?? strVal(d, "feed");
  const reasons = strArrayField(d, "reasons");
  const sample = strArrayField(d, "sample");
  const more = numField(d, "more");
  const added = strArrayField(d, "added");
  const addedCount = numField(d, "added_count");
  const isCrossFeedCancellation = warning === "cross_feed_cancellation";
  const isUnsupportedException = warning === "unsupported_exception";
  const isPublicSuffix = warning === "public_suffix";
  const facts = buildGuardrailFacts(warning, d, flagged);
  const moreSuffixesNoun = more === 1 ? "suffix" : "suffixes";
  const showMorePublicSuffixes = isPublicSuffix && more !== undefined && more > 0;

  return (
    <>
      {(isCrossFeedCancellation || isUnsupportedException) && (
        <BundleCancellations key={alert.id} alert={alert} unsupported={isUnsupportedException} />
      )}
      {isPublicSuffix && <PublicSuffixGuardrail key={alert.id} alert={alert} flagged={flagged} />}
      {warning === "major_site" && <MajorSites sites={d.sites} />}
      <Section
        title={warning === "patterns_over_budget" ? "Pattern admission" : "Bundle guardrail"}
        action={
          <AlertLogsLink go={go} alert={alert} search={bundleId || feedId || ""} />
        }
      >
        <FactList rows={facts} />
        {warning === "patterns_over_budget" && (
          <p className="under">The matcher reserves 25% for cache growth. Admission cost determines which patterns fit and can exceed the memory used on a gateway. Gateway memory limits still apply.</p>
        )}
        <BoundedSamples title="Scan gaps" items={reasons} />
        {!isCrossFeedCancellation && !isUnsupportedException && (
          <BoundedSamples title="Dropped pattern samples" items={sample} total={numField(d, "count")} flagged={flagged} />
        )}
        {showMorePublicSuffixes && (
          <p className="under">
            {fmt(more)} additional public {moreSuffixesNoun} are not shown in this summary; inspect the full paginated
            list above or open the bundle.
          </p>
        )}
        <BoundedSamples title="Newly added suffixes" items={added} total={addedCount} flagged={flagged} />
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <RelatedPolicyItems bundleId={bundleId} feedId={feedId} go={go} />
    </>
  );
}

/** One of the two rules a `possible_overblock` alert names: its text and line. */
function overblockRule(rule: Record<string, unknown>): ReactNode {
  const text = strVal(rule, "text");
  const line = numField(rule, "line");
  if (!text) return undefined;
  return (
    <>
      <code>{escapeControl(text)}</code>
      {line !== undefined && ` (line ${fmt(line)})`}
    </>
  );
}

/**
 * A block that the deciding feed's own exception covers, as core found it in logged queries
 * (docs/decisions/0320): which of the two causes, the two rules, the deciding hop, how often and
 * the first records.
 */
export function PossibleOverblockSection({
  alert,
  kindInfo,
  flagged,
  go,
}: Readonly<{
  alert: Alert;
  kindInfo: AlertKindView | undefined;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const policy = strVal(d, "cause") === "answer_policy";
  const hop = asRecord(d.hop);
  const hopValue = strVal(hop, "value");
  const unsupported = strVal(d, "unsupported");
  const lastHit = strVal(d, "last_hit_at");
  const profileId = strVal(d, "profile");
  const bundleId = alert.bundle ?? strVal(d, "bundle");
  const feedId = alert.feed ?? strVal(d, "feed");
  const examples = objArray(d, "examples");
  const rows: FactRow[] = [
    {
      label: "Cause",
      value: policy
        ? "The feed exempts the name that was asked for, and its own rules still check the answer"
        : "The shared bundle can't apply this exception of the feed",
    },
    { label: "Exception", value: overblockRule(asRecord(d.exception)) },
    { label: "Block", value: overblockRule(asRecord(d.block)) },
  ];
  if (!policy && unsupported && Object.hasOwn(CAUSES, unsupported)) {
    rows.push({ label: "Why it isn't applied", value: CAUSES[unsupported as keyof typeof CAUSES] });
  }
  if (hopValue) {
    rows.push({
      label: "Blocked at",
      value: `${displayText(hopValue, flagged)}, ${stageText(strVal(hop, "stage"))}`,
    });
  }
  rows.push(
    { label: "Answers that would otherwise pass", value: fmt(numField(d, "answers") ?? 0) },
    { label: "Blocked before an answer", value: fmt(numField(d, "queries") ?? 0) },
  );
  if (lastHit) rows.push({ label: "Last hit", value: timestamp(lastHit) });

  return (
    <>
      <Section title={policy ? "Expected difference of answer policy" : "Possible overblock"}>
        <FactList rows={rows} />
        <p className="under">
          {policy
            ? "An exception lets a name through its own feed. It does not stop that feed, or any other, from checking the answer. Nothing else blocked these answers."
            : "Core replayed each logged answer with the feed's rules read as one list. Nothing else blocked them. A query blocked before it was resolved has no answer to check."}
        </p>
        {examples.length > 0 && (
          <div className="run-detail-block">
            <strong>First queries ({fmt(examples.length)} recorded)</strong>
            <ul className="sample-list">
              {examples.map((e) => {
                const record = strVal(e, "record");
                const at = strVal(e, "at");
                return (
                  <li key={record ?? `${strVal(e, "name")}-${at}`}>
                    <code>{displayText(strVal(e, "name") ?? "", flagged)}</code>
                    {at && <> · {timestamp(at)}</>}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        <ResolutionHint kindInfo={kindInfo} />
      </Section>
      <RelatedPolicyItems bundleId={bundleId} feedId={feedId} profileId={profileId} go={go} />
    </>
  );
}

function buildTrafficTargetChoices(
  action: "block" | "allow",
  exactName: string | undefined,
  groupedDomain: string | undefined,
  suggestedLine: string | undefined,
  flagged: ReadonlySet<string>,
): PermanentRuleTargetChoice[] | undefined {
  if (
    !exactName ||
    !groupedDomain ||
    exactName === "." ||
    groupedDomain === "." ||
    // A matched target that reads like an address: a rule for it would cover the address too.
    isIpAddress(groupedDomain) ||
    exactName.toLowerCase() === groupedDomain.toLowerCase()
  ) {
    return undefined;
  }
  const domainMatchesSuggested =
    Boolean(suggestedLine) && suggestedLine?.trim().toLowerCase() === ruleFor(action, groupedDomain).toLowerCase();
  const exactChoice: PermanentRuleTargetChoice = {
    name: exactName,
    label: `Exact name · ${displayText(exactName, flagged)}`,
  };
  const domainChoice: PermanentRuleTargetChoice = {
    name: groupedDomain,
    label: `Domain · ${displayText(groupedDomain, flagged)}`,
    ...(domainMatchesSuggested ? { literalRule: suggestedLine } : {}),
  };
  if (action === "block" && domainMatchesSuggested) return [domainChoice, exactChoice];
  return [exactChoice, domainChoice];
}

function trafficAlertFeedIds(alert: Alert, d: Record<string, unknown>): string[] {
  const fromEntries = objArray(d, "feeds")
    .map((entry) => strVal(entry, "feed"))
    .filter((id): id is string => Boolean(id));
  return [...new Set([alert.feed, ...fromEntries].filter((id): id is string => Boolean(id)))];
}

function inferBlockingBundle(
  profileId: string | undefined,
  blockingFeedIds: readonly string[],
  profiles: readonly ProfileDef[],
  bundles: readonly BundleDef[],
): string | undefined {
  if (!profileId || blockingFeedIds.length === 0) return undefined;
  const profile = profiles.find((p) => p.id === profileId);
  const blockIds = new Set(profile?.block ?? []);
  if (blockIds.size === 0) return undefined;
  const feedSet = new Set(blockingFeedIds);
  const matching = bundles.filter(
    (b) =>
      Boolean(b.id) &&
      blockIds.has(b.id ?? "") &&
      (b.feeds ?? []).some((member) => Boolean(member.feed) && feedSet.has(member.feed)),
  );
  return matching.length === 1 ? matching[0]?.id : undefined;
}

function resolveSuggestedLiteral(
  isAnswered: boolean,
  suggestedLine: string | undefined,
  targetChoices: readonly PermanentRuleTargetChoice[] | undefined,
  defaultName: string,
): string | undefined {
  if (targetChoices?.[0]?.literalRule) return targetChoices[0].literalRule;
  if (!isAnswered || !suggestedLine) return undefined;
  return suggestedLine.trim().toLowerCase() === ruleFor("block", defaultName).toLowerCase() ? suggestedLine : undefined;
}

function buildTrafficLogContext(
  d: Record<string, unknown>,
  isBlocked: boolean,
  blockingBundleId: string | undefined,
  qname: string | undefined,
): PermanentRuleLogContext | undefined {
  const profileId = strVal(d, "profile");
  if (!profileId) return undefined;
  const qtype = strVal(d, "qtype");
  const sourceAddr = strVal(d, "source_addr");
  const deviceMac = strVal(d, "device");
  return {
    profile: profileId,
    decision: isBlocked ? "block" : (strVal(d, "decision") ?? "allow"),
    ...(isBlocked ? { reason: { bundle: blockingBundleId, value: strVal(d, "value"), stage: strVal(d, "stage") } } : {}),
    ...(qname ? { qname } : {}),
    ...(qtype ? { qtype } : {}),
    ...(sourceAddr ? { source_addr: sourceAddr } : {}),
    ...(deviceMac ? { device: deviceMac } : {}),
  };
}

export function TrafficAlertPolicyActions({
  alert,
  exactName,
  groupedDomain,
  flagged,
}: Readonly<{
  alert: Alert;
  exactName: string | undefined;
  groupedDomain: string | undefined;
  flagged: ReadonlySet<string>;
}>) {
  const isAnswered = alert.kind === "category_answered";
  const isBlocked = alert.kind === "category_blocked";
  const needsBundleInference = isBlocked && !alert.bundle;
  const bundlesQuery = useEntities("bundles", { enabled: needsBundleInference });
  const profilesQuery = useEntities("profiles", { enabled: needsBundleInference });

  if (!isAnswered && !isBlocked) return null;

  const d = asRecord(alert.details);
  const addBlock = asRecord(d.add_to_manual_block);
  const suggestedFeed = isAnswered ? strVal(addBlock, "feed") : undefined;
  const suggestedLine = isAnswered ? strVal(addBlock, "line") : undefined;
  const action: "block" | "allow" = isAnswered ? "block" : "allow";
  const targetChoices = buildTrafficTargetChoices(action, exactName, groupedDomain, suggestedLine, flagged);
  const defaultName = targetChoices?.[0]?.name ?? exactName ?? groupedDomain;
  if (!defaultName || defaultName === ".") return null;

  const defaultLiteral = resolveSuggestedLiteral(isAnswered, suggestedLine, targetChoices, defaultName);
  const blockingFeedIds = isBlocked ? trafficAlertFeedIds(alert, d) : [];
  const blockingBundleId = isBlocked
    ? (alert.bundle ??
      inferBlockingBundle(strVal(d, "profile"), blockingFeedIds, profilesQuery.data ?? [], bundlesQuery.data ?? []))
    : undefined;
  // What a rule has to block: the name a rule matched, which can be a CNAME target of the one asked for, but no address.
  const matched = isAnswered ? strVal(d, "value") : undefined;
  const observed = matched && groupedDomain && underZone(matched, groupedDomain) ? matched : exactName;
  const log = buildTrafficLogContext(d, isBlocked, blockingBundleId, observed);
  const contextNote = log
    ? undefined
    : "No specific profile was recorded on this alert. Review the affected bundles and profiles below before saving.";

  return (
    <LivePermanentRule
      action={action}
      name={defaultName}
      literalRule={defaultLiteral}
      targetChoices={targetChoices}
      suggestedFeed={suggestedFeed}
      showUnavailable
      buttonLabel={isAnswered ? "Block domain" : "Allow permanently"}
      contextNote={contextNote}
      log={log}
      flagged={flagged}
    />
  );
}

/**
 * What an allow rule has to name for the recorded queries to pass: the names asked for, as an allow of one ends the
 * checks of its answer. A profile that checks every answer needs the blocked values allowed instead. An address takes
 * no rule here. The first queries come first, so that a later hit doesn't change the name that is offered.
 */
function overblockAllowTargets(d: Record<string, unknown>, checksEveryAnswer: boolean): string[] {
  const examples = objArray(d, "examples");
  const names = checksEveryAnswer
    ? [...examples.map((e) => strVal(e, "value")), strVal(asRecord(d.hop), "value")]
    : examples.map((e) => strVal(e, "name"));
  return [...new Set(names)].filter((name): name is string => name !== undefined && ruleSafe(name.replace(/\.$/, "")) && !isIpAddress(name));
}

/** Offered only where an allow rule can let the recorded queries through. */
export function OverblockPolicyActions({ alert, flagged }: Readonly<{ alert: Alert; flagged: ReadonlySet<string> }>) {
  const d = asRecord(alert.details);
  const profileId = strVal(d, "profile");
  const profile = useEntities("profiles").data?.find((p) => p.id === profileId);
  if (!profileId || !profile) return null;
  const checksEveryAnswer = profile.response_checks === "all";
  const names = overblockAllowTargets(d, checksEveryAnswer);
  const [name] = names;
  if (!name) return null;
  const hop = asRecord(d.hop);
  return (
    <LivePermanentRule
      action="allow"
      name={name}
      targetChoices={
        names.length > 1
          ? names.map((target) => ({ name: target, label: `Exact name · ${displayText(target, flagged)}` }))
          : undefined
      }
      showUnavailable
      buttonLabel="Allow permanently"
      contextNote={
        checksEveryAnswer ? "This profile checks every answer. The rest of the answer can still be blocked." : undefined
      }
      log={{
        profile: profileId,
        decision: "block",
        reason: {
          bundle: alert.bundle ?? strVal(d, "bundle"),
          // A rule for the blocked value is one for a name of its own, whatever asked for it.
          ...(checksEveryAnswer ? { value: name, stage: "query" } : { value: strVal(hop, "value"), stage: strVal(hop, "stage") }),
        },
        qname: name,
      }}
      flagged={flagged}
    />
  );
}

export function TrafficAlertRelatedPolicyLinks({
  alert,
  go,
}: Readonly<{
  alert: Alert;
  go: Go;
}>) {
  const d = asRecord(alert.details);
  const profileId = strVal(d, "profile");
  const feedIds = trafficAlertFeedIds(alert, d);

  if (!profileId && feedIds.length === 0) return null;
  return (
    <>
      {profileId && (
        <VerifiedEntityRow
          kind="profiles"
          id={profileId}
          page="profiles"
          meta="Profile"
          icon={<Layers size={16} />}
          go={go}
        />
      )}
      {feedIds.map((feedId) => (
        <VerifiedEntityRow
          key={feedId}
          kind="feeds"
          id={feedId}
          page="feeds"
          meta="Feed"
          icon={<List size={16} />}
          go={go}
        />
      ))}
    </>
  );
}
