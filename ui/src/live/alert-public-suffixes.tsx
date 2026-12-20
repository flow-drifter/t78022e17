// Full public-suffix and matching-rule drill-down for grouped `bundle_guardrail`
// `public_suffix` / `public_suffix_private` alerts (#1325).
import { useState, type ReactNode } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { ALERT_PAGES_GAP_MS, useLoadedPagesRefresh } from "@/api/queries";
import { useEntities } from "@/api/queries/entities";
import type { PslSection, PublicSuffixRule, PublicSuffixView } from "@/api/schema";
import type { Alert } from "@/api/types";
import { displayText } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { FactList, Note, Section, State, type FactRow } from "../../console/primitives";
import { fmt } from "../../console/routes";

const SUFFIXES_PAGE = 50;
const RULES_PAGE = 50;

function asDetails(details: unknown): Record<string, unknown> {
  return details && typeof details === "object" && !Array.isArray(details)
    ? (details as Record<string, unknown>)
    : {};
}

function strVal(obj: Record<string, unknown>, key: string): string | undefined {
  const v = obj[key];
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

function numVal(obj: Record<string, unknown>, key: string): number | undefined {
  const v = obj[key];
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function strList(obj: Record<string, unknown>, key: string): string[] {
  const v = obj[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : [];
}

export function isPublicSuffixGuardrail(alert: Alert): boolean {
  if (alert.kind !== "bundle_guardrail") return false;
  return strVal(asDetails(alert.details), "warning") === "public_suffix";
}

function resolvePslSection(d: Record<string, unknown>): PslSection {
  return typeof d.section === "string" && d.section.toLowerCase() === "private" ? "private" : "icann";
}

function RuleEntry({
  rule,
  index,
  flagged,
}: Readonly<{ rule: PublicSuffixRule; index: number; flagged: ReadonlySet<string> }>) {
  return (
    <div key={`${rule.line ?? "none"}:${rule.rule ?? "gone"}:${index}`}>
      {rule.line != null && <span className="sample-meta">Line {fmt(rule.line)} · </span>}
      <code>{rule.rule == null ? "No longer in the feed" : displayText(rule.rule, flagged)}</code>
    </div>
  );
}

function PublicSuffixMoreRules({
  bundleId,
  feedId,
  suffix,
  initialCursor,
  initialCount,
  totalRules,
  flagged,
}: Readonly<{
  bundleId: string;
  feedId: string;
  suffix: string;
  initialCursor: string;
  initialCount: number;
  totalRules: number;
  flagged: ReadonlySet<string>;
}>) {
  const queryKey = ["bundlePublicSuffixes", bundleId, feedId, "rules", suffix, initialCursor] as const;
  useLoadedPagesRefresh(queryKey, ALERT_PAGES_GAP_MS);
  const rulesQuery = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/public-suffixes/rules", {
          params: {
            path: { id: bundleId },
            query: { feed: feedId, suffix, cursor: pageParam, limit: RULES_PAGE },
          },
          signal,
        }),
      ),
    initialPageParam: initialCursor,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(bundleId && feedId && suffix && initialCursor),
    retry: false,
  });

  const extra = rulesQuery.data?.pages.flatMap((p) => p.items) ?? [];
  const notFound = rulesQuery.error instanceof ApiError && rulesQuery.error.status === 404;
  const shown = initialCount + extra.length;

  return (
    <div className="suffix-extra-rules">
      {extra.map((r, i) => (
        <RuleEntry key={`${r.line ?? "none"}:${r.rule ?? "gone"}:${i}`} rule={r} index={i} flagged={flagged} />
      ))}
      {rulesQuery.isPending && <small className="muted">Loading remaining rules…</small>}
      {rulesQuery.error && (
        <Note
          severity="warning"
          title={notFound ? "Matching rules no longer available" : "Could not load remaining rules"}
          action={
            <button
              type="button"
              className="text-link"
              disabled={rulesQuery.isFetching}
              onClick={() => {
                if (rulesQuery.isFetchNextPageError) void rulesQuery.fetchNextPage();
                else void rulesQuery.refetch();
              }}
            >
              Retry
            </button>
          }
        >
          <p>
            {notFound
              ? "The bundle, feed, or suffix entry changed in Core since this list was opened."
              : escapeControl(errorMessage(rulesQuery.error))}
          </p>
        </Note>
      )}
      {rulesQuery.hasNextPage && (
        <div className="live-banner-actions">
          <button
            type="button"
            className="text-link"
            disabled={rulesQuery.isFetching}
            onClick={() => void rulesQuery.fetchNextPage()}
          >
            {rulesQuery.isFetchingNextPage
              ? "Loading…"
              : `Load more rules (${fmt(shown)} of ${fmt(totalRules)} shown)`}
          </button>
        </div>
      )}
    </div>
  );
}

function PublicSuffixRow({
  bundleId,
  item,
  flagged,
}: Readonly<{
  bundleId: string;
  item: PublicSuffixView;
  flagged: ReadonlySet<string>;
}>) {
  const [expanded, setExpanded] = useState(false);
  const remaining = Math.max(0, item.rule_count - item.rules.length);
  return (
    <li>
      <div className="row">
        <strong>
          <code>{displayText(item.suffix, flagged)}</code>
        </strong>
        <span className="sample-meta">
          {fmt(item.rule_count)} {item.rule_count === 1 ? "rule" : "rules"}
        </span>
      </div>
      {item.rules.map((r, i) => (
        <RuleEntry key={`${r.line ?? "none"}:${r.rule ?? "gone"}:${i}`} rule={r} index={i} flagged={flagged} />
      ))}
      {item.rules_cursor && !expanded && (
        <div className="live-banner-actions">
          <button type="button" className="text-link" onClick={() => setExpanded(true)}>
            Load more rules{remaining > 0 ? ` (${fmt(remaining)} more)` : ""}
          </button>
        </div>
      )}
      {item.rules_cursor && expanded && (
        <PublicSuffixMoreRules
          bundleId={bundleId}
          feedId={item.feed}
          suffix={item.suffix}
          initialCursor={item.rules_cursor}
          initialCount={item.rules.length}
          totalRules={item.rule_count}
          flagged={flagged}
        />
      )}
    </li>
  );
}

function entityDisplayLabel(
  id: string,
  foundName: string | undefined,
  loaded: boolean,
  noun: string,
): string {
  if (!id) return "—";
  if (foundName !== undefined) return escapeControl(foundName || id);
  if (loaded) return `${escapeControl(id)} (deleted ${noun})`;
  return escapeControl(id);
}

function suffixErrorTitle(notFound: boolean, hasItems: boolean): string {
  if (notFound) return "Bundle no longer available in Core";
  if (hasItems) return "Could not refresh or load more public suffixes";
  return "Could not load current public suffixes";
}

function buildRecordedFacts(
  bundleLabel: string,
  feedLabel: string,
  section: PslSection,
  recordedSuffixes: number | undefined,
  recordedRules: number | undefined,
  addedCount: number | undefined,
): FactRow[] {
  const sectionLabel = section === "private" ? "Private public suffixes (PSL private)" : "ICANN public suffixes";
  const rows: FactRow[] = [
    { label: "Bundle", value: bundleLabel },
    { label: "Feed", value: feedLabel },
    {
      label: "Suffix group",
      value: <State tone={section === "private" ? "blue" : "amber"}>{sectionLabel}</State>,
    },
  ];
  if (recordedSuffixes !== undefined) rows.push({ label: "Recorded suffixes", value: fmt(recordedSuffixes) });
  if (recordedRules !== undefined) rows.push({ label: "Recorded rules", value: fmt(recordedRules) });
  if (addedCount !== undefined && addedCount > 0) rows.push({ label: "New in alert", value: fmt(addedCount) });
  return rows;
}

function RecordedSnapshotSection({
  section,
  recordedFacts,
  preview,
  more,
  flagged,
}: Readonly<{
  section: PslSection;
  recordedFacts: readonly FactRow[];
  preview: readonly string[];
  more: number;
  flagged: ReadonlySet<string>;
}>) {
  return (
    <Section title="Recorded alert snapshot">
      <p>
        {section === "private"
          ? "Feed rules matched shared hosting or registry suffixes from the Public Suffix List private section."
          : "Feed rules matched ICANN public suffixes, which can block entire top-level or second-level domains."}
      </p>
      <FactList rows={recordedFacts} />
      {preview.length > 0 && (
        <div>
          <span className="sample-meta">
            Preview from alert ({fmt(preview.length)}
            {more > 0 ? ` shown · ${fmt(more)} more` : ""})
          </span>
          <div className="chips">
            {preview.map((suffix) => (
              <code key={suffix}>{displayText(suffix, flagged)}</code>
            ))}
          </div>
        </div>
      )}
    </Section>
  );
}

export function PublicSuffixGuardrail({
  alert,
  flagged,
}: Readonly<{
  alert: Alert;
  flagged: ReadonlySet<string>;
}>) {
  const d = asDetails(alert.details);
  const section = resolvePslSection(d);
  const bundleId = alert.bundle ?? strVal(d, "bundle") ?? "";
  const feedId = alert.feed ?? strVal(d, "feed") ?? "";
  const recordedSuffixes = numVal(d, "suffixes");
  const recordedRules = numVal(d, "rules");
  const preview = strList(d, "preview");
  const more = numVal(d, "more") ?? 0;
  const addedCount = numVal(d, "added_count");

  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const bundleObj = bundlesQuery.data?.find((b) => b.id === bundleId);
  const feedObj = feedsQuery.data?.find((f) => f.id === feedId);
  const bundleLabel = entityDisplayLabel(bundleId, bundleObj ? bundleObj.name || bundleId : undefined, bundlesQuery.isSuccess, "bundle");
  const feedLabel = entityDisplayLabel(feedId, feedObj ? feedObj.name || feedId : undefined, feedsQuery.isSuccess, "feed");

  const suffixesQueryKey = ["bundlePublicSuffixes", bundleId, feedId, section] as const;
  useLoadedPagesRefresh(suffixesQueryKey, ALERT_PAGES_GAP_MS);
  const suffixesQuery = useInfiniteQuery({
    queryKey: suffixesQueryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/bundles/{id}/public-suffixes", {
          params: {
            path: { id: bundleId },
            query: {
              ...(feedId ? { feed: feedId } : {}),
              section,
              cursor: pageParam,
              limit: SUFFIXES_PAGE,
            },
          },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: Boolean(bundleId),
    retry: false,
  });

  const items = suffixesQuery.data?.pages.flatMap((p) => p.items) ?? [];
  // No build of the bundle as defined now has completed (a bundle id reused, or only failed builds
  // since it was created): an empty list is not a clean scan.
  const unscanned = suffixesQuery.data?.pages[0]?.scanned === false;
  const liveTotal = unscanned ? undefined : suffixesQuery.data?.pages[0]?.total;
  const notFound = suffixesQuery.error instanceof ApiError && suffixesQuery.error.status === 404;
  const recordedFacts = buildRecordedFacts(bundleLabel, feedLabel, section, recordedSuffixes, recordedRules, addedCount);

  let liveBody: ReactNode = null;
  if (items.length > 0) {
    liveBody = (
      <ul className="sample-list">
        {items.map((item) => (
          <PublicSuffixRow
            key={`${item.feed}:${item.section}:${item.suffix}`}
            bundleId={bundleId}
            item={item}
            flagged={flagged}
          />
        ))}
      </ul>
    );
  } else if (suffixesQuery.isPending) {
    liveBody = <p>Loading current public suffixes…</p>;
  } else if (unscanned) {
    liveBody = (
      <p>
        No build of bundle <strong>{bundleLabel}</strong> has completed since it was created, so its current public
        suffixes are not known yet. The recorded alert snapshot above is preserved.
      </p>
    );
  } else if (!suffixesQuery.error) {
    liveBody = <p>No public suffixes in this group are currently blocked by this feed in this bundle.</p>;
  }

  return (
    <>
      <RecordedSnapshotSection
        section={section}
        recordedFacts={recordedFacts}
        preview={preview}
        more={more}
        flagged={flagged}
      />

      <Section
        title={
          liveTotal === undefined
            ? "Current blocked public suffixes"
            : `Current blocked public suffixes (${fmt(liveTotal)})`
        }
      >
        <p>
          Live results from the bundle’s current build for feed <strong>{feedLabel}</strong> in bundle{" "}
          <strong>{bundleLabel}</strong>. Changes since the alert was recorded appear here without rewriting the
          recorded snapshot above.
        </p>
        {suffixesQuery.error && (
          <div role="alert">
            <Note
              severity="warning"
              title={suffixErrorTitle(notFound, items.length > 0)}
              action={
                <button
                  type="button"
                  className="text-link"
                  disabled={suffixesQuery.isFetching}
                  onClick={() => {
                    if (suffixesQuery.isFetchNextPageError) void suffixesQuery.fetchNextPage();
                    else void suffixesQuery.refetch();
                  }}
                >
                  Retry
                </button>
              }
            >
              <p>
                {notFound
                  ? "The affected bundle was removed from Core. The recorded alert snapshot above is preserved."
                  : escapeControl(errorMessage(suffixesQuery.error))}
              </p>
            </Note>
          </div>
        )}
        {liveBody}
        {items.length > 0 && suffixesQuery.hasNextPage && (
          <div className="live-banner-actions">
            <button
              type="button"
              className="action secondary"
              disabled={suffixesQuery.isFetching}
              onClick={() => void suffixesQuery.fetchNextPage()}
            >
              {suffixesQuery.isFetchingNextPage ? "Loading…" : "Load more suffixes"}
            </button>
          </div>
        )}
      </Section>
    </>
  );
}
