import { useState } from "react";
import { ArrowLeft, ArrowRight, RotateCcwClock } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { fetchProviderChecksPage, useProviderChecks } from "@/api/queries/lists";
import type { ProviderCheckView } from "@/api/types";
import { parseTime } from "@/lib/format";
import { ARCHIVE_REFUSAL } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Note, Section, SettingsGroup, State } from "../../console/primitives";
import { fmt } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";

const HISTORY_WINDOW_MS = 24 * 60 * 60 * 1000;
const CHECKS_PER_PAGE = 5;

export function archiveRefusalLabel(code: string | null | undefined): string | null {
  if (!code) return null;
  return ARCHIVE_REFUSAL[code]?.label ?? escapeControl(code);
}

export function mergeChecksUnique(
  firstPage: readonly ProviderCheckView[],
  extraPages: readonly ProviderCheckView[],
): ProviderCheckView[] {
  const byId = new Map<number, ProviderCheckView>();
  for (const row of firstPage) byId.set(row.id, row);
  for (const row of extraPages) {
    if (!byId.has(row.id)) byId.set(row.id, row);
  }
  return Array.from(byId.values()).sort((a, b) => b.id - a.id);
}

function isWithinLast24h(isoTime: string, nowMs: number): boolean {
  const parsed = parseTime(isoTime);
  if (!parsed) return false;
  return parsed.getTime() >= nowMs - HISTORY_WINDOW_MS;
}

function CheckRowContent({ check }: Readonly<{ check: ProviderCheckView }>) {
  const refusal = archiveRefusalLabel(check.archive_refusal);
  return (
    <>
      <div className="row">
        <span>{relativeTime(check.t)}</span>
        <span className={check.ok ? "green" : "red"}>{check.ok ? "Successful" : "Failed"}</span>
      </div>
      {!check.ok && (refusal || check.error) && (
        <div className="under">
          {refusal && (
            <>
              <State tone="red">{refusal}</State>{" "}
            </>
          )}
          {check.error && <span>{escapeControl(check.error)}</span>}
        </div>
      )}
    </>
  );
}

async function fetchRecentCheckPages(opts: {
  providerId: string;
  firstItems: readonly ProviderCheckView[];
  existingExtra: readonly ProviderCheckView[];
  startCursor: string;
  targetCount: number;
  nowMs: number;
}): Promise<{ appended: ProviderCheckView[]; cursor: string | null; recentCount: number }> {
  let cursor: string | null = opts.startCursor;
  const appended: ProviderCheckView[] = [];
  let recentCount = 0;
  let hitCutoff = false;
  while (recentCount < opts.targetCount && !hitCutoff && cursor) {
    const page = await fetchProviderChecksPage(opts.providerId, {
      cursor,
      limit: CHECKS_PER_PAGE,
    });
    appended.push(...page.items);
    cursor = page.next_cursor ?? null;
    const mergedOlder = mergeChecksUnique(opts.firstItems, [...opts.existingExtra, ...appended]).slice(1);
    recentCount = mergedOlder.filter((c) => isWithinLast24h(c.t, opts.nowMs)).length;
    hitCutoff = mergedOlder.some((c) => !isWithinLast24h(c.t, opts.nowMs));
    if (page.items.length === 0) break;
  }
  return { appended, cursor, recentCount };
}

function PreviousChecksHistory({
  providerId,
  firstItems,
  initialCursor,
  nowMs,
}: Readonly<{
  providerId: string;
  firstItems: readonly ProviderCheckView[];
  initialCursor: string | null;
  nowMs: number;
}>) {
  const [extraChecks, setExtraChecks] = useState<ProviderCheckView[]>([]);
  const [extraCursor, setExtraCursor] = useState<string | null | undefined>(undefined);
  const [pageIndex, setPageIndex] = useState(0);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState("");

  const allChecks = mergeChecksUnique(firstItems, extraChecks);
  const nextCursor = extraCursor === undefined ? initialCursor : extraCursor;
  const older = allChecks.slice(1);
  const recent24h = older.filter((c) => isWithinLast24h(c.t, nowMs));
  const reachedCutoff = older.some((c) => !isWithinLast24h(c.t, nowMs));

  const start = pageIndex * CHECKS_PER_PAGE;
  const end = start + CHECKS_PER_PAGE;
  const pageItems = recent24h.slice(start, end);
  const canFetchNext = !reachedCutoff && nextCursor !== null;
  const canAdvance = recent24h.length > end || canFetchNext;

  if (recent24h.length === 0 && !canFetchNext) {
    return null;
  }

  async function handleNextPage() {
    setMoreError("");
    const targetCount = end + CHECKS_PER_PAGE;
    if (recent24h.length >= targetCount || !canFetchNext) {
      if (recent24h.length > end) setPageIndex((p) => p + 1);
      return;
    }
    setLoadingMore(true);
    try {
      const result = await fetchRecentCheckPages({
        providerId,
        firstItems,
        existingExtra: extraChecks,
        startCursor: nextCursor,
        targetCount,
        nowMs,
      });
      setExtraChecks((prev) => mergeChecksUnique(prev, result.appended));
      setExtraCursor(result.cursor);
      if (result.recentCount > end) setPageIndex((p) => p + 1);
    } catch (e) {
      setMoreError(errorMessage(e));
    } finally {
      setLoadingMore(false);
    }
  }

  const showPager = pageIndex > 0 || canAdvance;

  return (
    <SettingsGroup title="Previous checks" summary="Last 24 hours" icon={RotateCcwClock}>
      <div className="check-history">
        {pageItems.length === 0 ? (
          <p className="muted">No earlier checks in the last 24 hours.</p>
        ) : (
          <ol aria-label="24-hour check history">
            {pageItems.map((c) => (
              <li key={c.id}>
                <CheckRowContent check={c} />
              </li>
            ))}
          </ol>
        )}
        {moreError && (
          <Note severity="warning" title="Could not load earlier checks">
            <p>{moreError}</p>
          </Note>
        )}
        {showPager && (
          <div className="pager">
            <button
              type="button"
              className="icon"
              aria-label="Newer checks"
              disabled={pageIndex === 0 || loadingMore}
              onClick={() => {
                setMoreError("");
                setPageIndex((p) => Math.max(0, p - 1));
              }}
            >
              <ArrowLeft size={15} />
            </button>
            <span className="muted">
              {pageItems.length > 0
                ? `${fmt(start + 1)}–${fmt(start + pageItems.length)}`
                : "Last 24 hours"}
            </span>
            <button
              type="button"
              className="icon"
              aria-label="Earlier checks"
              disabled={loadingMore || !canAdvance}
              onClick={() => void handleNextPage()}
            >
              <ArrowRight size={15} />
            </button>
          </div>
        )}
      </div>
    </SettingsGroup>
  );
}

export function ProviderCheckHistorySection({
  providerId,
}: Readonly<{
  providerId: string;
}>) {
  const checksQuery = useProviderChecks(providerId);
  const [mountNow] = useState(() => Date.now());
  const firstItems = checksQuery.data?.items ?? [];
  const latest = firstItems[0];
  const nowMs = checksQuery.dataUpdatedAt > 0 ? checksQuery.dataUpdatedAt : mountNow;

  return (
    <Section title="Recent checks">
      {checksQuery.error && (
        <ReadErrorNote
          title="Could not load check history"
          error={checksQuery.error}
          inCard={firstItems.length === 0}
          onRetry={() => void checksQuery.refetch()}
        />
      )}
      {checksQuery.isPending && <Loading>Loading checks…</Loading>}
      {!checksQuery.isPending && !checksQuery.error && firstItems.length === 0 && (
        <p className="muted">No checks recorded yet.</p>
      )}
      {latest && (
        <div className="check-history">
          <ol aria-label="Latest check">
            <li>
              <CheckRowContent check={latest} />
            </li>
          </ol>
          <PreviousChecksHistory
            key={latest.id}
            providerId={providerId}
            firstItems={firstItems}
            initialCursor={checksQuery.data?.next_cursor ?? null}
            nowMs={nowMs}
          />
        </div>
      )}
    </Section>
  );
}
