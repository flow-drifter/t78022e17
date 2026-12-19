import { useState } from "react";
import { ArrowLeft, ArrowRight, ArrowUpRight, Info, Search } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useEntities, useModifyEntity } from "@/api/queries/entities";
import { useBundleDetail, useBundleStatuses, useBundleSuricataCoverage } from "@/api/queries/lists";
import type { BundleDef, BundleDetail, SuricataCoverageItem, SuricataCoveragePage } from "@/api/types";
import { BUNDLE_PURPOSE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { icons } from "../../console/icons";
import { Choice, Note, Pop, State, Toggle } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { resolveListDownloadUrl } from "./download-url";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

const COVERAGE_PAGE_LIMIT = 50;

const COVERAGE_REASON_LABELS: Record<string, { label: string; detail: string }> = {
  regex: {
    label: "Regex",
    detail: "Suricata’s generated domain datasets cannot match regular expressions.",
  },
  wildcard_pattern: {
    label: "Wildcard pattern",
    detail: "Complex DNS wildcard patterns are omitted from generated Suricata domain datasets.",
  },
  rewrite_pattern: {
    label: "Rewrite pattern",
    detail: "Pattern-based DNS rewrite rules cannot be represented in generated Suricata datasets.",
  },
  rich_domain: {
    label: "Rich DNS rule",
    detail: "DNS rules with client, rewrite, or modifier conditions (or rules under a rich ancestor) are omitted from Suricata datasets.",
  },
  overridden_by_pattern: {
    label: "Overridden by pattern",
    detail: "An overriding pattern exception prevented including this domain in the generated Suricata dataset.",
  },
  descendant_exception: {
    label: "Exact only",
    detail: "A narrower descendant exception prevented matching all subdomains in Suricata.",
  },
  overriding_pattern: {
    label: "Narrowed by pattern",
    detail: "An overriding pattern exception prevented matching all subdomains in Suricata.",
  },
  rich_ip: {
    label: "Rich IP rule",
    detail: "IP rules with modifier conditions cannot be represented in generated Suricata IP rules.",
  },
  ip_pattern_override: {
    label: "IP overridden by pattern",
    detail: "An overriding pattern exception prevented emitting this IP rule in Suricata.",
  },
  ip_sid_cap: {
    label: "IP SID limit",
    detail: "This IP range exceeded the bundle’s generated Suricata SID cap.",
  },
};

function coverageReasonInfo(item: SuricataCoverageItem): { label: string; detail: string } {
  const known = COVERAGE_REASON_LABELS[item.reason];
  const label = known?.label ?? escapeControl(item.reason);
  const parts: string[] = [known?.detail ?? escapeControl(item.reason)];
  if (item.remaining_scope) parts.push(`Remaining scope: ${escapeControl(item.remaining_scope)}`);
  if (item.affected_subdomains) parts.push(`Affected subdomains: ${escapeControl(item.affected_subdomains)}`);
  if (item.narrowing_exception) {
    const from = item.narrowing_feed_name || item.narrowing_feed_id;
    parts.push(
      from
        ? `Exception: ${escapeControl(item.narrowing_exception)} (from ${escapeControl(from)})`
        : `Exception: ${escapeControl(item.narrowing_exception)}`,
    );
  }
  return { label, detail: parts.join(" ") };
}

function CoverageTableRows({
  items,
  knownFeeds,
  go,
}: {
  items: readonly SuricataCoverageItem[];
  knownFeeds: ReadonlySet<string>;
  go: Go;
}) {
  return (
    <>
      {items.map((item) => {
        const reason = coverageReasonInfo(item);
        const feedLabel = escapeControl(item.feed_name || item.feed_id);
        return (
          <tr key={`${item.id}:${item.feed_id}:${item.rule}`}>
            <td>
              <code>{escapeControl(item.rule)}</code>
              {knownFeeds.has(item.feed_id) ? (
                <a className="text-link" {...go.link("feeds", item.feed_id, undefined, "Records")}>
                  {feedLabel} <ArrowUpRight aria-hidden size={13} />
                </a>
              ) : (
                <small>{feedLabel} (feed unavailable)</small>
              )}
            </td>
            <td>
              <div className="coverage-reason">
                {reason.label}
                <Pop label={reason.label} trigger={<Info size={15} aria-hidden />} buttonClass="record-info-trigger">
                  {reason.detail}
                </Pop>
              </div>
            </td>
          </tr>
        );
      })}
    </>
  );
}

function CoveragePager({
  page,
  cursorStackLength,
  onPrev,
  onNext,
}: {
  page: SuricataCoveragePage;
  cursorStackLength: number;
  onPrev: () => void;
  onNext: () => void;
}) {
  const start = cursorStackLength * COVERAGE_PAGE_LIMIT + (page.items.length > 0 ? 1 : 0);
  const end = cursorStackLength * COVERAGE_PAGE_LIMIT + page.items.length;
  return (
    <div className="list-foot">
      <div className="row">
        <small>
          Showing {fmt(start)}–{fmt(end)} of {fmt(page.totals.filtered_total)} matching stored{" "}
          {page.totals.filtered_total === 1 ? "rule" : "rules"}
        </small>
        <div className="pager">
          <button type="button" className="icon" aria-label="Previous page" disabled={cursorStackLength === 0} onClick={onPrev}>
            <ArrowLeft size={15} />
          </button>
          <button type="button" className="icon" aria-label="Next page" disabled={!page.next_cursor} onClick={onNext}>
            <ArrowRight size={15} />
          </button>
        </div>
      </div>
    </div>
  );
}

export function LiveSuricataCoverage({ bundleId, go }: { bundleId: string; go: Go }) {
  const bundlesQuery = useEntities("bundles");
  const feedsQuery = useEntities("feeds");
  const [kind, setKind] = useState<"" | "omitted" | "narrowed">("");
  const [search, setSearch] = useState("");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [pinnedRevision, setPinnedRevision] = useState<string | undefined>(undefined);
  const [lastTotals, setLastTotals] = useState<SuricataCoveragePage["totals"] | null>(null);

  const cursor = cursorStack.at(-1);
  const trimmed = search.trim();
  const coverageQuery = useBundleSuricataCoverage(bundleId, {
    ...(kind ? { kind } : {}),
    ...(trimmed ? { q: trimmed } : {}),
    ...(cursor ? { cursor } : {}),
    ...(pinnedRevision ? { revision: pinnedRevision } : {}),
    limit: COVERAGE_PAGE_LIMIT,
  });

  const bundle = bundlesQuery.data?.find((b) => b.id === bundleId);
  const knownFeeds = new Set((feedsQuery.data ?? []).map((f) => f.id ?? ""));
  const page = coverageQuery.data;
  const totals = page?.totals ?? lastTotals;
  if (page && page.totals !== lastTotals) {
    setLastTotals(page.totals);
  }
  const staleRevision =
    coverageQuery.error instanceof ApiError && coverageQuery.error.status === 410;

  function resetPagination(nextKind: "" | "omitted" | "narrowed", nextSearch: string) {
    setKind(nextKind);
    setSearch(nextSearch);
    setCursorStack([]);
    setPinnedRevision(undefined);
  }

  return (
    <div className="feed-records coverage">
      <div className="coverage-intro">
        <a className="text-link" {...go.link("bundles", bundleId)}>
          {escapeControl(bundle?.name || bundleId)} <ArrowUpRight aria-hidden size={14} />
        </a>
        <p>Only the Suricata archive is affected. DNS filtering is unchanged.</p>
      </div>

      {staleRevision && (
        <Note
          severity="warning"
          title="Archive rebuilt"
          action={
            <button
              type="button"
              className="text-link"
              onClick={() => {
                setCursorStack([]);
                setPinnedRevision(undefined);
              }}
            >
              Load latest
            </button>
          }
        >
          <p>A newer Suricata archive replaced the revision you were browsing.</p>
        </Note>
      )}

      {coverageQuery.error && !staleRevision && (
        <Note severity="warning" title="Coverage details unavailable">
          <p>{errorMessage(coverageQuery.error)}</p>
        </Note>
      )}

      {totals?.truncated && (
        <Note severity="warning" title="Detail rows capped">
          <p>
            Totals count all {fmt(totals.total)} affected rules ({fmt(totals.omitted)} omitted,{" "}
            {fmt(totals.narrowed)} narrowed). Individual rule details are capped at{" "}
            {fmt(totals.detail_limit)} stored rows for this revision.
          </p>
        </Note>
      )}

      <fieldset className="segments" aria-label="Coverage">
        {(
          [
            ["", "All", totals?.total],
            ["omitted", "Omitted", totals?.omitted],
            ["narrowed", "Reduced", totals?.narrowed],
          ] as const
        ).map(([value, label, count]) => (
          <button
            type="button"
            key={label}
            aria-pressed={kind === value}
            onClick={() => resetPagination(value, search)}
          >
            {label}
            {count !== undefined && <span>{fmt(count)}</span>}
          </button>
        ))}
      </fieldset>

      <div className="record-tools">
        <label className="source-search">
          <Search />
          <input
            type="search"
            aria-label="Search coverage"
            placeholder="Search rules, feeds or reasons"
            value={search}
            onChange={(e) => resetPagination(kind, e.target.value)}
          />
        </label>
      </div>

      {page && (
        <>
          <div className="grid-scroll">
            <table aria-label="Suricata coverage" className="grid records">
              <thead>
                <tr>
                  <th>Rule and source feed</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                <CoverageTableRows items={page.items} knownFeeds={knownFeeds} go={go} />
              </tbody>
            </table>
            {page.items.length === 0 && <p className="muted">No matching rules.</p>}
          </div>

          <CoveragePager
            page={page}
            cursorStackLength={cursorStack.length}
            onPrev={() => setCursorStack((prev) => prev.slice(0, -1))}
            onNext={() => {
              if (!page.next_cursor) return;
              setPinnedRevision(page.revision);
              setCursorStack((prev) => [...prev, page.next_cursor ?? ""]);
            }}
          />
        </>
      )}

      {coverageQuery.isPending && !page && <p>Loading Suricata coverage…</p>}
    </div>
  );
}

function suricataStateBadge(state: string | undefined): { label: string; tone: string } {
  if (state === "ready") return { label: "Archive ready", tone: "green" };
  if (state === "building" || state === "pending") return { label: "Building the first archive…", tone: "blue" };
  if (state === "failed") return { label: "Archive build failed", tone: "red" };
  return { label: "Not built", tone: "gray" };
}

function GeneratedArchiveSection({
  bundle,
  detail,
  onToggleSuricata,
  busy,
  go,
}: {
  bundle: BundleDef;
  detail: BundleDetail | undefined;
  onToggleSuricata: (enabled: boolean) => void;
  busy: boolean;
  go: Go;
}) {
  const { identity } = useLiveSession();
  const bundleId = bundle.id ?? "";
  const enabled = Boolean(bundle.suricata_rules);
  const buildState = detail?.suricata_rules_state;
  const hasPublishedArchive = Boolean(
    detail?.suricata_rules_file && (buildState?.status === "ready" || buildState?.written_at),
  );
  const archiveUrl = hasPublishedArchive ? resolveListDownloadUrl(identity, detail?.suricata_rules_file) : null;
  const stats = hasPublishedArchive ? detail?.suricata_rules_stats : undefined;
  const coverageQuery = useBundleSuricataCoverage(bundleId, { limit: 1 }, enabled && hasPublishedArchive);
  const totals = coverageQuery.data?.totals;
  const suricataHelp =
    bundle.purpose === "allow"
      ? "Suppress matching Picket alerts without affecting other IDS rules."
      : "Raise alerts for matching traffic in Suricata 8.0.7 or later.";

  const badge = suricataStateBadge(buildState?.status);

  return (
    <div className="suricata-download">
      <Toggle
        label="Generate rules from domains and IPs"
        help="Publish a ruleset and its datasets for Suricata 8.0.7 or later. Only supported domain and IP matches are included. Original signatures are published separately."
        value={enabled}
        onChange={(next) => {
          if (!busy) onToggleSuricata(next);
        }}
      />
      <p>{suricataHelp}</p>
      {enabled && buildState && (
        <output className={"status-text " + badge.tone}>
          <State tone={badge.tone}>{badge.label}</State>
        </output>
      )}
      {enabled && buildState?.error && (
        <Note severity="warning" title="Latest archive build failed">
          <p>{escapeControl(buildState.error)}</p>
        </Note>
      )}
      {enabled && coverageQuery.error && (
        <Note severity="warning" title="Could not load coverage summary">
          <p>{errorMessage(coverageQuery.error)}</p>
        </Note>
      )}
      {enabled && totals && (totals.omitted > 0 || totals.narrowed > 0) && (
        <Note
          severity="warning"
          title="Partial coverage"
          action={
            <a className="text-link" {...go.link("ids", bundleId, undefined, "Coverage")}>
              View details <ArrowUpRight aria-hidden size={14} />
            </a>
          }
        >
          {totals.omitted > 0 && (
            <div>
              {fmt(totals.omitted)} {totals.omitted === 1 ? "entry omitted" : "entries omitted"} from the archive.
            </div>
          )}
          {totals.narrowed > 0 && (
            <div>
              {fmt(totals.narrowed)} {totals.narrowed === 1 ? "rule covers" : "rules cover"} fewer subdomains in Suricata.
            </div>
          )}
        </Note>
      )}
      {enabled && stats && (
        <p>
          {fmt(stats.rules)} generated {stats.rules === 1 ? "rule" : "rules"} (SIDs {fmt(stats.base_sid)}–
          {fmt(stats.end_sid)}).
        </p>
      )}
      {enabled && archiveUrl && (
        <div className="subscription">
          <CopyValue key={archiveUrl} value={archiveUrl} label="Copy Suricata archive URL" />
        </div>
      )}
      {enabled && hasPublishedArchive && !archiveUrl && (
        <p>Core’s downloads URL is not configured yet. Configure downloads in Administration to copy archive links.</p>
      )}
    </div>
  );
}

export function LiveIdsPage({ selectedId, go }: { selectedId?: string; go: Go }) {
  const { identity, notify } = useLiveSession();
  const bundlesQuery = useEntities("bundles");
  const statusesQuery = useBundleStatuses();
  const modifyBundle = useModifyEntity("bundles");
  const [toggleError, setToggleError] = useState("");

  const statusesById = new Map((statusesQuery.data ?? []).map((s) => [s.bundle, s]));
  const eligible = (bundlesQuery.data ?? []).filter((b) => {
    const p = b.purpose ?? "block";
    if (p === "block" || p === "allow" || p === "ids") return true;
    const st = b.id ? statusesById.get(b.id) : undefined;
    return Boolean(st?.rules_file || st?.suricata_rules_file);
  });

  const selected = selectedId ? eligible.find((b) => b.id === selectedId) : eligible[0];
  const detailQuery = useBundleDetail(selected?.id);
  const detail = detailQuery.data;
  const rulesUrl = resolveListDownloadUrl(identity, detail?.rules_file);
  const supportsGenerated = selected && (selected.purpose === "block" || selected.purpose === "allow" || !selected.purpose);

  async function handleToggleSuricata(enabled: boolean) {
    if (!selected?.id) return;
    setToggleError("");
    try {
      await modifyBundle.mutateAsync({
        id: selected.id,
        change: (current) => ({ ...current, suricata_rules: enabled }),
      });
      notify(enabled ? "Suricata archive enabled" : "Suricata archive disabled");
    } catch (e) {
      setToggleError(mapWriteError(e).message);
    }
  }

  return (
    <div className="live-scroll">
      <div className="browser-integration">
        <section>
          <h2>
            <icons.ids /> Suricata rules
          </h2>
          {bundlesQuery.error && (
            <Note severity="critical" title="Could not load bundles">
              <p>{errorMessage(bundlesQuery.error)}</p>
            </Note>
          )}
          {toggleError && (
            <Note severity="warning" title="Could not update Suricata setting">
              <p>{toggleError}</p>
            </Note>
          )}
          {detailQuery.error && (
            <Note severity="warning" title="Could not load bundle details">
              <p>{errorMessage(detailQuery.error)}</p>
            </Note>
          )}
          {bundlesQuery.isPending && <p>Loading bundles…</p>}
          {!bundlesQuery.isPending && eligible.length > 0 && (
            <>
              <div className="browser-controls">
                <Choice
                  label="Bundle"
                  value={selected?.id ?? ""}
                  inherited="Select a bundle"
                  options={eligible.map((b) => ({
                    value: b.id ?? "",
                    label: `${escapeControl(b.name || b.id || "")} · ${BUNDLE_PURPOSE[b.purpose ?? "block"]?.label ?? (b.purpose ?? "Block")}`,
                  }))}
                  onChange={(next) => go("ids", next)}
                />
              </div>
              {selected && supportsGenerated && (
                <GeneratedArchiveSection
                  bundle={selected}
                  detail={detail}
                  onToggleSuricata={(enabled) => void handleToggleSuricata(enabled)}
                  busy={modifyBundle.isPending}
                  go={go}
                />
              )}
              {selected && rulesUrl && (
                <div className="suricata-download subscription">
                  <strong>Original signatures</strong>
                  <p>
                    Rules supplied directly by this bundle’s Suricata feeds
                    {detail ? ` (${fmt(detail.compiled_totals.suricata_signatures)} active)` : ""}.
                  </p>
                  <CopyValue key={rulesUrl} value={rulesUrl} label="Copy Suricata rules URL" />
                </div>
              )}
              {selected && detail?.rules_file && !rulesUrl && (
                <p>Core’s downloads URL is not configured yet. Configure downloads in Administration to copy rules links.</p>
              )}
              {selected && !supportsGenerated && !detail?.rules_file && (
                <p>No original Suricata signatures are published for this IDS bundle yet.</p>
              )}
              {!selected && <p>This bundle is unavailable. Select another bundle.</p>}
            </>
          )}
          {!bundlesQuery.isPending && eligible.length === 0 && (
            <p>Create a Block or Allow bundle, or add a Suricata feed to an IDS bundle.</p>
          )}
        </section>
      </div>
    </div>
  );
}
