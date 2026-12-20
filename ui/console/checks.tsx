import { escapeControl } from "../src/lib/text";
import { relativeTime } from "./time";
import type { ReactNode } from "react";
import { RotateCcwClock } from "lucide-react";
import type { CheckView, TypeCounts } from "../src/api/schema";
import { fmt, preset, rangeLabel, type Feed, type Session } from "./model";
import { FactList, Section, SettingsGroup, type FactRow } from "./shared";
import { useListPage } from "./table";

const checksPerPage = 5;

function HistoryList<T extends { id: number }>({ rows, noun, render }: Readonly<{
  rows: T[]; noun: string; render: (row: T) => ReactNode;
}>) {
  const { items, pager } = useListPage(rows, noun, checksPerPage);
  return <div className="check-history">
    <ol>
      {items.map((row) => <li key={row.id}>{render(row)}</li>)}
    </ol>
    {pager}
  </div>;
}

const sum = (counts: TypeCounts) => (counts.dns ?? 0) + (counts.ip ?? 0) + (counts.browser ?? 0);

function updateStatusLabel(status?: string | null) {
  if (status === "entries_expired") return "Expired";
  if (status) return status.charAt(0).toUpperCase() + status.slice(1);
  return "Unknown";
}

function updateStatusTone(applied: boolean, status?: string | null) {
  if (applied) return "green";
  if (status === "held") return "amber";
  if (status === "rejected") return "red";
  return "muted";
}

function checkOutcomeTone(last: CheckView | undefined, failed: boolean) {
  if (!last) return "muted";
  return failed ? "red" : "green";
}

function checkOutcomeLabel(last: CheckView | undefined, failed: boolean, failure: string) {
  if (!last) return "Not checked";
  return failed ? failure : "Successful";
}

export function FeedHistory({ demo, feed }: Readonly<{ demo: Session; feed: Feed }>) {
  const rows = demo.feedUpdates(feed);
  if (!rows.length) return null;
  return <SettingsGroup title="Recent updates" summary={relativeTime(rows[0]?.updated_at, undefined, { inline: true })} icon={RotateCcwClock}>
    <HistoryList key={rows[0]?.id} rows={rows} noun="updates" render={(row) => {
      const status = row.resolution?.how ?? row.status;
      const label = updateStatusLabel(status);
      const applied = row.status === "accepted" || row.status === "entries_expired";
      return <>
        <div className="row">
          {relativeTime(row.updated_at)}
          <span className={updateStatusTone(applied, status)}>{label}</span>
        </div>
        {applied && <div className="under">{fmt(sum(row.added))} added · {fmt(sum(row.removed))} removed</div>}
      </>;
    }} />
  </SettingsGroup>;
}

export function CheckResults({ rows, facts = [], title, failure = "Failed", details, children }: Readonly<{
  rows: CheckView[];
  facts?: readonly FactRow[];
  title?: string;
  failure?: string;
  details?: ReactNode;
  children?: ReactNode;
}>) {
  const [last, ...older] = rows;
  const failed = last?.ok === false;
  const lastSuccess = older.find((row) => row.ok);
  const at = Date.now();
  const previous = older.filter((row) => Date.parse(row.t) >= at - 24 * 3_600_000);
  const count = previous.length;
  const lastSuccessText = lastSuccess ? relativeTime(lastSuccess.t, at) : "None recorded";
  const lastSuccessRow: FactRow[] = failed
    ? [{ label: "Last successful check", value: lastSuccessText }]
    : [];
  return (
    <>
      <Section
        title={title ?? (last ? <>Last check · {relativeTime(last.t, at)}</> : "Last check")}
        action={
          <span className={checkOutcomeTone(last, failed)}>
            {checkOutcomeLabel(last, failed, failure)}
          </span>
        }
      >
        {failed && <p className="check-error">{escapeControl(last.error || "No error details were recorded.")}</p>}
        <FactList rows={[...lastSuccessRow, ...facts]} />
        {details}
      </Section>
      {children}
      {count > 0 && (
        <SettingsGroup title="Previous checks" summary={rangeLabel(preset(24))} icon={RotateCcwClock}>
          <HistoryList key={last?.id} rows={previous} noun="checks" render={(check) => (
            <>
              <div className="row">
                {relativeTime(check.t, at)}
                <span className={check.ok ? "green" : "red"}>{check.ok ? "Successful" : "Failed"}</span>
              </div>
              {!check.ok && check.error && <div className="under">{escapeControl(check.error)}</div>}
            </>
          )} />
        </SettingsGroup>
      )}
    </>
  );
}
