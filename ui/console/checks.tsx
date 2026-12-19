import { escapeControl } from "../src/lib/text";
import { relativeTime } from "./time";
import { useState, type ReactNode } from "react";
import { RotateCcwClock } from "lucide-react";
import type { CheckView, TypeCounts } from "../src/api/schema";
import { fmt, preset, rangeLabel, type Feed, type Session } from "./model";
import { FactList, Section, SettingsGroup } from "./shared";
import { Pagination } from "./table";

const checksPerPage = 5;

function HistoryList<T extends { id: number }>({ rows, noun, render }: {
  rows: T[]; noun: string; render: (row: T) => ReactNode;
}) {
  const [offset, setOffset] = useState(0);
  const count = rows.length;
  const start = Math.min(offset, Math.floor(Math.max(0, count - 1) / checksPerPage) * checksPerPage);
  return <div className="check-history">
    <ol>
      {rows.slice(start, start + checksPerPage).map((row) => <li key={row.id}>{render(row)}</li>)}
    </ol>
    {count > checksPerPage && <Pagination count={count} total={count} start={start}
      setPage={setOffset} pageSize={checksPerPage} noun={noun} />}
  </div>;
}

const sum = (counts: TypeCounts) => (counts.dns ?? 0) + (counts.ip ?? 0) + (counts.browser ?? 0);

export function FeedHistory({ demo, feed }: { demo: Session; feed: Feed }) {
  const rows = demo.feedUpdates(feed);
  if (!rows.length) return null;
  return <SettingsGroup title="Recent updates" summary={relativeTime(rows[0]?.updated_at)} icon={RotateCcwClock}>
    <HistoryList key={rows[0]?.id} rows={rows} noun="updates" render={(row) => {
      const status = row.resolution?.how ?? row.status;
      const label = status === "entries_expired" ? "Expired" : status ? status.charAt(0).toUpperCase() + status.slice(1) : "Unknown";
      const applied = row.status === "accepted" || row.status === "entries_expired";
      return <>
        <div className="row">
          {relativeTime(row.updated_at)}
          <span className={applied ? "green" : status === "held" ? "amber" : status === "rejected" ? "red" : "muted"}>{label}</span>
        </div>
        {applied && <div className="under">{fmt(sum(row.added))} added · {fmt(sum(row.removed))} removed</div>}
      </>;
    }} />
  </SettingsGroup>;
}

export function CheckResults({ rows, facts = [], title, failure = "Failed", details, children }: {
  rows: CheckView[];
  facts?: (readonly [string, ReactNode])[];
  title?: string;
  failure?: string;
  details?: ReactNode;
  children?: ReactNode;
}) {
  const [last, ...older] = rows;
  const failed = last?.ok === false;
  const lastSuccess = older.find((row) => row.ok);
  const at = Date.now();
  const previous = older.filter((row) => Date.parse(row.t) >= at - 24 * 3_600_000);
  const count = previous.length;
  return (
    <>
      <Section
        title={title ?? (last ? <>Last check · {relativeTime(last.t, at)}</> : "Last check")}
        action={
          <span className={!last ? "muted" : failed ? "red" : "green"}>
            {!last ? "Not checked" : failed ? failure : "Successful"}
          </span>
        }
      >
        {failed && <p className="check-error">{escapeControl(last.error || "No error details were recorded.")}</p>}
        <FactList rows={[
          ...(failed ? [["Last successful check", lastSuccess ? relativeTime(lastSuccess.t, at) : "None recorded"] as const] : []),
          ...facts,
        ]} />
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
