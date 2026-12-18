import { escapeControl } from "../src/lib/text";
import { relativeTime } from "./time";
import { useState, type ReactNode } from "react";
import { RotateCcwClock } from "lucide-react";
import type { CheckView } from "../src/api/schema";
import { preset, rangeLabel } from "./model";
import { FactList, Section, SettingsGroup } from "./shared";
import { Pagination } from "./table";

const checksPerPage = 5;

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
  const [page, setPage] = useState({ latest: last?.id, offset: 0 });
  const offset = page.latest === last?.id ? page.offset : 0;
  const count = previous.length;
  const start = Math.min(offset, Math.floor(Math.max(0, count - 1) / checksPerPage) * checksPerPage);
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
          <div className="check-history">
            <ol>
              {previous.slice(start, start + checksPerPage).map((check) => (
                <li key={check.id}>
                  <div className="row">
                    {relativeTime(check.t, at)}
                    <span className={check.ok ? "green" : "red"}>{check.ok ? "Successful" : "Failed"}</span>
                  </div>
                  {!check.ok && check.error && <div className="under">{escapeControl(check.error)}</div>}
                </li>
              ))}
            </ol>
            {count > checksPerPage && (
              <Pagination count={count} total={count} start={start} setPage={(n) => setPage({ latest: last?.id, offset: n })} pageSize={checksPerPage} noun="checks" />
            )}
          </div>
        </SettingsGroup>
      )}
    </>
  );
}
