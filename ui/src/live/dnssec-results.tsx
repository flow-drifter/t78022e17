import { useState } from "react";
import { FileCheck, Funnel } from "lucide-react";
import { useRecentDnssecResults, type DnssecOutcomeFilter } from "@/api/queries/network";
import { escapeControl } from "@/lib/text";
import { Choice, Section, State } from "../../console/primitives";
import { StatusRow } from "../../console/status-parts";
import { relativeTime } from "../../console/time";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";

const OUTCOMES: { value: DnssecOutcomeFilter; label: string }[] = [
  { value: "all", label: "All outcomes" },
  { value: "bogus", label: "Bogus" },
  { value: "secure", label: "Secure" },
  { value: "insecure", label: "Insecure" },
  { value: "indeterminate", label: "Indeterminate" },
];

function outcomeTone(outcome: string): string {
  if (outcome === "secure") return "green";
  if (outcome === "bogus") return "red";
  if (outcome === "indeterminate") return "amber";
  return "gray";
}

/** What the DNSSEC audit found last. Its queue is one of the background jobs, and its settings are in Settings. */
export function DnssecAuditRow() {
  const [outcome, setOutcome] = useState<DnssecOutcomeFilter>("all");
  const latestQuery = useRecentDnssecResults();
  const resultsQuery = useRecentDnssecResults(outcome);
  const latest = latestQuery.data?.items[0];
  const results = resultsQuery.data?.items ?? [];

  let summary = <>No results</>;
  if (latest) summary = <>Last result {relativeTime(latest.at, undefined, { inline: true })}</>;
  else if (latestQuery.error) summary = <State tone="gray">Unavailable</State>;
  else if (latestQuery.isPending) summary = <Loading layout="text">Loading…</Loading>;

  return (
    <StatusRow icon={FileCheck} title="DNSSEC audit" summary={summary}>
      <Section
        title="Recent results"
        action={
          <Choice
            small
            icon={Funnel}
            label="Filter DNSSEC outcomes"
            value={outcome}
            options={OUTCOMES}
            onChange={(v) => setOutcome(v as DnssecOutcomeFilter)}
          />
        }
      >
        {resultsQuery.error && (
          <ReadErrorNote
            title="Could not load DNSSEC results"
            error={resultsQuery.error}
            inCard={results.length === 0}
            onRetry={() => void resultsQuery.refetch()}
          />
        )}
        {!resultsQuery.isPending && !resultsQuery.error && results.length === 0 && (
          <p>No DNSSEC results in the current short-term retention window.</p>
        )}
        {results.length > 0 && (
          <table aria-label="Recent DNSSEC results" className="grid dnssec-results">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Outcome</th>
                <th>Checked</th>
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <tr key={r.id}>
                  <td>{escapeControl(r.name)}</td>
                  <td>{escapeControl(r.qtype)}</td>
                  <td>
                    <State tone={outcomeTone(r.outcome)}>{escapeControl(r.outcome)}</State>
                  </td>
                  <td>{relativeTime(r.at, undefined, { inline: true })}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {resultsQuery.isPending && <Loading layout="list">Loading DNSSEC results…</Loading>}
      </Section>
    </StatusRow>
  );
}
