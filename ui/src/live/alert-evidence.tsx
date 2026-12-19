import { useCallback, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Download, FileText } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { alertsOf, invalidateFresh, useUiEvent } from "@/api/events";
import { client, download, saveBlob, unwrap } from "@/api/http";
import { qk } from "@/api/queries/keys";
import { refreshPagedLists, usePagedList } from "@/api/queries/paged";
import type {
  Alert,
  DecodedMessage,
  EvidenceAnswer,
  EvidenceCopy,
  EvidenceRecord,
  EvidenceRule,
  EvidenceView,
  WireExample,
} from "@/api/types";
import { displayText } from "@/lib/defang";
import { displayValue, escapeControl } from "@/lib/text";
import { ActionHint, FactList, Note, QuickActions, Section, State, type FactRow } from "../../console/primitives";
import { fmt, names, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";

function decodedBytesSize(base64: string): number {
  const trimmed = base64.trim();
  if (!trimmed) return 0;
  let pad = 0;
  if (trimmed.endsWith("==")) pad = 2;
  else if (trimmed.endsWith("=")) pad = 1;
  return Math.max(0, Math.floor((trimmed.length * 3) / 4) - pad);
}

function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function CaptureRuleSection({ rule }: { rule: EvidenceRule }) {
  const rows: FactRow[] = [
    // Never defang capture rules: show exact domain / IPs with control escaping only.
    { label: "Domain scope", value: <code className="rule">{escapeControl(rule.domain)}</code> },
  ];
  if (rule.edge) rows.push({ label: "Gateway", value: escapeControl(rule.edge) });
  if (rule.device) rows.push({ label: "Device key", value: escapeControl(rule.device) });
  if (rule.decisions && rule.decisions.length > 0) {
    rows.push({ label: "Decisions", value: rule.decisions.map((d) => escapeControl(d)).join(", ") });
  }
  if (rule.profiles && rule.profiles.length > 0) {
    rows.push({ label: "Profiles", value: rule.profiles.map((p) => escapeControl(p)).join(", ") });
  }
  if (rule.ips && rule.ips.length > 0) {
    rows.push({ label: "Matched IPs", value: rule.ips.map((ip) => escapeControl(ip)).join(", ") });
  }
  if (rule.answers) rows.push({ label: "Includes answer targets", value: "Yes" });
  return (
    <Section title="Evidence capture rule">
      <FactList rows={rows} />
    </Section>
  );
}

function keyedEntries<T>(items: readonly T[], baseKey: (item: T) => string): Array<{ key: string; item: T }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { key: seen === 0 ? base : `${base}#${seen}`, item };
  });
}

function DecodedDnsBlock({
  decoded,
  records,
  flagged,
}: Readonly<{
  decoded: DecodedMessage | null | undefined;
  records: readonly string[];
  flagged: ReadonlySet<string>;
}>) {
  const show = (t: string) => displayText(t, flagged);
  if (decoded) {
    const answers = keyedEntries(decoded.answer, (rr) => `${rr.name}|${rr.type}|${rr.ttl}|${rr.data}`);
    return (
      <>
        <FactList
          rows={[
            { label: "Response code", value: escapeControl(decoded.rcode) },
            { label: "Flags", value: decoded.flags.join(", ") || "—" },
            ...(decoded.complete ? [] : [{ label: "Decoded", value: "Incomplete message" }]),
          ]}
        />
        {answers.length > 0 && (
          <div className="dns-records">
            {answers.map(({ key, item: rr }) => (
              <code key={key} className="rule">
                {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
              </code>
            ))}
          </div>
        )}
      </>
    );
  }
  if (records.length > 0) {
    const lines = keyedEntries(records, (line) => line);
    return (
      <div className="dns-records">
        {lines.map(({ key, item: line }) => (
          <code key={key} className="rule">
            {show(line)}
          </code>
        ))}
      </div>
    );
  }
  return null;
}

function SelectedEvidenceCopy({
  alertId,
  recordId,
  flagged,
  go,
  onClose,
}: {
  alertId: number;
  recordId: string;
  flagged: ReadonlySet<string>;
  go: Go;
  onClose: () => void;
}) {
  const copyQuery = useQuery({
    queryKey: qk.alertEvidenceCopy(alertId, recordId),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts/{id}/evidence/{record}", {
          params: { path: { id: alertId, record: recordId } },
          signal,
        }),
      ),
    retry: false,
  });

  const liveLogQuery = useQuery({
    queryKey: qk.logRecord(recordId),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/logs/{id}", { params: { path: { id: recordId } }, signal })),
    retry: false,
  });

  const logExpired = liveLogQuery.error instanceof ApiError && liveLogQuery.error.status === 404;

  const copyGone = copyQuery.error instanceof ApiError && copyQuery.error.status === 404;

  return (
    <Section
      title={`Evidence copy · ${escapeControl(recordId)}`}
      action={
        <button type="button" className="text-link" onClick={onClose}>
          Close copy
        </button>
      }
    >
      {copyQuery.isPending && <p>Loading preserved evidence copy…</p>}
      {copyGone && (
        <Note severity="warning" title="Evidence copy no longer retained">
          <p>This preserved evidence copy is no longer stored for the alert.</p>
        </Note>
      )}
      {copyQuery.error && !copyGone && (
        <Note severity="warning" title="Could not load evidence copy">
          <p>{errorMessage(copyQuery.error)}</p>
        </Note>
      )}
      {!copyGone && copyQuery.data && (
        <EvidenceCopyDetails
          copy={copyQuery.data}
          flagged={flagged}
          logExpired={logExpired}
          hasLiveLog={Boolean(liveLogQuery.data)}
          go={go}
        />
      )}
    </Section>
  );
}

function EvidenceCopyDetails({
  copy,
  flagged,
  logExpired,
  hasLiveLog,
  go,
}: {
  copy: EvidenceCopy;
  flagged: ReadonlySet<string>;
  logExpired: boolean;
  hasLiveLog: boolean;
  go: Go;
}) {
  const { item, answers } = copy;
  const responseBytes = item.response ? decodedBytesSize(item.response) : null;

  return (
    <>
      {logExpired && (
        <Note title="Original query expired from query log">
          <p>
            {responseBytes !== null
              ? "The original query record has aged out of the query log, but this evidence copy and its captured DNS bytes remain preserved with the alert."
              : "The original query record has aged out of the query log, but this evidence copy remains preserved with the alert."}
          </p>
        </Note>
      )}
      {hasLiveLog && (
        <p>
          <a className="text-link" {...go.link("queries", item.id)}>
            Open original query record <ArrowUpRight size={14} />
          </a>
        </p>
      )}
      <FactList
        rows={[
          { label: "Domain", value: displayText(item.qname, flagged) },
          { label: "Type / Rcode", value: `${escapeControl(item.qtype)} · ${escapeControl(item.rcode)}` },
          { label: "Decision", value: names[item.decision] ?? escapeControl(item.decision) },
          { label: "Timestamp", value: timestamp(item.ts) },
          { label: "Gateway", value: escapeControl(item.edge) },
          { label: "Client", value: escapeControl(item.device || item.source_addr) },
          ...(item.device_id ? [{ label: "Controller device ID", value: escapeControl(item.device_id) }] : []),
          {
            label: "Captured DNS reply",
            value:
              responseBytes !== null
                ? `Preserved (${fmt(responseBytes)} bytes decoded from base64)`
                : "No DNS wire reply captured",
          },
          ...(item.incomplete ? [{ label: "Completeness", value: "Preview only (incomplete)" }] : []),
        ]}
      />
      <DecodedDnsBlock decoded={item.response_decoded} records={item.answers} flagged={flagged} />
      {item.lookups.length > 0 && (
        <details>
          <summary>Lookup verdicts ({fmt(item.lookups.length)})</summary>
          {item.lookups.map((l, i) => (
            <p key={`${l.provider}:${i}`}>
              <strong>{escapeControl(l.provider)}</strong> · {escapeControl(l.verdict)} ({fmt(l.ms)} ms)
              {l.reason ? ` · ${escapeControl(l.reason)}` : ""}
            </p>
          ))}
        </details>
      )}
      {answers.length > 0 && (
        <details open>
          <summary>Referenced upstream answers ({fmt(answers.length)})</summary>
          {answers.map((ans) => (
            <div key={`${ans.source}:${ans.answer_id}`}>
              <small>
                {escapeControl(ans.source)} · {escapeControl(ans.answer_id)} ({fmt(decodedBytesSize(ans.wire))} bytes)
              </small>
              <DecodedDnsBlock decoded={ans.decoded} records={ans.records} flagged={flagged} />
            </div>
          ))}
        </details>
      )}
    </>
  );
}

function WireExamplesSection({ examples }: { examples: readonly WireExample[] }) {
  const [decodeError, setDecodeError] = useState("");
  if (examples.length === 0) return null;

  function downloadFuzzCase(ex: WireExample, index: number) {
    if (!ex.wire) return;
    setDecodeError("");
    try {
      const raw = atob(ex.wire);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
      saveBlob(new Blob([bytes], { type: "application/octet-stream" }), `picket-wire-mismatch-${index + 1}.bin`);
    } catch {
      setDecodeError("Could not decode stored base64 wire payload.");
    }
  }

  return (
    <Section title={`Wire mismatch examples (${fmt(examples.length)})`}>
      {decodeError && (
        <Note severity="warning" title="Wire download failed">
          <p>{decodeError}</p>
        </Note>
      )}
      {examples.map((ex, i) => (
        <div key={`${ex.kind}:${ex.at}:${i}`}>
          <FactList
            rows={[
              { label: "Kind", value: escapeControl(ex.kind) },
              { label: "Captured", value: timestamp(ex.at) },
              {
                label: "Wire payload",
                value: ex.wire ? `${fmt(decodedBytesSize(ex.wire))} bytes (base64 preserved)` : "Unavailable",
              },
            ]}
          />
          {ex.decoded != null && <code className="rule">{displayValue(ex.decoded)}</code>}
          {ex.wire && (
            <button type="button" className="text-link" onClick={() => downloadFuzzCase(ex, i)}>
              <Download size={14} /> Download wire bytes
            </button>
          )}
        </div>
      ))}
    </Section>
  );
}

function EvidenceBreakdownSection({
  counts,
  incomplete,
  flagged,
}: {
  counts: EvidenceView["counts"];
  incomplete: boolean;
  flagged: ReadonlySet<string>;
}) {
  const byName = Object.entries(counts.name ?? {}).sort((a, b) => b[1] - a[1]);
  const byClient = Object.entries(counts.client ?? {}).sort((a, b) => b[1] - a[1]);
  if (byName.length === 0 && byClient.length === 0 && !incomplete) return null;

  return (
    <Section title="Evidence breakdown">
      {incomplete && (
        <Note severity="warning" title="Breakdown incomplete">
          <p>More than 1,000 distinct clients or names matched this alert; counts beyond the cap are grouped.</p>
        </Note>
      )}
      {byName.length > 0 && (
        <FactList
          rows={byName.slice(0, 10).map(([name, n]) => ({
            label: displayText(name, flagged),
            value: fmt(n),
          }))}
        />
      )}
      {byClient.length > 0 && (
        <details>
          <summary>By client ({fmt(byClient.length)})</summary>
          <FactList
            rows={byClient.slice(0, 10).map(([clientKey, n]) => ({
              label: escapeControl(clientKey),
              value: fmt(n),
            }))}
          />
        </details>
      )}
    </Section>
  );
}

export function LiveAlertEvidence({
  alert,
  keepsEvidence,
  flagged,
  selectedRecordId,
  onSelectRecord,
  go,
}: {
  alert: Alert;
  keepsEvidence: boolean | undefined;
  flagged: ReadonlySet<string>;
  selectedRecordId: string | null;
  onSelectRecord: (recordId: string | null) => void;
  go: Go;
}) {
  const qc = useQueryClient();
  const [deleted, setDeleted] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) =>
      unwrap(
        client.GET("/api/ui/v1/alerts/{id}/evidence", {
          params: { path: { id: alert.id }, query: { ...(cursor ? { cursor } : {}), limit: 50 } },
          signal,
        }),
      ),
    [alert.id],
  );

  // Use usePagedList so concurrent inserts only fetch the newest page and join via withNewest,
  // avoiding N-page refetch storms while preserving older loaded pages.
  const evidenceQuery = usePagedList<EvidenceView>({
    queryKey: qk.alertEvidence(alert.id),
    fetchPage,
    rowKey: (row) => row.id,
  });

  useUiEvent((ev) => {
    if (ev.type === "resync") {
      invalidateFresh(qc, { queryKey: qk.alertEvidence(alert.id), exact: true });
      if (selectedRecordId) {
        invalidateFresh(qc, { queryKey: qk.alertEvidenceCopy(alert.id, selectedRecordId), exact: true });
      }
      return;
    }
    if (ev.type !== "alert") return;
    const { alerts, truncated } = alertsOf(ev.data);
    const mine = alerts.find((item) => item.id === alert.id);
    if (mine?.deleted) {
      setDeleted(true);
      invalidateFresh(qc, { queryKey: qk.alert(alert.id), exact: true });
      return;
    }
    if (truncated || mine) {
      refreshPagedLists(qc, { queryKey: qk.alertEvidence(alert.id), exact: true });
      if (selectedRecordId) {
        invalidateFresh(qc, { queryKey: qk.alertEvidenceCopy(alert.id, selectedRecordId), exact: true });
      }
    }
  });

  const pages = useMemo(() => evidenceQuery.data?.pages ?? [], [evidenceQuery.data?.pages]);
  const firstPage = pages[0];
  const items: EvidenceRecord[] = useMemo(() => pages.flatMap((p) => p.items), [pages]);
  const answers: EvidenceAnswer[] = useMemo(() => {
    const seen = new Set<string>();
    const out: EvidenceAnswer[] = [];
    for (const p of pages) {
      for (const a of p.answers) {
        const key = `${a.source}:${a.answer_id}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(a);
        }
      }
    }
    return out;
  }, [pages]);
  const retainedTotal = firstPage?.total ?? 0;
  const examples = firstPage?.examples ?? [];
  const rule = firstPage?.rule ?? null;
  const unreferencedAnswers = useMemo(() => {
    const refIds = new Set(items.map((it) => it.answer_id).filter((id): id is string => Boolean(id)));
    return answers.filter((a) => a.source !== "log" || !refIds.has(a.answer_id));
  }, [items, answers]);

  async function handleExportSnapshot() {
    setExportError("");
    setExporting(true);
    try {
      // Always export the server's atomic point-in-time snapshot; never synthesize partial loaded pages.
      await download(`/alerts/${alert.id}/evidence/export`, undefined, `picket-alert-${alert.id}-evidence.json`);
    } catch (e) {
      setExportError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  if (deleted) {
    return (
      <Note severity="warning" title="Alert deleted">
        <p>This alert and its retained evidence were deleted on Core.</p>
      </Note>
    );
  }

  if (evidenceQuery.isFetching && !firstPage) {
    return <p>Loading alert evidence…</p>;
  }

  if (evidenceQuery.error && !firstPage) {
    return (
      <Note severity="critical" title="Could not load alert evidence">
        <p>{errorMessage(evidenceQuery.error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={() => void evidenceQuery.refetch()}>
            Retry
          </button>
        </div>
      </Note>
    );
  }

  const hasAnyEvidence = retainedTotal > 0 || items.length > 0 || answers.length > 0 || examples.length > 0;

  return (
    <>
      {evidenceQuery.error && firstPage && (
        <div role="alert">
          <Note
            severity="warning"
            title="Could not refresh or load more evidence"
            action={
              <button
                type="button"
                className="text-link"
                disabled={evidenceQuery.isFetching}
                onClick={() => {
                  if (evidenceQuery.isFetchNextPageError) {
                    void evidenceQuery.fetchNextPage();
                  } else {
                    void evidenceQuery.refetch();
                  }
                }}
              >
                Retry
              </button>
            }
          >
            <p>{errorMessage(evidenceQuery.error)}</p>
          </Note>
        </div>
      )}

      <Section title="Evidence summary">
        <FactList
          rows={[
            { label: "Total occurrences", value: fmt(alert.count) },
            { label: "Retained copies", value: fmt(retainedTotal) },
            { label: "Loaded copies", value: `${fmt(items.length)} of ${fmt(retainedTotal)}` },
            ...(answers.length > 0 ? [{ label: "Preserved upstream answers", value: fmt(answers.length) }] : []),
          ]}
        />
        {alert.count > retainedTotal && (
          <p>
            Total occurrences ({fmt(alert.count)}) is tracked separately from retained evidence copies (
            {fmt(retainedTotal)}).
          </p>
        )}
        {!hasAnyEvidence && (
          <p>
            {keepsEvidence === false
              ? "This alert kind does not retain query evidence copies."
              : "No evidence copies are retained for this alert."}
          </p>
        )}
      </Section>

      {exportError && (
        <div role="alert">
          <Note severity="warning" title="Could not export evidence snapshot">
            <p>{exportError}</p>
          </Note>
        </div>
      )}

      <QuickActions>
        <ActionHint hint="Download a consistent Core snapshot of all retained evidence pages and preserved DNS wire bytes as JSON.">
          <button
            type="button"
            className="action secondary"
            disabled={exporting}
            onClick={() => void handleExportSnapshot()}
          >
            <Download /> {exporting ? "Exporting…" : "Export evidence"}
          </button>
        </ActionHint>
      </QuickActions>

      {selectedRecordId && (
        <SelectedEvidenceCopy
          alertId={alert.id}
          recordId={selectedRecordId}
          flagged={flagged}
          go={go}
          onClose={() => onSelectRecord(null)}
        />
      )}

      {items.length > 0 && (
        <Section title={`Retained copies (loaded ${fmt(items.length)} of ${fmt(retainedTotal)})`}>
          <div className="check-history">
            <ol>
              {items.map((item) => (
                <li key={item.id} className="row">
                  <div>
                    <button
                      type="button"
                      className="text-link"
                      onClick={() => onSelectRecord(item.id)}
                    >
                      <FileText size={14} /> {displayText(item.qname, flagged)}
                    </button>{" "}
                    <State tone={decisionTone(item.decision)}>
                      {names[item.decision] ?? escapeControl(item.decision)}
                    </State>
                    <small>
                      {" "}
                      · {escapeControl(item.qtype)} · {escapeControl(item.device || item.source_addr)}
                      {item.response ? " · DNS wire preserved" : ""}
                    </small>
                  </div>
                  <span>{relativeTime(item.ts)}</span>
                </li>
              ))}
            </ol>
          </div>
          {evidenceQuery.hasNextPage && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                disabled={evidenceQuery.isFetching}
                onClick={() => void evidenceQuery.fetchNextPage()}
              >
                {evidenceQuery.isFetching ? "Loading…" : "Load more copies"}
              </button>
            </div>
          )}
        </Section>
      )}

      {unreferencedAnswers.length > 0 && (
        <Section title={`Validation and cross-check answers (${fmt(unreferencedAnswers.length)})`}>
          {unreferencedAnswers.map((ans) => (
            <div key={`${ans.source}:${ans.answer_id}`}>
              <small>
                {escapeControl(ans.source)} · {escapeControl(ans.answer_id)} ({fmt(decodedBytesSize(ans.wire))} bytes)
              </small>
              <DecodedDnsBlock decoded={ans.decoded} records={ans.records} flagged={flagged} />
            </div>
          ))}
        </Section>
      )}

      <WireExamplesSection examples={examples} />

      {firstPage && (
        <EvidenceBreakdownSection
          counts={firstPage.counts}
          incomplete={firstPage.incomplete}
          flagged={flagged}
        />
      )}

      {rule && <CaptureRuleSection rule={rule} />}
    </>
  );
}
