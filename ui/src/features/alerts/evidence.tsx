// An alert's evidence as an explanation first (DESIGN §6.11): which records the alert copies,
// who asked for what, then the copies; one copy opens over the page (`?copy=`), with what the
// record says in words before the record as core stored it. The data layer is evidence-data.ts.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { DownloadIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Facts, Panel } from "@/components/patterns/page";
import { PagedListError, QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import type { Alert } from "@/api/types";
import { EdgeLink } from "@/features/edges/edge-link";
import { DeviceLink, DeviceQueries } from "@/features/devices/link";
import { DeviceName } from "@/features/devices/names";
import { DecisionBadge } from "@/features/queries/evidence";
import { reasonWords } from "@/features/queries/reason";
import { saveBase64, saveJson } from "@/lib/bytes";
import { formatNumber, formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { copyKeys, fetchAllEvidence, type Copy, type Evidence, type useEvidence } from "./evidence-data";
import { requestScope, type AlertSearch } from "./search";

type EvidenceQuery = ReturnType<typeof useEvidence>;

/** A file name part from an edge id (any character a file name can't hold as `_`). */
const fileSafe = (v: string) => v.replace(/[^A-Za-z0-9._-]/g, "_");

const link = "underline underline-offset-2";

/** Which records an alert copies, in words (`EvidenceView.rule`). */
function ruleText(rule: NonNullable<Evidence["rule"]>): string {
  const parts = [rule.domain === "." ? "records for the DNS root itself" : `records for ${rule.domain} and names under it`];
  if (rule.edge) parts.push(`on edge ${rule.edge}`);
  if (rule.device) parts.push(`from ${rule.device}`);
  if (rule.profiles?.length) parts.push(`in profiles ${rule.profiles.join(", ")}`);
  if (rule.decisions?.length) parts.push(`decided ${rule.decisions.join(" or ")}`);
  if (rule.answers) parts.push("or whose answer names it");
  if (rule.ips?.length) parts.push(`or whose answer holds ${rule.ips.join(", ")}`);
  return escapeControl(parts.join(", "));
}

interface CountRow {
  key: string;
  n: number;
  other?: boolean;
}

/** One breakdown (clients or names) with its "other" count. */
function CountTable({ title, counts, other }: { title: string; counts: Record<string, number> | undefined; other: number | undefined }) {
  const rows: CountRow[] = Object.entries(counts ?? {})
    .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
    .map(([key, n]) => ({ key, n }));
  if (other) rows.push({ key: "others (past 1,000 distinct)", n: other, other: true });
  return (
    <CollectionTable
      label={`Evidence counts per ${title.toLowerCase()}`}
      rows={rows}
      rowKey={(r) => (r.other ? "\tother" : r.key)}
      rowLabel={(r) => r.key}
      empty={<p className="text-small text-muted-foreground">No records counted per {title.toLowerCase()}.</p>}
      columns={[
        { id: "key", header: title, priority: "primary", cell: (r) => (r.other ? <span className="text-muted-foreground">{r.key}</span> : <SafeText mono>{r.key}</SafeText>) },
        { id: "n", header: "Records", priority: "status", align: "right", className: "tabular-nums", cell: (r) => formatNumber(r.n) },
      ]}
    />
  );
}

/** The id a copy is opened by in the URL: its record's id, or its key where core gave none. */
const refOf = (c: Copy, key: string) => (typeof c.id === "string" && c.id ? c.id : key.replace(/\t/g, "/"));

const ANSWER_SOURCE: Record<string, { label: string; help: string }> = {
  log: { label: "Logged by an edge", help: "An upstream answer an edge logged" },
  validator: { label: "DNSSEC validator", help: "The DNSSEC validator's own answer (DNSKEY, DS)" },
  crosscheck: { label: "Cross-check resolver", help: "The cross-check resolver's answer" },
};

const deviceOf = ({ it }: { it: Copy }) => <DeviceName mac={it.device ?? it.source_addr} edge={it.edge} />;

/** One copy in words, then as core stored it. */
function CopyDetail({ copy: it, alertId }: { copy: Copy; alertId: number }) {
  const who = it.device ?? it.source_addr;
  const scope = requestScope(it.edge, it.ts);
  // The same words as the record's own page (features/queries/reason.ts), not the reason's raw fields.
  const reason = it.decision ? reasonWords(it.decision, it.reason, it.profile).sentence : "";
  const answers = Array.isArray(it.answers) ? it.answers : [];
  const items: [React.ReactNode, React.ReactNode][] = [
    ["When", formatTime(it.ts)],
    [
      "Asked for",
      <>
        <SafeText mono>{it.qname}</SafeText> <span className="text-muted-foreground">{escapeControl(it.qtype)}</span>
      </>,
    ],
    [
      "Decision",
      <span className="flex flex-col items-start gap-1">
        <DecisionBadge decision={it.decision} />
        {reason && <span className="text-small text-muted-foreground">{escapeControl(reason)}</span>}
      </span>,
    ],
    [
      "Device",
      who ? (
        <span className="flex flex-wrap gap-x-3">
          <DeviceLink id={it.device_id} search={scope} className={link}>
            <DeviceName mac={who} edge={it.edge} />
          </DeviceLink>
          <DeviceQueries id={it.device_id} address={it.source_addr} search={scope} className={link}>
            View surrounding queries
          </DeviceQueries>
        </span>
      ) : (
        "Not reported"
      ),
    ],
  ];
  if (it.device && it.source_addr) items.push(["Source address", <SafeText mono>{it.source_addr}</SafeText>]);
  if (it.profile)
    items.push([
      "Profile",
      <Link to="/profiles/$profileId" params={{ profileId: it.profile }} className={link}>
        <SafeText>{it.profile}</SafeText>
      </Link>,
    ]);
  items.push([
    "Edge",
    <EdgeLink key="edge" edge={it.edge} className={link}>
      <SafeText>{it.edge}</SafeText>
    </EdgeLink>,
  ]);
  if (answers.length) items.push(["Answered with", <SafeText mono>{answers.join(", ")}</SafeText>]);
  return (
    <div className="space-y-4">
      <Facts items={items} />
      {it.incomplete && <StatusText tone="attention">Only the logged preview of the answer is known (it was cut short, or stored without its answer).</StatusText>}
      {it.response && (
        <Button size="sm" variant="outline" onClick={() => saveBase64(it.response, `alert-${alertId}-reply-${fileSafe(it.edge)}-${it.seq}.bin`)}>
          <DownloadIcon /> Download the reply&apos;s wire
        </Button>
      )}
      <p className="text-small text-muted-foreground">This copy stays with the alert until the alert is deleted. The record in Queries is kept only as long as the query log is.</p>
      <details className="text-small">
        <summary className="cursor-pointer text-muted-foreground">The copy as core stored it</summary>
        <JsonBlock value={it} className="mt-1 max-h-96" />
      </details>
    </div>
  );
}

function EvidenceBody({ ev, alertId }: { ev: Evidence; alertId: number }) {
  // The open copy is named by its record in the URL: newer copies come first on a refresh and
  // shift the rows, and Back closes it.
  const search: AlertSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const items = ev.items;
  const keys = React.useMemo(() => copyKeys(items), [items]);
  const rows = React.useMemo(
    () =>
      items.map((it, i) => {
        const key = keys[i] ?? String(i);
        return { it, key, ref: refOf(it, key) };
      }),
    [items, keys],
  );
  type Row = (typeof rows)[number];
  const open = search.copy ? rows.find((r) => r.ref === search.copy) : undefined;
  const show = (ref: string | undefined) => void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, copy: ref })) as never, replace: ref === undefined, resetScroll: false });
  const other = (k: string) => Object.values(ev.counts[k] ?? {}).reduce((x, y) => x + y, 0);
  const columns: Column<Row>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: ({ it, ref }) => (
        <span className="flex flex-col gap-0.5">
          <Link to="." search={((prev: Record<string, unknown>) => ({ ...prev, copy: ref })) as never} resetScroll={false} className="underline-offset-2 hover:underline" data-copy={ref} onClick={(e) => e.stopPropagation()}>
            <SafeText mono>{it.qname}</SafeText> <span className="text-caption text-muted-foreground">{escapeControl(it.qtype)}</span>
          </Link>
          <span className="text-caption text-muted-foreground sm:hidden">{formatTime(it.ts)}</span>
        </span>
      ),
    },
    {
      id: "decision",
      header: "Decision",
      priority: "status",
      cell: ({ it }) => (
        <span className="flex flex-wrap items-center gap-1">
          <DecisionBadge decision={it.decision} />
          {it.incomplete && (
            <StatusBadge tone="attention" title="Only the logged preview is known (cut short, or stored without its answer)">
              incomplete
            </StatusBadge>
          )}
        </span>
      ),
    },
    // Below sm the time is under the name (above): the column is hidden there, and not repeated in the row's disclosure.
    { id: "time", header: "Time", priority: "status", hiddenBelowSm: true, className: "text-small whitespace-nowrap", cell: ({ it }) => formatTime(it.ts) },
    { id: "device", header: "Device", priority: "detail", from: "md", className: "text-small", cell: deviceOf },
    { id: "edge", header: "Edge", priority: "detail", from: "lg", className: "text-small", cell: ({ it }) => <SafeText>{it.edge}</SafeText> },
  ];
  return (
    <div className="panel-table-group space-y-4">
      {ev.rule ? <p className="text-body">Copies {ruleText(ev.rule)}.</p> : <p className="text-body text-muted-foreground">This alert copies no further records.</p>}
      {ev.incomplete && <StatusText tone="attention">Breakdown incomplete: further clients or names are counted as others</StatusText>}
      {Object.keys(ev.counts).length > 0 && (
        <div className="grid gap-4 md:grid-cols-2">
          <CountTable title="Client" counts={ev.counts.client} other={other("client_other")} />
          <CountTable title="Name" counts={ev.counts.name} other={other("name_other")} />
        </div>
      )}
      <div className="panel-table-group space-y-2">
        <h3 className="text-body font-medium" data-testid="evidence-copies">
          Copies ({items.length < ev.total ? `${formatNumber(items.length)} of ${formatNumber(ev.total)}` : formatNumber(ev.total)})
        </h3>
        <CollectionTable
          label="Evidence copies"
          columns={columns}
          rows={rows}
          rowKey={(r) => r.key}
          rowLabel={(r) => r.it.qname || "the copy"}
          selectedRow={open?.key}
          onRowClick={(r) => show(open?.key === r.key ? undefined : r.ref)}
          empty={<p className="text-small text-muted-foreground">No copies yet.</p>}
        />
      </div>
      {ev.answers.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-body font-medium">Answers the copies refer to ({ev.answers.length})</h3>
          <ul className="space-y-2">
            {ev.answers.map((ans) => {
              const src = ANSWER_SOURCE[ans.source];
              return (
                <li key={ans.answer_id} className="rounded-md border p-2 text-body">
                  <div className="flex flex-wrap items-center gap-2">
                    <Mono>{escapeControl(ans.answer_id)}</Mono>
                    <span className="text-small text-muted-foreground" title={src?.help}>
                      {src?.label ?? escapeControl(ans.source)}
                    </span>
                    <Button size="sm" variant="outline" onClick={() => saveBase64(ans.wire, `alert-${alertId}-answer-${ans.answer_id}.bin`)}>
                      <DownloadIcon /> Download wire
                    </Button>
                  </div>
                  <pre className="mt-1 max-h-40 overflow-auto rounded-md bg-muted p-2 font-mono text-small break-all whitespace-pre-wrap">{ans.records.map(escapeControl).join("\n")}</pre>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      <DetailSheet
        open={search.copy !== undefined}
        onClose={() => show(undefined)}
        title={open ? `${escapeControl(open.it.qname || "A copy")} at ${formatTime(open.it.ts)}` : "Evidence copy"}
        description={
          <>
            One record this alert copied, as the edge logged it.{" "}
            {open && typeof open.it.id === "string" && open.it.id && (
              <Link to="/queries/$recordId" params={{ recordId: open.it.id }} className={link}>
                Open the record in Queries
              </Link>
            )}
          </>
        }
        returnFocus={() => document.querySelector<HTMLElement>(`[data-copy="${CSS.escape(search.copy ?? "")}"]`)}
      >
        {open ? (
          <CopyDetail copy={open.it} alertId={alertId} />
        ) : (
          <p className="text-body text-muted-foreground">This copy is not among the {formatNumber(items.length)} loaded. It may be older (load older copies), or core has dropped it to make room for newer ones.</p>
        )}
      </DetailSheet>
    </div>
  );
}

/**
 * An alert's evidence: the copies of the related records with counts per client and name, a page
 * at a time, and the download of all of it.
 */
export function EvidencePanel({ alert: a, evidence, note }: { alert: Alert; evidence: EvidenceQuery; /** What the alert itself says about evidence it could not keep, above the copies. */ note?: React.ReactNode }) {
  const { pages, view } = evidence;
  const { outcome, run, clear, busy } = useOutcome();
  const download = () =>
    void run(
      {
        doing: "Reading every copy for the download…",
        done: ({ evidence: all, consistent }) =>
          consistent
            ? `Saved ${formatNumber(all.items.length)} ${all.items.length === 1 ? "copy" : "copies"} as alert-${a.id}-evidence.json.`
            : `The evidence changed while it downloaded (copies kept coming in): the file has ${formatNumber(all.items.length)} of ${formatNumber(all.total)} copies and may miss some or hold some core has dropped since. Download again for an exact copy.`,
        failed: "The evidence was not downloaded",
      },
      async () => {
        const r = await fetchAllEvidence(a.id);
        saveJson(r.evidence, `alert-${a.id}-evidence.json`);
        return r;
      },
    );
  return (
    <Panel
      title="Evidence"
      description="Copies of the log records behind this alert, newest stored first. They are kept until the alert is deleted, however short the query log's retention is. At most the number Settings allows per alert is kept: the first half and the latest half, so copies in between can be missing. The counts cover every record, per client and per name, up to 1,000 distinct of each."
      actions={
        view.data && (
          <Button size="sm" variant="outline" disabled={busy} title="Every copy, all pages, as one JSON file" onClick={download}>
            <DownloadIcon /> Download evidence
          </Button>
        )
      }
    >
      <OutcomeNote outcome={outcome} onDismiss={clear} className="mb-3" />
      {note}
      <QueryView query={view} what="Alert evidence" rows={4}>
        {(ev) => (
          <div className="panel-table-group space-y-3">
            <EvidenceBody ev={ev} alertId={a.id} />
            <PagedListError query={pages} placement="bottom" what="older copies" />
            {pages.hasNextPage && (
              // Held while any read is out: a next page sent during an event's refresh would
              // replace it, and the new copies wouldn't come (api/events.ts).
              <Button variant="outline" onClick={() => void pages.fetchNextPage()} disabled={pages.isFetching}>
                Load older copies
              </Button>
            )}
            {!pages.hasNextPage && ev.items.length < ev.total && (
              // Every older copy is loaded, yet core counts more: they were stored after the
              // first page was read, and come on a fresh first page (never behind a cursor).
              <p className="flex flex-wrap items-center gap-2 text-small text-muted-foreground" data-testid="evidence-newer">
                {formatNumber(ev.total - ev.items.length)} newer {ev.total - ev.items.length === 1 ? "copy was" : "copies were"} stored since the first page was read.
                <Button size="sm" variant="outline" onClick={() => void pages.refetch()} disabled={pages.isFetching}>
                  Show the newest
                </Button>
              </p>
            )}
          </div>
        )}
      </QueryView>
    </Panel>
  );
}

function WireExampleView({ example, index, alertId }: { example: Evidence["examples"][number]; index: number; alertId: number }) {
  const rec = (example.record ?? {}) as Record<string, unknown>;
  const decoded = (example.decoded ?? {}) as { decoded?: { addrs?: string[]; hints?: string[]; chain?: string[]; targets?: string[] }; error?: unknown };
  const list = (v: unknown) => (Array.isArray(v) && v.length ? v.map((x) => escapeControl(String(x))).join(", ") : "none");
  // Core checks the logged answers against the A/AAAA addresses and the HTTPS/SVCB address hints
  // together (logs/wire.rs `compare`), so the hints show with the addresses.
  const hints = decoded.decoded?.hints ?? [];
  const decodedAnswers = [decoded.decoded?.addrs?.length ? list(decoded.decoded.addrs) : null, hints.length ? `hints ${list(hints)}` : null].filter(Boolean).join("; ") || "none";
  const rows: { what: string; logged: React.ReactNode; decoded: React.ReactNode }[] = [];
  if (decoded.error !== undefined)
    rows.push({ what: "Decode", logged: "", decoded: <SafeText className="text-critical-foreground">{typeof decoded.error === "string" ? decoded.error : JSON.stringify(decoded.error)}</SafeText> });
  rows.push(
    { what: "Answers", logged: list(rec.answers), decoded: decodedAnswers },
    { what: "CNAME chain", logged: list(rec.cname), decoded: list(decoded.decoded?.chain) },
    { what: "Targets", logged: list(rec.targets), decoded: list(decoded.decoded?.targets) },
  );
  return (
    <li className="rounded-md border p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="flex flex-wrap items-center gap-2 text-body font-medium">
          Example {index + 1} <span className="font-normal text-muted-foreground">{escapeControl(example.kind)}</span> <SafeText mono>{typeof rec.qname === "string" ? rec.qname : undefined}</SafeText>
          <span className="text-small font-normal text-muted-foreground">{formatTime(example.at)}</span>
        </span>
        <Button size="sm" variant="outline" disabled={!example.wire} onClick={() => saveBase64(example.wire, `wire-mismatch-${alertId}-${index + 1}.bin`)}>
          <DownloadIcon /> Download as fuzz case
        </Button>
      </div>
      <CollectionTable
        label={`Example ${index + 1}`}
        rows={rows}
        rowKey={(r) => r.what}
        rowLabel={(r) => r.what}
        columns={[
          { id: "what", header: "Part", priority: "primary", cell: (r) => r.what },
          { id: "logged", header: "The edge logged", priority: "status", className: "font-mono text-small", cell: (r) => r.logged },
          { id: "decoded", header: "Core decoded", priority: "status", className: "font-mono text-small", cell: (r) => r.decoded },
        ]}
      />
      <details className="mt-2 text-small">
        <summary className="cursor-pointer text-muted-foreground">The record and the decode as core stored them</summary>
        <JsonBlock value={{ record: example.record, decoded: example.decoded }} className="mt-1 max-h-60" />
      </details>
    </li>
  );
}

/** A wire_mismatch alert's examples: answers whose bytes, decoded by core, disagree with what the edge logged. */
export function WireExamples({ alert: a, evidence }: { alert: Alert; evidence: EvidenceQuery }) {
  return (
    <Panel title="Examples" description="Up to 20 answers that core decoded differently from what the edge logged about them. Each can be saved as a test case for the decoders.">
      <QueryView query={evidence.view} what="Wire-mismatch examples" rows={3} empty={<p className="text-body text-muted-foreground">No examples kept (the evidence budget was full).</p>} isEmpty={(ev) => ev.examples.length === 0}>
        {(ev) => (
          <ul className="space-y-3">
            {ev.examples.map((ex, i) => (
              <WireExampleView key={i} example={ex} index={i} alertId={a.id} />
            ))}
          </ul>
        )}
      </QueryView>
    </Panel>
  );
}
