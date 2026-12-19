import { useRef, useState } from "react";
import { ArrowUpRight, Info, Search } from "lucide-react";
import { escapeControl } from "../src/lib/text";
import { DataTable, limit } from "./table";
import { CopyValue } from "./copy";
import { icons } from "./icons";
import type { DetailProps } from "./inventory";
import { fmt, purpose, type Bundle } from "./model";
import { Choice, Note, Pop, Toggle } from "./shared";

function omittedCount(report: NonNullable<Bundle["coverage"]>) {
  return report.omitted.reduce((total, group) => total + group.rules.length, 0);
}

export function CoverageDetails({ id, ctx }: { id?: string; ctx: DetailProps }) {
  const { data, go } = ctx;
  const [mode, setMode] = useState<"All" | "Omitted" | "Reduced">("All");
  const [query, search] = useState("");
  const [start, setStart] = useState(0);
  const top = useRef<HTMLDivElement>(null);
  const bundle = data.bundles.find((b) => b.id === id);
  const report = bundle?.coverage;
  if (!bundle?.archiveUrl || !report) return <Note>No coverage details are available for this archive.</Note>;

  const omitted = report.omitted.flatMap(({ rules, feed, reason, explanation }) =>
    rules.map((rule) => ({ rule, feed, reason, explanation })));
  const reduced = report.narrowed.map((entry) => ({ ...entry, reason: "Exact only" }));
  const all = [...omitted, ...reduced];
  const categories = { All: all, Omitted: omitted, Reduced: reduced };
  const feeds = new Map(data.feeds.map((feed) => [feed.id, feed.name]));
  const term = query.trim().toLowerCase();
  const rows = categories[mode].filter(
    (r) => !term || [r.rule, r.reason, feeds.get(r.feed)].some((s) => s?.toLowerCase().includes(term)));
  function changePage(next: number) {
    setStart(next);
    top.current?.closest(".tab-body")?.scrollTo(0, 0);
  }
  return (
    <div className="feed-records coverage" ref={top}>
      <div className="coverage-intro">
        <a className="text-link" {...go.link("bundles", bundle.id)}>{bundle.name} <ArrowUpRight aria-hidden size={14} /></a>
        <p>Only the Suricata archive is affected. DNS filtering is unchanged.</p>
      </div>
      <fieldset className="segments" aria-label="Coverage">
        {(["All", "Omitted", "Reduced"] as const).map((label) => (
          <button type="button" key={label} aria-pressed={label === mode} onClick={() => { setMode(label); changePage(0); }}>
            {label}<span>{fmt(categories[label].length)}</span>
          </button>
        ))}
      </fieldset>
      <div className="record-tools">
        <label className="source-search">
          <Search />
          <input type="search" aria-label="Search coverage" placeholder="Search rules, feeds or reasons" value={query}
            onChange={(e) => { search(e.target.value); changePage(0); }} />
        </label>
      </div>
      <DataTable label="Suricata coverage" className="records" count={rows.length} total={all.length}
        start={start} setPage={changePage} noun={rows.length === 1 ? "rule" : "rules"}
        empty={<p className="muted">No matching rules.</p>}>
        <colgroup><col /><col style={{ width: "36%" }} /></colgroup>
        <thead><tr><th>Rule and source feed</th><th>Reason</th></tr></thead>
        <tbody>
          {rows.slice(start, start + limit).map(({ feed, rule, reason, explanation }, i) => (
            <tr key={start + i}>
              <td>
                <code>{escapeControl(rule)}</code>
                {feeds.has(feed) ? (
                  <a className="text-link" {...go.link("feeds", feed, undefined, "Records")}>
                    {feeds.get(feed)} <ArrowUpRight aria-hidden size={13} />
                  </a>
                ) : <small>Feed unavailable</small>}
              </td>
              <td>
                <div className="coverage-reason">
                  {reason}
                  <Pop label={reason} trigger={<Info size={15} aria-hidden />} buttonClass="record-info-trigger">
                    {explanation}
                  </Pop>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </div>
  );
}

export function IdsIntegration({ data, id, go, demo, changed }: Pick<DetailProps, "data" | "go" | "demo" | "changed"> & { id?: string }) {
  const bundles = data.bundles.filter((b) => b.suricata_rules !== undefined || b.rulesUrl);
  const selected = id ? bundles.find((b) => b.id === id) : bundles[0];
  const coverage = selected?.coverage;
  const omitted = coverage ? omittedCount(coverage) : 0;
  const narrowed = coverage?.narrowed.length ?? 0;
  const suricataHelp = selected?.purpose === "allow"
    ? "Suppress matching Picket alerts without affecting other IDS rules."
    : "Raise alerts for matching traffic in Suricata 8.0.7 or later.";
  const omittedLabel = omitted === 1 ? "entry omitted" : "entries omitted";
  const narrowedLabel = narrowed === 1 ? "rule covers" : "rules cover";
  return (
    <div className="browser-integration">
      <section>
        <h2>
          <icons.ids /> Suricata rules
        </h2>
        {bundles.length ? (
          <>
            <div className="browser-controls">
              <Choice
                label="Bundle"
                value={selected?.id ?? ""}
                inherited="Select a bundle"
                options={bundles.map((b) => ({ value: b.id, label: b.name + " · " + purpose(b.purpose) }))}
                onChange={(next) => go("ids", next)}
              />
            </div>
            {selected?.suricata_rules !== undefined && (
              <div className="suricata-download">
                <Toggle
                  label="Generate rules from domains and IPs"
                  help="Publish a ruleset and its datasets for Suricata 8.0.7 or later. Only supported domain and IP matches are included. Original signatures are published separately."
                  value={selected.suricata_rules}
                  onChange={(enabled) => {
                    demo.editBundle(selected.id, selected.name, { suricata_rules: enabled });
                    changed("Changes saved");
                  }}
                />
                <p>{suricataHelp}</p>
                {selected.suricataPending && <output className="status-text blue">Building the first archive…</output>}
                {selected.archiveUrl && (omitted > 0 || narrowed > 0) && (
                  <Note severity="warning" title="Partial coverage" action={
                    <a className="text-link" {...go.link("ids", selected.id, undefined, "Coverage")}>
                      View details <ArrowUpRight aria-hidden size={14} />
                    </a>
                  }>
                    {omitted > 0 && <div>{fmt(omitted)} {omittedLabel} from the archive.</div>}
                    {narrowed > 0 && <div>{fmt(narrowed)} {narrowedLabel} fewer subdomains in Suricata.</div>}
                  </Note>
                )}
                {selected.archiveUrl && (
                  <div className="subscription">
                    <CopyValue key={selected.id} value={selected.archiveUrl} label="Copy Suricata archive URL" />
                  </div>
                )}
              </div>
            )}
            {selected?.rulesUrl && (
              <div className="suricata-download subscription">
                <strong>Original signatures</strong>
                <p>Rules supplied directly by this bundle’s Suricata feeds.</p>
                <CopyValue key={selected.id} value={selected.rulesUrl} label="Copy Suricata rules URL" />
              </div>
            )}
            {!selected && <p>This bundle is unavailable. Select another bundle.</p>}
          </>
        ) : (
          <p>Create a Block or Allow bundle, or add a Suricata feed to an IDS bundle.</p>
        )}
      </section>
    </div>
  );
}
