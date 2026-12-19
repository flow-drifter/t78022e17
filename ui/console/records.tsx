import { Popover } from "@base-ui/react/popover";
import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { Check, ChevronDown, Funnel, Info, Pencil, Plus, Search, Trash, X } from "lucide-react";
import { InlineEdit } from "./actions";
import { exampleRule, parseList, ruleValue, sourceRows, writeSource, type SourceRow } from "./feed-files";
import type { DetailProps } from "./inventory";
import { isDnsLabel, type Feed } from "./model";
import { PermanentRule } from "./query";
import { isIpAddress } from "../src/lib/ip";
import { ruleFor, ruleReach } from "../src/features/bundles/rule";
import { relativeTime } from "./time";
import { FactList, Pop, Toggle } from "./shared";
import { DataTable, FilterPanel, SelectPage, limit, toggle } from "./table";

// Only a few provider rules are captured in the offline fixture. Generate the rest
// on demand for browsing, without inserting synthetic matches into policy checks.
function browse(feed: Feed, lines: SourceRow[], types: string[], query: string, editing?: number) {
  const totals = feed.status.totals;
  const dns = totals.dns ?? 0;
  const ip = totals.ip ?? 0;
  const total = feed.provider ? Math.max(lines.length, dns + ip + (totals.browser ?? 0)) : lines.length;
  const kind = (i: number) => {
    if (lines[i]?.comment) return "Comment";
    if (feed.format === "suricata") return "IDS";
    if (feed.provider) return i < dns ? "DNS" : i < dns + ip ? "IP" : "Browser";
    const record = feed.recordKinds.get(ruleValue(lines[i]?.text ?? "", feed.format));
    return record === "ip" ? "IP" : record === "browser" ? "Browser" : "DNS";
  };
  function text(i: number) {
    if (i < lines.length) return lines[i]?.text ?? "";
    if (feed.format === "suricata") return `Sample signature ${(i + 1)}`;
    if (i < dns) return `||${feed.id}-${(i + 1)}.example^`;
    if (i < dns + ip) return "192.0.2.0/24";
    return `example.org##.promo-${(i - dns - ip + 1)}`;
  }
  const term = query.trim().toLowerCase();
  const domain = term.replaceAll("[.]", ".");
  const matches: number[] = [];
  const filtering = types.length > 0 || !!term;
  if (filtering) {
    for (let i = 0; i < total; i++) {
      if (types.length && i !== editing && !types.includes(kind(i))) continue;
      if (!term || i === editing) {
        matches.push(i);
        continue;
      }
      const line = text(i).toLowerCase();
      if (line.includes(term) || (domain !== term && line.includes(domain))) matches.push(i);
    }
  }
  const count = filtering ? matches.length : total;
  return {
    count,
    total,
    page: (start: number) =>
      Array.from({ length: Math.min(limit, count - start) }, (_, offset) => {
        const i = filtering ? required(matches[start + offset], "matching line") : start + offset;
        return { i, type: kind(i), text: text(i) };
      }),
  };
}

export function FeedRecords({ feed, ctx, children }: { feed: Feed; ctx: DetailProps; children: ReactNode }) {
  const blockingReach = feed.enabled !== false && feed.modes?.dns?.mode !== "drop"
    ? ruleReach("block", feed.id, ctx.data.dnsBundles, ctx.data.profiles) : undefined;
  const blocking = !!blockingReach?.profiles.length;
  const misp = feed.format === "misp-warninglist";
  const editable = !feed.provider && (!misp || !!feed.mispType);
  const file = useMemo(() => feed.source === undefined ? undefined : sourceRows(feed.source, feed.format), [feed.source, feed.format]);
  const saved = useMemo<SourceRow[]>(() => file?.rows ??
    ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => ({ text: r.text })), [file, ctx.data.rules, feed.id]);
  const rules = useMemo(() => new Map(ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => [r.text, r])), [ctx.data.rules, feed.id]);
  const [draft, setDraft] = useState<{ base: SourceRow[]; lines: SourceRow[] }>();
  const [editing, edit] = useState<number>();
  const [selected, select] = useState<number[]>([]);
  const [query, search] = useState("");
  const [types, filter] = useState<string[]>([]);
  const [offset, setOffset] = useState(0);
  const top = useRef<HTMLDivElement>(null);
  const lines = draft?.lines ?? saved;
  const result = useMemo(() => browse(feed, lines, types, query, editing), [feed, lines, types, query, editing]);
  const start = Math.min(offset, Math.floor(Math.max(0, result.count - 1) / limit) * limit);
  const rows = result.page(start);
  const options = feed.format === "suricata" ? [] : ["DNS", "IP", "Browser"].filter(
    (_, i) => [feed.status.totals.dns, feed.status.totals.ip, feed.status.totals.browser][i],
  );
  const hasComments = lines.some((line) => line.comment);
  if (hasComments) {
    if (feed.format === "suricata" && lines.some((line) => !line.comment)) options.push("IDS");
    options.push("Comment");
  }
  function changePage(next: number) {
    setOffset(next);
    edit(undefined);
    top.current?.closest(".tab-body")?.scrollTo(0, 0);
  }
  function changeTypes(next: string[]) {
    filter(next);
    changePage(0);
  }
  function change(next: SourceRow[]) {
    setDraft({ base: draft?.base ?? saved, lines: next });
  }
  function insert(i: number) {
    search("");
    filter([]);
    select([]);
    changePage(Math.floor(i / limit) * limit);
    const next = lines.slice();
    const existing = next[i];
    const prefix = existing?.prefix;
    if (existing && prefix) next[i] = { ...existing, prefix: "" };
    next.splice(i, 0, { text: "", prefix });
    change(next);
    edit(i);
  }
  function remove(indices: number[]) {
    change(lines.filter((_, i) => !indices.includes(i)));
    select([]);
    edit(undefined);
  }
  function cancel() {
    setDraft(undefined);
    edit(undefined);
    select([]);
  }
  function apply() {
    if (!draft || !editable) return;
    if (draft.base.length !== saved.length || draft.base.some((line, i) => saved[i]?.text !== line.text || saved[i].comment !== line.comment))
      throw Error("This list changed. Cancel and review the latest records first.");
    const active = (rows: SourceRow[]) => rows.filter((row) => !row.comment)
      .map((row) => misp ? row.text : ruleValue(row.text.trim(), feed.format));
    const values = active(lines);
    const input = file ? writeSource(lines, feed.format, file) : JSON.stringify({ type: feed.mispType, list: values });
    const rules = values.length ? parseList(input, feed.format, feed, true) : [];
    // Imported files may already repeat a rule. Keep those lines intact.
    const existing = new Map<string, number>();
    for (const value of active(saved)) existing.set(value, (existing.get(value) ?? 0) + 1);
    const duplicate = values.some((value) => {
      const remaining = existing.get(value) ?? 1;
      existing.set(value, remaining - 1);
      return remaining === 0;
    });
    if (rules.length !== new Set(values).size || duplicate)
      throw Error("Use one unique rule per row. Remove empty or duplicate rows.");
    ctx.demo.importRules(feed.id, rules, true, file ? input : undefined);
    cancel();
    ctx.changed("Records updated");
  }
  if (ctx.tab !== "Records") return draft ? <span hidden data-unsaved data-dirty /> : null;
  return (
    <div className="feed-records" ref={top}>
      <div className="record-tools">
        <label className="source-search">
          <Search />
          <input
            type="search"
            aria-label="Search records"
            placeholder="Search records"
            value={query}
            onChange={(e) => {
              search(e.target.value);
              changePage(0);
            }}
          />
        </label>
        {options.length > 1 && (
          <Pop label="Filter records" buttonClass="tool" active={!!types.length} trigger={<Funnel size={16} />}>
            <FilterPanel
              groups={[{ kind: "type", options: options.map((id) => ({ id, label: id, text: id })) }]}
              selected={{ type: types }}
              onChange={(_, v) => changeTypes(toggle(types, v))}
              clear={() => changeTypes([])}
            />
          </Pop>
        )}
        {editable &&
          (selected.length ? (
            <>
              <button className="action secondary danger" onClick={() => remove(selected)}>
                <Trash />
                Remove {selected.length}
              </button>
              <button className="tool" aria-label="Clear selection" title="Clear selection" onClick={() => select([])}>
                <X size={16} />
              </button>
            </>
          ) : (
            <button
              className="action secondary"
              onClick={() => insert(0)}
            >
              <Plus />
              Add
            </button>
          ))}
      </div>
      {types.length > 0 && (
        <div className="filter-chips">
          {types.map((t) => (
            <button className="clear-filter" key={t} onClick={() => changeTypes(toggle(types, t))}>
              {t}
              <X size={13} />
            </button>
          ))}
        </div>
      )}
      <details className="record-counts">
        <summary>
          Records by type <ChevronDown size={14} />
        </summary>
        {children}
      </details>
      {!editable && (
        <p className="muted">
          {feed.provider
            ? "Read-only · Includes illustrative provider records."
            : "Import a MISP warning list in Settings to set the list type."}
        </p>
      )}
      <InlineEdit dirty={!!draft} cancel={cancel} apply={apply}>
        <DataTable
          label="Feed records"
          className="records"
          count={result.count}
          total={result.total}
          start={start}
          setPage={changePage}
          noun={hasComments ? (result.count === 1 ? "line" : "lines") : result.count === 1 ? "record" : "records"}
          empty={<p className="muted">{query || types.length ? "No matching records." : "No records yet."}</p>}
        >
          <colgroup>
            {editable && <col style={{ width: 32 }} />}
            <col />
            {(editable || options.length > 1) && <col style={{ width: editable ? 38 : 68 }} />}
          </colgroup>
          <thead>
            <tr>
              {editable && (
                <th>
                  <SelectPage items={rows.map((r) => r.i)} selected={selected} onChange={select} />
                </th>
              )}
              <th>{misp ? "MISP · " + (feed.mispType ?? "Values") : feed.format === "suricata" ? "Suricata signature" : "Rule"}</th>
              {editable ? <th aria-label="Actions" /> : options.length > 1 && <th>Type</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ i, type, text }) => {
              const active = editing === i;
              const display = escapeControl(text);
              const line = lines[i];
              const rule = rules.get(ruleValue(text, feed.format));
              const firstSeen = rule && ctx.demo.firstSeen(rule);
              const domain = rule?.name.replace(/\.$/, "");
              const allow = blocking && !draft && type === "DNS" && rule?.does === "block" && domain &&
                domain.includes(".") && domain.split(".").every(isDnsLabel) && !isIpAddress(domain) &&
                rule.text.toLowerCase() === ruleFor("block", domain);
              const effect = feed.format === "misp-warninglist" ? "Reference only"
                : type === "IDS" ? "IDS signature" : type === "Browser" ? "Browser filter"
                : rule?.does === "rewrite" ? "Rewrite DNS answer" : rule?.does === "allow" ? "Allow exception"
                : /^\|\|[\w.-]+\^$/.test(text) ? (blocking ? "Block name and subdomains" : "Match name and subdomains")
                : type === "IP" ? "Match address or range" : "Match DNS name";
              const update = (patch: Partial<SourceRow>) => change(lines.with(i, { ...required(line, "record"), ...patch }));
              return (
                <tr key={i} aria-selected={selected.includes(i)}>
                  {editable && (
                    <td>
                      <input
                        type="checkbox"
                        aria-label={"Select " + display}
                        checked={selected.includes(i)}
                        onChange={() => select(selected.includes(i) ? selected.filter((n) => n !== i) : [...selected, i])}
                      />
                    </td>
                  )}
                  <td>
                    {active ? (
                      <div className="record-editor">
                        <input
                          autoFocus
                          required={!line?.comment}
                          aria-label={line?.comment ? "Comment text" : "Rule"}
                          value={text}
                          placeholder={line?.comment ? "Comment" : misp ? feed.mispType : exampleRule(feed.format)}
                          onChange={(e) => update({ text: e.target.value })}
                        />
                        {file && (
                          <div className="line-tools">
                            <button type="button" className="text-link" onClick={() => insert(i)}>
                              <Plus /> Insert above
                            </button>
                            <Toggle label="Comment" value={!!line?.comment} onChange={(comment) => update({ comment })} />
                          </div>
                        )}
                      </div>
                    ) : line?.comment ? (
                      <button className="rule-text muted" type="button" onClick={() => edit(i)}>{line.marker ?? (feed.format === "adblock" ? "! " : "# ")}{display}</button>
                    ) : (
                      <RecordInfo key={text} text={display} source={feed.file || feed.providerName || "Manual list"}
                        type={type} firstSeen={firstSeen} effect={effect}
                        retained={feed.retainedRule === text ? feed.modes?.dns?.expire_after || "never" : undefined}
                        action={allow && <PermanentRule action="allow" name={domain} ctx={ctx} blockingReach={blockingReach} />} />
                    )}
                  </td>
                  {editable ? (
                    <td>
                      <button
                        type="button"
                        className="icon"
                        aria-label={(active ? "Finish editing " : "Edit ") + display}
                        onClick={() => edit(active ? undefined : i)}
                      >
                        {active ? <Check /> : <Pencil />}
                      </button>
                    </td>
                  ) : (
                    options.length > 1 && <td className="muted">{type}</td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </DataTable>
      </InlineEdit>
    </div>
  );
}

function RecordInfo({ text, source, type, firstSeen, effect, action, retained }: {
  effect: string; action: ReactNode; retained?: string;
  text: string; source: string; type: string; firstSeen?: string;
}) {
  return (
    <div className="record-line">
      <span className="rule-text">{text || "Empty rule"}</span>
      <Popover.Root modal={false}>
        <Popover.Trigger type="button" className="record-info-trigger" aria-label={`Rule details for ${text || "empty rule"}`}>
          <Info size={15} aria-hidden />
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Positioner className="rule-positioner" sideOffset={5} collisionPadding={10}>
            <Popover.Popup className="popup record-info" aria-label="Rule details" initialFocus={false}>
              <FactList rows={[
                ["Source", escapeControl(source)],
                ["Type", type],
                ["Effect", effect],
                ["First seen", firstSeen ? relativeTime(firstSeen) : "Not recorded"],
              ]} />
              {retained && <p>Missing from the latest list. {retained === "never" ? "Aggregate keeps it indefinitely." : "Aggregate keeps it for " + retained + " after removal."}</p>}
              {action}
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </div>
  );
}
