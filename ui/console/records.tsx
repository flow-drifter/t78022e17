import { slugFromName } from "../src/lib/ids";
import { useView, useViewList } from "./view-state";
import { Popover } from "@base-ui/react/popover";
import { escapeControl } from "../src/lib/text";
import { required } from "../demo/required";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Check, ChevronDown, Funnel, Info, Pencil, Plus, Trash, X } from "lucide-react";
import { InlineEdit } from "./actions";
import { isComposingKey } from "./keyboard";
import { exampleRule, parseList, ruleValue, sourceRows, writeSource, type SourceRow } from "./feed-files";
import type { DetailProps } from "./inventory";
import { countLabel, feedCount, fmt, isDnsLabel, type Feed } from "./model";
import { IgnoreRule } from "./ignore-rule";
import { PermanentRule } from "./query";
import { isIpAddress } from "../src/lib/ip";
import { bundlesOf } from "../src/features/feeds/state";
import { ruleFor, ruleReach, type RuleReach } from "../src/features/bundles/rule";
import { splitRecord, splitRule } from "../src/features/bundles/rule-comment";
import { relativeTime } from "./time";
import { FactList, ListSearch, Pop, Toggle } from "./shared";
import { DataTable, FilterPanel, SelectPage, limit, toggle } from "./table";

function actualRecordKind(feed: Feed, line: SourceRow) {
  if (line.comment) return "Comment";
  if (feed.format === "suricata") return "IDS";
  const record = feed.recordKinds.get(ruleValue(line.text, feed.format));
  if (record === "ip") return "IP";
  return record === "browser" ? "Browser" : "DNS";
}

function recordKindAt(
  feed: Feed,
  lines: SourceRow[],
  i: number,
  placeholderDns: number,
  placeholderIp: number,
) {
  const line = lines[i];
  if (line) return actualRecordKind(feed, line);
  if (feed.format === "suricata") return "IDS";
  const offset = i - lines.length;
  if (offset < placeholderDns) return "DNS";
  return offset < placeholderDns + placeholderIp ? "IP" : "Browser";
}

function recordTextAt(
  feed: Feed,
  lines: SourceRow[],
  i: number,
  placeholderDns: number,
  placeholderIp: number,
) {
  if (i < lines.length) return lines[i]?.text ?? "";
  if (feed.format === "suricata") return `Sample signature ${i + 1}`;
  const offset = i - lines.length;
  if (offset < placeholderDns) return `||${slugFromName(feed.name, 50) || "sample"}-${i + 1}.example^`;
  if (offset < placeholderDns + placeholderIp) return "192.0.2.0/24";
  return `example.org##.promo-${offset - placeholderDns - placeholderIp + 1}`;
}

function filterBrowseMatches(
  total: number,
  types: string[],
  term: string,
  domain: string,
  editing: number | undefined,
  kind: (i: number) => string,
  text: (i: number) => string,
) {
  const matches: number[] = [];
  for (let i = 0; i < total; i++) {
    if (types.length && i !== editing && !types.includes(kind(i))) continue;
    if (!term || i === editing) {
      matches.push(i);
      continue;
    }
    const line = text(i).toLowerCase();
    if (line.includes(term) || (domain !== term && line.includes(domain))) matches.push(i);
  }
  return matches;
}

function placeholderLayout(feed: Feed, lines: SourceRow[]) {
  if (!feed.provider) return { total: lines.length, placeholderDns: 0, placeholderIp: 0 };
  const dns = feed.status.totals.dns ?? 0;
  const ip = feed.status.totals.ip ?? 0;
  const browser = feed.status.totals.browser ?? 0;
  if (feed.format === "suricata") {
    return { total: Math.max(lines.length, dns + ip + browser), placeholderDns: 0, placeholderIp: 0 };
  }
  const actual = { DNS: 0, IP: 0, Browser: 0 };
  for (const line of lines) {
    const kind = actualRecordKind(feed, line);
    if (kind === "DNS" || kind === "IP" || kind === "Browser") actual[kind]++;
  }
  const placeholderDns = Math.max(0, dns - actual.DNS);
  const placeholderIp = Math.max(0, ip - actual.IP);
  const placeholderBrowser = Math.max(0, browser - actual.Browser);
  return {
    total: lines.length + placeholderDns + placeholderIp + placeholderBrowser,
    placeholderDns,
    placeholderIp,
  };
}

// Only a few provider rules are captured in the offline fixture. Generate the rest
// on demand for browsing, without inserting synthetic matches into policy checks.
function browse(feed: Feed, lines: SourceRow[], types: string[], query: string, editing?: number) {
  const { total, placeholderDns, placeholderIp } = placeholderLayout(feed, lines);
  const kind = (i: number) => recordKindAt(feed, lines, i, placeholderDns, placeholderIp);
  const text = (i: number) => recordTextAt(feed, lines, i, placeholderDns, placeholderIp);
  const term = query.trim().toLowerCase();
  const domain = term.replaceAll("[.]", ".");
  const filtering = types.length > 0 || !!term;
  const matches = filtering ? filterBrowseMatches(total, types, term, domain, editing, kind, text) : [];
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

function recordTypeOptions(feed: Feed, lines: SourceRow[], hasComments: boolean) {
  const options = feed.format === "suricata"
    ? []
    : ["DNS", "IP", "Browser"].filter((_, i) => [feed.status.totals.dns, feed.status.totals.ip, feed.status.totals.browser][i]);
  if (hasComments) {
    if (feed.format === "suricata" && lines.some((line) => !line.comment)) options.push("IDS");
    options.push("Comment");
  }
  return options;
}

function recordsNoun(hasComments: boolean, count: number) {
  if (hasComments) return count === 1 ? "line" : "lines";
  return count === 1 ? "record" : "records";
}

function recordHeading(feed: Feed, misp: boolean) {
  if (misp) return "MISP · " + (feed.mispType ?? "Values");
  if (feed.format === "suricata") return "Suricata signature";
  return "Rule";
}

function recordEffect(
  feed: Feed,
  type: string,
  text: string,
  does: string | undefined,
  blocking: boolean,
  ignores: boolean,
) {
  if (ignores && does !== "allow") return "Ignore in block bundles";
  if (feed.format === "misp-warninglist") return "Reference only";
  if (type === "IDS") return "IDS signature";
  if (type === "Browser") return "Browser filter";
  if (does === "rewrite") return "Rewrite DNS answer";
  if (does === "allow") return "Allow exception";
  if (/^\|\|[\w.-]+\^$/.test(text)) return blocking ? "Block name and subdomains" : "Match name and subdomains";
  if (type === "IP") return "Match address or range";
  return "Match DNS name";
}

function recordEditorPlaceholder(comment: boolean | undefined, misp: boolean, feed: Feed) {
  if (comment) return "Comment";
  if (misp) return feed.mispType;
  return exampleRule(feed.format);
}

function canAllowRecord(
  blocking: boolean,
  hasDraft: boolean,
  type: string,
  rule: DetailProps["data"]["rules"][number] | undefined,
  domain: string | undefined,
) {
  return (
    blocking &&
    !hasDraft &&
    type === "DNS" &&
    rule?.does === "block" &&
    !!domain &&
    domain.includes(".") &&
    domain.split(".").every(isDnsLabel) &&
    !isIpAddress(domain) &&
    splitRule(rule.text).rule.toLowerCase() === ruleFor("block", domain)
  );
}

function RecordCellEditor({
  text,
  comment,
  misp,
  feed,
  hasFile,
  onChangeText,
  onInsertAbove,
  onToggleComment,
  onFinish,
}: Readonly<{
  text: string;
  comment?: boolean;
  misp: boolean;
  feed: Feed;
  hasFile: boolean;
  onChangeText: (next: string) => void;
  onInsertAbove: () => void;
  onToggleComment: (next: boolean) => void;
  onFinish: () => void;
}>) {
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    inputRef.current?.focus({ preventScroll: true });
    inputRef.current?.closest("tr")?.scrollIntoView({ block: "nearest" });
  }, []);
  return (
    <div className="record-editor">
      <input
        ref={inputRef}
        required={!comment}
        aria-label={comment ? "Comment text" : "Rule"}
        value={text}
        placeholder={recordEditorPlaceholder(comment, misp, feed)}
        onChange={(e) => onChangeText(e.target.value)}
        onKeyDown={(e) => {
          // Enter ends this row like its check mark. The whole draft is applied with its own button.
          if (e.key !== "Enter" || isComposingKey(e.nativeEvent)) return;
          e.preventDefault();
          onFinish();
        }}
      />
      {hasFile && (
        <div className="line-tools">
          <button type="button" className="text-link" onClick={onInsertAbove}>
            <Plus /> Insert above
          </button>
          <Toggle label="Comment" value={!!comment} onChange={onToggleComment} />
        </div>
      )}
    </div>
  );
}

function RecordRow({
  i,
  type,
  text,
  line,
  rule,
  feed,
  ctx,
  misp,
  editable,
  hasFile,
  hasDraft,
  showTypeColumn,
  blocking,
  blockingReach,
  ignores,
  active,
  selected,
  onToggleSelect,
  onEdit,
  onUpdate,
  onInsertAbove,
}: Readonly<{
  i: number;
  type: string;
  text: string;
  line: SourceRow | undefined;
  rule: DetailProps["data"]["rules"][number] | undefined;
  feed: Feed;
  ctx: DetailProps;
  misp: boolean;
  editable: boolean;
  hasFile: boolean;
  hasDraft: boolean;
  showTypeColumn: boolean;
  blocking: boolean;
  blockingReach?: RuleReach;
  /** Only ignore bundles hold the feed. */
  ignores: boolean;
  active: boolean;
  selected: boolean;
  onToggleSelect: () => void;
  onEdit: (next?: number) => void;
  onUpdate: (patch: Partial<SourceRow>) => void;
  onInsertAbove: () => void;
}>) {
  const { rule: ruleText, comment } = splitRecord(text, feed.format);
  const display = escapeControl(ruleText);
  const firstSeen = rule && ctx.demo.firstSeen(rule);
  const domain = rule?.name.replace(/\.$/, "");
  const allowed = canAllowRecord(blocking, hasDraft, type, rule, domain) ? domain : undefined;
  const ignorable = feed.provider && rule?.does === "block" ? rule.text : undefined;
  const effect = recordEffect(feed, type, ruleText, rule?.does, blocking, ignores);
  const commentPrefix = line?.marker ?? (feed.format === "adblock" ? "! " : "# ");
  const retained = feed.retainedRule === text ? feed.modes?.dns?.expire_after || "never" : undefined;
  const editButton = useRef<HTMLButtonElement>(null);
  let cell: ReactNode;
  if (active) {
    cell = (
      <RecordCellEditor
        text={text}
        comment={line?.comment}
        misp={misp}
        feed={feed}
        hasFile={hasFile}
        onChangeText={(next) => onUpdate({ text: next })}
        onInsertAbove={onInsertAbove}
        onToggleComment={(comment) => onUpdate({ comment })}
        onFinish={() => {
          onEdit(undefined);
          requestAnimationFrame(() => editButton.current?.focus({ preventScroll: true }));
        }}
      />
    );
  } else if (line?.comment) {
    cell = (
      <button className="rule-text muted" type="button" onClick={() => onEdit(i)}>
        {commentPrefix}
        {escapeControl(text)}
      </button>
    );
  } else {
    cell = (
      <RecordInfo
        key={text}
        text={display}
        comment={escapeControl(comment)}
        source={feed.file || feed.providerName || "Manual list"}
        type={type}
        firstSeen={firstSeen}
        effect={effect}
        retained={retained}
        action={(allowed || ignorable) && (
          <div className="line-tools">
            {allowed && <PermanentRule action="allow" name={allowed} ctx={ctx} blockingReach={blockingReach} />}
            {ignorable && <IgnoreRule compact ctx={ctx} feed={feed.id} rule={ignorable} />}
          </div>
        )}
      />
    );
  }
  const editLabel = (active ? "Finish editing " : "Edit ") + display;
  const editIcon = active ? <Check /> : <Pencil />;
  return (
    <tr aria-selected={selected}>
      {editable && (
        <td>
          <input
            type="checkbox"
            aria-label={"Select " + display}
            checked={selected}
            onChange={onToggleSelect}
          />
        </td>
      )}
      <td>{cell}</td>
      {editable ? (
        <td>
          <button
            type="button"
            ref={editButton}
            className="icon"
            aria-label={editLabel}
            onClick={() => onEdit(active ? undefined : i)}
          >
            {editIcon}
          </button>
        </td>
      ) : (
        showTypeColumn && <td className="muted">{type}</td>
      )}
    </tr>
  );
}

function RecordToolbar({
  query,
  onQueryChange,
  options,
  types,
  onTypesChange,
  editable,
  selectedCount,
  onRemoveSelected,
  onClearSelected,
  onInsertTop,
}: Readonly<{
  query: string;
  onQueryChange: (next: string) => void;
  options: string[];
  types: string[];
  onTypesChange: (next: string[]) => void;
  editable: boolean;
  selectedCount: number;
  onRemoveSelected: () => void;
  onClearSelected: () => void;
  onInsertTop: () => void;
}>) {
  return (
    <div className="record-tools">
      <ListSearch
        label="Search records"
        value={query}
        onChange={(e) => onQueryChange(e.target.value)}
      />
      {options.length > 1 && (
        <Pop label="Filter records" buttonClass="tool" active={!!types.length} trigger={<Funnel size={16} />}>
          <FilterPanel
            groups={[{ kind: "type", options: options.map((id) => ({ id, label: id, text: id })) }]}
            selected={{ type: types }}
            onChange={(_, v) => onTypesChange(toggle(types, v))}
            clear={() => onTypesChange([])}
          />
        </Pop>
      )}
      {editable &&
        (selectedCount ? (
          <>
            <button className="action secondary danger" onClick={onRemoveSelected}>
              <Trash />
              Remove {selectedCount}
            </button>
            <button className="tool" aria-label="Clear selection" title="Clear selection" onClick={onClearSelected}>
              <X size={16} />
            </button>
          </>
        ) : (
          <button className="action secondary" onClick={onInsertTop}>
            <Plus />
            Add
          </button>
        ))}
    </div>
  );
}

export function FeedRecords({ feed, ctx, children }: Readonly<{ feed: Feed; ctx: DetailProps; children: ReactNode }>) {
  const blockingReach = feed.enabled !== false && feed.modes?.dns?.mode !== "drop"
    ? ruleReach("block", feed.id, ctx.data.dnsBundles, ctx.data.profiles) : undefined;
  const blocking = !!blockingReach?.profiles.length;
  const holding = bundlesOf(feed.id, ctx.data.bundles);
  const ignores = holding.length > 0 && holding.every((b) => b.purpose === "ignore");
  const misp = feed.format === "misp-warninglist";
  const editable = !feed.provider && (!misp || !!feed.mispType);
  const file = useMemo(() => feed.source === undefined ? undefined : sourceRows(feed.source, feed.format), [feed.source, feed.format]);
  const saved = useMemo<SourceRow[]>(() => file?.rows ??
    ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => ({ text: r.text })), [file, ctx.data.rules, feed.id]);
  const rules = useMemo(() => new Map(ctx.data.rules.filter((r) => r.feed === feed.id).map((r) => [r.text, r])), [ctx.data.rules, feed.id]);
  const [draft, setDraft] = useState<{ base: SourceRow[]; lines: SourceRow[]; inserted: number }>();
  const [editing, setEditing] = useState<number>();
  const [selected, setSelected] = useState<number[]>([]);
  const [query, setQuery] = useView("find");
  const [types, setTypes] = useViewList("kind");
  const [offset, setOffset] = useState(0);
  const top = useRef<HTMLDivElement>(null);
  const lines = draft?.lines ?? saved;
  const result = useMemo(() => browse(feed, lines, types, query, editing), [feed, lines, types, query, editing]);
  const start = Math.min(offset, Math.floor(Math.max(0, result.count - 1) / limit) * limit);
  const rows = result.page(start);
  const hasComments = lines.some((line) => line.comment);
  const options = recordTypeOptions(feed, lines, hasComments);
  function changePage(next: number) {
    setOffset(next);
    setEditing(undefined);
    top.current?.closest(".tab-body")?.scrollTo(0, 0);
  }
  function changeTypes(next: string[]) {
    setTypes(next);
    changePage(0);
  }
  /** The rows added in this draft, which leave nothing behind when they are removed again. */
  const added = useRef(new WeakSet<SourceRow>());
  function change(next: SourceRow[]) {
    setDraft({ base: draft?.base ?? saved, lines: next, inserted: next.filter((line) => added.current.has(line)).length });
  }
  const removals = draft ? draft.base.length + draft.inserted - draft.lines.length : 0;
  function insert(i: number) {
    setQuery("");
    setTypes([]);
    setSelected([]);
    changePage(Math.floor(i / limit) * limit);
    const next = lines.slice();
    const existing = next[i];
    const prefix = existing?.prefix;
    if (existing && prefix) next[i] = { ...existing, prefix: "" };
    const row: SourceRow = { text: "", prefix };
    added.current.add(row);
    next.splice(i, 0, row);
    change(next);
    setEditing(i);
  }
  function remove(indices: number[]) {
    change(lines.filter((_, i) => !indices.includes(i)));
    setSelected([]);
    setEditing(undefined);
  }
  function cancel() {
    setDraft(undefined);
    setEditing(undefined);
    setSelected([]);
  }
  function apply() {
    if (!draft || !editable) return;
    if (draft.base.length !== saved.length || draft.base.some((line, i) => saved[i]?.text !== line.text || saved[i].comment !== line.comment))
      throw new Error("This list changed. Cancel and review the latest records first.");
    const active = (list: SourceRow[]) => list.filter((row) => !row.comment)
      .map((row) => misp ? row.text : ruleValue(row.text.trim(), feed.format));
    const values = active(lines);
    const input = file ? writeSource(lines, feed.format, file) : JSON.stringify({ type: feed.mispType, list: values });
    const parsed = values.length ? parseList(input, feed.format, feed, true) : [];
    // Imported files may already repeat a rule. Keep those lines intact.
    const existing = new Map<string, number>();
    for (const value of active(saved)) existing.set(value, (existing.get(value) ?? 0) + 1);
    const duplicate = values.some((value) => {
      const remaining = existing.get(value) ?? 1;
      existing.set(value, remaining - 1);
      return remaining === 0;
    });
    if (parsed.length !== new Set(values).size || duplicate)
      throw new Error("Use one unique rule per row. Remove empty or duplicate rows.");
    ctx.demo.importRules(feed.id, parsed, true, file ? input : undefined, true);
    cancel();
    ctx.changed("Records updated");
  }
  if (ctx.tab !== "Records") return draft ? <span hidden data-unsaved data-dirty /> : null;
  const showTypeColumn = options.length > 1;
  const uncounted = feedCount(feed) - rules.size;
  return (
    <div className="feed-records" ref={top}>
      <RecordToolbar
        query={query}
        onQueryChange={(next) => {
          setQuery(next);
          changePage(0);
        }}
        options={options}
        types={types}
        onTypesChange={changeTypes}
        editable={editable}
        selectedCount={selected.length}
        onRemoveSelected={() => remove(selected)}
        onClearSelected={() => setSelected([])}
        onInsertTop={() => insert(0)}
      />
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
      {editable && !misp && uncounted > 0 && (
        <p className="muted">
          The demo only counts {fmt(uncounted)} of this feed’s records. It has no rules to show or export for them.
        </p>
      )}
      <InlineEdit
        dirty={!!draft}
        cancel={cancel}
        apply={apply}
        footerNote={removals > 0 && <output className="footer-note"><small>{countLabel(removals, "removal")} pending</small></output>}
      >
        <DataTable
          label="Feed records"
          className="records"
          count={result.count}
          total={result.total}
          start={start}
          setPage={changePage}
          noun={recordsNoun(hasComments, result.count)}
          empty={<p className="muted">{query || types.length ? "No matching records." : "No records yet."}</p>}
        >
          <colgroup>
            {editable && <col style={{ width: 32 }} />}
            <col />
            {(editable || showTypeColumn) && <col style={{ width: editable ? 38 : 68 }} />}
          </colgroup>
          <thead>
            <tr>
              {editable && (
                <th>
                  <SelectPage items={rows.map((r) => r.i)} selected={selected} onChange={setSelected} />
                </th>
              )}
              <th>{recordHeading(feed, misp)}</th>
              {editable ? <th aria-label="Actions" /> : showTypeColumn && <th>Type</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ i, type, text }) => {
              const line = lines[i];
              return (
                <RecordRow
                  key={i}
                  i={i}
                  type={type}
                  text={text}
                  line={line}
                  rule={rules.get(ruleValue(text, feed.format))}
                  feed={feed}
                  ctx={ctx}
                  misp={misp}
                  editable={editable}
                  hasFile={!!file}
                  hasDraft={!!draft}
                  showTypeColumn={showTypeColumn}
                  blocking={blocking}
                  blockingReach={blockingReach}
                  ignores={ignores}
                  active={editing === i}
                  selected={selected.includes(i)}
                  onToggleSelect={() => setSelected(selected.includes(i) ? selected.filter((n) => n !== i) : [...selected, i])}
                  onEdit={setEditing}
                  onUpdate={(patch) => {
                    const row = required(line, "record");
                    const next = { ...row, ...patch };
                    if (added.current.has(row)) added.current.add(next);
                    change(lines.with(i, next));
                  }}
                  onInsertAbove={() => insert(i)}
                />
              );
            })}
          </tbody>
        </DataTable>
      </InlineEdit>
    </div>
  );
}

function RecordInfo({ text, comment, source, type, firstSeen, effect, action, retained }: Readonly<{
  comment: string; effect: string; action: ReactNode; retained?: string;
  text: string; source: string; type: string; firstSeen?: string;
}>) {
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
                ...(comment ? [{ label: "Comment", value: comment }] : []),
                { label: "Source", value: escapeControl(source) },
                { label: "Type", value: type },
                { label: "Effect", value: effect },
                { label: "First seen", value: firstSeen ? relativeTime(firstSeen) : "Not recorded" },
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
