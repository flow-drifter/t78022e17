import { useView, useViewList } from "./view-state";
import { whyWaiting } from "@/lib/plugins";
import { timestamp } from "./time";
import { CheckResults } from "./checks";
import { escapeControl } from "../src/lib/text";
import { useState } from "react";
import { ChevronDown, Funnel, RefreshCw, X } from "lucide-react";
import type { FeedFormat } from "../src/api/schema";
import { acceptsFeed, formatNames, formatOptions } from "./feed-files";
import { globMatches } from "../demo/lists";
import { nextRuns } from "../src/lib/cron";
import { providerFailure, profileBundles } from "./model";
import { providerAllowedFormats, providerFixedFile, providerListsFiles, type Entry } from "./catalog";
import type { DetailProps } from "./inventory";
import { HeaderLink } from "./primitives";
import { ActionHint, QuickActions, UnavailableAction } from "./actions";
import { AlertLink, Choice, ListSearch, Note, Pop } from "./shared";
import { DataTable, FilterPanel, SelectPage, limit, toggle } from "./table";

type Props = { item: Entry; ctx: DetailProps };
type ProviderFileRow = ReturnType<typeof listing>[number];
type FileActionKind = "add" | "ignore" | "remove";

function providerFileState(
  path: string,
  feed: DetailProps["data"]["feeds"][number] | undefined,
  inUse: boolean,
  github: boolean,
  include: string[],
  exclude: string[],
) {
  if (inUse) return "In use";
  if (feed?.enabled === false || exclude.some((r) => globMatches(r, path))) return "Ignored";
  if (feed) return "New";
  if (!github || include.some((r) => globMatches(r, path))) return "Matched";
  return "Available";
}

function listing({ item, ctx: { data, demo } }: Props) {
  const feeds = data.feeds.filter((f) => f.provider === item.id);
  const lists = providerListsFiles(item.values);
  const include = item.values.pattern ?? [];
  const exclude = item.values.omit ?? [];
  const paths = lists ? demo.listing(item).keys() : [providerFixedFile(item.values)];
  return [...new Set([...paths, ...feeds.flatMap((f) => f.file ?? [])])].sort((a, b) => a.localeCompare(b)).map((path) => {
    const feed = feeds.find((f) => f.file === path);
    const inUse = !!feed && data.bundles.some((b) => b.feeds?.some((f) => f.feed === feed.id));
    const state = providerFileState(path, feed, inUse, lists, include, exclude);
    return { path, feed, state, format: feed?.format ?? demo.detectedFormat(item, path) };
  });
}

function nextProviderCheck(item: Entry, last: { t: string } | undefined, at: number) {
  if (item.values.enabled === "No") return "Paused";
  if (item.waiting) return "When its plugin is back";
  if (item.values.trigger === "Cron") {
    const cron = nextRuns(String(item.values.cron), 1)?.[0];
    return cron ? timestamp(+cron) : "No runs in the next two years.";
  }
  if (item.values.trigger === "SQS") return "On queue message";
  const baseTime = last ? Date.parse(last.t) : at;
  return timestamp(baseTime + 35 * 60000);
}

function fileActionSubmitLabel(action: FileActionKind, target: string, alreadyEnabled: boolean) {
  if (action === "add") return target || alreadyEnabled ? "Add to bundle" : "Create feeds";
  if (action === "ignore") return "Ignore files";
  return "Confirm removal";
}

function fileStatusTone(state: string) {
  if (state === "New") return "blue";
  if (state === "In use") return "green";
  return "muted";
}

export function ProviderOverview(props: Readonly<Props>) {
  const {
    item,
    ctx: { demo, changed, data, go },
  } = props;
  const rows = listing(props);
  const checks = demo.providerChecks(item.id, data.readAt);
  const { at, checking, last } = checks;
  const enabled = item.values.enabled !== "No";
  const upcoming = nextProviderCheck(item, last, at);
  const pending = rows.filter((r) => r.state === "New" || r.state === "Matched").length;
  const results = (
    <CheckResults
      rows={checks.rows}
      facts={[
        { label: "Next check", value: upcoming },
        { label: "Files to review", value: pending },
      ]}
      details={last?.ok === false && <AlertLink alert={providerFailure(data.alerts, item.id)} go={go} />}
    >
      <QuickActions>
        {enabled && !item.waiting ? (
          <ActionHint hint="Check this provider for new files and updates in the demo.">
            <button
              type="button"
              disabled={checking}
              className="action secondary"
              onClick={() => {
                demo.checkProvider(item.id);
                changed("Provider check started");
              }}
            >
              <RefreshCw />
              {checking ? "Checking…" : "Check now"}
            </button>
          </ActionHint>
        ) : (
          <UnavailableAction reason={enabled ? "This provider can be checked when its plugin is back." : "Enable this provider in Settings to check it."}>
            <RefreshCw />
            Check now
          </UnavailableAction>
        )}
      </QuickActions>
    </CheckResults>
  );
  if (!item.waiting) return results;
  return (
    <>
      <Note
        severity="warning"
        title="Waiting for its plugin"
        action={<HeaderLink label="Open plugin" link={go.link("plugins", String(item.values.source))} />}
      >
        <p>{whyWaiting(item.waiting)}</p>
        <p>The feeds keep their last version. They are updated again when the plugin is back.</p>
      </Note>
      {results}
    </>
  );
}

function FileSelectionPanel({
  paths,
  hidden,
  action,
  onChooseAction,
  affected,
  canRemove,
  alreadyEnabled,
  detected,
  ambiguous,
  unresolved,
  formats,
  allowedFormats,
  onFormatChange,
  bundles,
  target,
  onAssign,
  usedCount,
  editing,
  error,
  onClearSelection,
  onApply,
}: Readonly<{
  paths: string[];
  hidden: number;
  action: FileActionKind;
  onChooseAction: (next: FileActionKind) => void;
  affected: DetailProps["data"]["bundles"];
  canRemove: boolean;
  alreadyEnabled: boolean;
  detected: string[];
  ambiguous: ProviderFileRow[];
  unresolved: boolean;
  formats: Map<string, FeedFormat>;
  allowedFormats?: readonly string[];
  onFormatChange: (path: string, format: FeedFormat) => void;
  bundles: DetailProps["data"]["bundles"];
  target: string;
  onAssign: (id: string) => void;
  usedCount: number;
  editing: boolean;
  error: string;
  onClearSelection: () => void;
  onApply: () => void;
}>) {
  const actionOptions = [
    { value: "add", label: "Add to bundle or create feeds" },
    ...(!affected.length ? [{ value: "ignore", label: "Ignore" }] : []),
    ...(canRemove ? [{ value: "remove", label: "Remove feeds" }] : []),
  ];
  const disableApply = editing || (action === "add" && (unresolved || (!target && alreadyEnabled)));
  return (
    <div className="file-selection">
      <div className="row">
        <strong>File action</strong>
        <button className="text-link" onClick={onClearSelection}>
          Clear selection
        </button>
      </div>
      {hidden > 0 && (
        <p>
          {hidden} of {paths.length} selected outside this page.
        </p>
      )}
      <Choice
        label="File action"
        options={actionOptions}
        value={action}
        onChange={(v) => onChooseAction(v as FileActionKind)}
      />
      {action === "add" && detected.length > 0 && <p>Detected · {detected.join(", ")}</p>}
      {action === "add" && ambiguous.map(({ path }) => (
        <div key={path} className="field">
          {escapeControl(path)}
          <Choice
            label={"Format for " + escapeControl(path)}
            inherited="Choose format…"
            options={allowedFormats ? formatOptions.filter((o) => allowedFormats.includes(o.value)) : formatOptions}
            value={formats.get(path) ?? ""}
            onChange={(value) => onFormatChange(path, value as FeedFormat)}
          />
        </div>
      ))}
      {action === "add" && !unresolved && (
        <Choice
          label="Target bundle"
          value={target}
          onChange={onAssign}
          options={[{ value: "", label: "No bundle" }, ...bundles.map((b) => ({ value: b.id, label: b.name }))]}
        />
      )}
      {action === "remove" && (
        <p>
          Delete {paths.length} feeds and exclude their files.{" "}
          {affected.length ? "Rebuild " + affected.map((b) => b.name).join(", ") + "." : ""}
        </p>
      )}
      {action === "ignore" && <p>Exclude these files and disable their unassigned feeds.</p>}
      {action === "add" && (!alreadyEnabled || !target) && (
        <p>{alreadyEnabled ? "Selected feeds are already enabled." : "Creates or enables feeds for the selected files."}</p>
      )}
      {usedCount > 0 && (
        <p>
          Changes affect {usedCount} profile{usedCount === 1 ? "" : "s"}.
        </p>
      )}
      {editing && <Note severity="warning">Apply or cancel provider settings before changing files.</Note>}
      {error && <Note severity="warning">{error}</Note>}
      <button
        className={"action " + (action === "remove" ? "secondary danger" : "primary")}
        disabled={disableApply}
        onClick={onApply}
      >
        {fileActionSubmitLabel(action, target, alreadyEnabled)}
      </button>
    </div>
  );
}

export function ProviderFiles(props: Props & { editing: boolean }) {
  const {
    item,
    ctx: { demo, data, changed, go },
  } = props;
  const [q, setQ] = useView("find");
  const [status, setStatus] = useViewList("status");
  const [offset, setOffset] = useState(0);
  const [paths, setPaths] = useState<string[]>([]);
  const [expanded, setExpanded] = useState(false);
  const [action, setAction] = useState<FileActionKind>("add");
  const [formats, setFormats] = useState(new Map<string, FeedFormat>());
  const [target, setTarget] = useState("");
  const [error, setError] = useState("");
  const rows = listing(props);
  const found = rows.filter(
    (r) => (!status.length || status.includes(r.state)) && r.path.toLowerCase().includes(q.trim().toLowerCase()),
  );
  const start = Math.min(offset, Math.floor(Math.max(0, found.length - 1) / limit) * limit);
  const visible = found.slice(start, start + limit);
  const chosen = rows.filter((r) => paths.includes(r.path));
  const affected = data.bundles.filter((b) => b.feeds?.some((m) => chosen.some((c) => c.feed?.id === m.feed)));
  const canRemove = chosen.every((c) => c.feed);
  const alreadyEnabled = chosen.every((c) => c.feed && c.state !== "Ignored");
  const ambiguous = chosen.filter((c) => !c.format);
  const unresolved = ambiguous.some((c) => !formats.has(c.path));
  const detected = [...new Set(chosen.flatMap((c) => !c.feed && c.format ? [formatNames[c.format]] : []))];
  const eligible = (files: typeof chosen, purpose?: string | null) =>
    files.every((c) => acceptsFeed(purpose, c.format ?? formats.get(c.path)));
  const bundles = data.bundles.filter((b) => eligible(chosen, b.purpose));
  const used = data.profiles.filter((p) =>
    profileBundles(p).some((id) => (action === "remove" ? affected.some((b) => b.id === id) : target === id)),
  );
  const hidden = paths.length - visible.filter((r) => paths.includes(r.path)).length;
  function selectFiles(next: string[]) {
    const files = rows.filter((r) => next.includes(r.path));
    setPaths(next);
    setFormats(new Map([...formats].filter(([path]) => next.includes(path))));
    if (!files.length || bundles.some((b) => b.id === target && !eligible(files, b.purpose))) setTarget("");
    if (!files.length || files.some((r) => (action === "remove" && !r.feed) || (action === "ignore" && r.state === "In use")))
      setAction("add");
    setExpanded(false);
    setError("");
  }
  function page(n: number) {
    setOffset(n);
    setExpanded(false);
    document.querySelector('.tab-body[data-panel="Files"]')?.scrollTo(0, 0);
  }
  function filters(next: string[]) {
    setStatus(next);
    page(0);
  }
  function apply() {
    try {
      demo.updateFiles(item.id, paths, action, formats, action === "add" ? target : undefined);
      changed(`${paths.length} file${paths.length === 1 ? "" : "s"} updated`);
      selectFiles([]);
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <div className="feed-records provider-files">
      <div className="record-tools">
        <ListSearch
          label="Search files"
          placeholder={paths.length ? "Search files" : "Search files or folders"}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            page(0);
          }}
        />
        {!!paths.length && (
          <button
            className="text-link"
            title="File actions"
            aria-label={`File actions (${paths.length} selected)`}
            aria-expanded={expanded}
            onClick={() => setExpanded(!expanded)}
          >
            {paths.length} selected <ChevronDown />
          </button>
        )}
        <Pop label="Filter files" buttonClass="tool" active={!!status.length} trigger={<Funnel size={16} />}>
          <FilterPanel
            groups={[
              { kind: "type", options: [...new Set(rows.map((r) => r.state))].map((id) => ({ id, label: id, text: id })) },
            ]}
            selected={{ type: status }}
            onChange={(_, v) => filters(toggle(status, v))}
            clear={() => filters([])}
          />
        </Pop>
        {expanded && (
          <FileSelectionPanel
            paths={paths}
            hidden={hidden}
            action={action}
            onChooseAction={(next) => {
              setAction(next);
              setError("");
            }}
            affected={affected}
            canRemove={canRemove}
            alreadyEnabled={alreadyEnabled}
            detected={detected}
            ambiguous={ambiguous}
            unresolved={unresolved}
            formats={formats}
            allowedFormats={providerAllowedFormats(item.values)}
            onFormatChange={(path, value) => {
              setFormats(new Map(formats).set(path, value));
              if (!acceptsFeed(bundles.find((b) => b.id === target)?.purpose, value)) setTarget("");
              setError("");
            }}
            bundles={bundles}
            target={target}
            onAssign={setTarget}
            usedCount={used.length}
            editing={props.editing}
            error={error}
            onClearSelection={() => selectFiles([])}
            onApply={apply}
          />
        )}
      </div>
      {!!status.length && (
        <div className="filter-chips">
          {status.map((s) => (
            <button className="clear-filter" key={s} onClick={() => filters(toggle(status, s))}>
              {s}
              <X size={13} />
            </button>
          ))}
        </div>
      )}
      <DataTable
        label="Provider files"
        className="records"
        count={found.length}
        total={rows.length}
        start={start}
        setPage={page}
        noun={found.length === 1 ? "file" : "files"}
        empty={<p>No files match.</p>}
      >
        <colgroup>
          <col style={{ width: 32 }} />
          <col />
          <col style={{ width: 78 }} />
        </colgroup>
        <thead>
          <tr>
            <th>
              <SelectPage items={visible.map((r) => r.path)} selected={paths} onChange={selectFiles} />
            </th>
            <th>File</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {visible.map(({ path, state, feed }) => (
            <tr key={path} aria-selected={paths.includes(path)}>
              <td>
                <input
                  type="checkbox"
                  aria-label={"Select " + escapeControl(path)}
                  checked={paths.includes(path)}
                  onChange={() => selectFiles(toggle(paths, path))}
                />
              </td>
              <td>
                {feed ? (
                  <a className="rule-text blue" title={"Open " + feed.name} {...go.link("feeds", feed.id)}>
                    {escapeControl(path)}
                  </a>
                ) : (
                  escapeControl(path)
                )}
              </td>
              <td className={fileStatusTone(state)}>{state}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </div>
  );
}
