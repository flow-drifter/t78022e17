import { timestamp } from "./time";
import { CheckResults } from "./checks";
import { escapeControl } from "../src/lib/text";
import { useState } from "react";
import { ChevronDown, Funnel, RefreshCw, Search, X } from "lucide-react";
import type { FeedFormat } from "../src/api/schema";
import { acceptsFeed, formatNames, formatOptions } from "./feed-files";
import { globMatches } from "../demo/lists";
import { nextRuns } from "../src/lib/cron";
import { providerFailure, profileBundles } from "./model";
import type { Entry } from "./catalog";
import type { DetailProps } from "./inventory";
import { ActionHint, QuickActions } from "./actions";
import { AlertLink, Choice, Note, Pop } from "./shared";
import { DataTable, FilterPanel, SelectPage, limit, toggle } from "./table";

type Props = { item: Entry; ctx: DetailProps };
function listing({ item, ctx: { data, demo } }: Props) {
  const feeds = data.feeds.filter((f) => f.provider === item.id);
  const github = item.values.source === "GitHub";
  const include = (item.values.pattern ?? []),
    exclude = (item.values.omit ?? []);
  const paths = github ? demo.listing(item).keys() : ["response"];
  return [...new Set([...paths, ...feeds.flatMap((f) => f.file ?? [])])].sort((a, b) => a.localeCompare(b)).map((path) => {
    const feed = feeds.find((f) => f.file === path);
    const inUse = feed && data.bundles.some((b) => b.feeds?.some((f) => f.feed === feed.id));
    const state = inUse
      ? "In use"
      : feed?.enabled === false || exclude.some((r) => globMatches(r, path))
        ? "Ignored"
        : feed
          ? "New"
          : !github || include.some((r) => globMatches(r, path))
            ? "Matched"
            : "Available";
    return { path, feed, state, format: feed?.format ?? demo.detectedFormat(item, path) };
  });
}

export function ProviderOverview(props: Props) {
  const {
    item,
    ctx: { demo, changed, data, go },
  } = props;
  const rows = listing(props);
  const checks = demo.providerChecks(item.id);
  const { at, checking, last } = checks;
  const enabled = item.values.enabled !== "No";
  const cron = item.values.trigger === "Cron" ? nextRuns(String(item.values.cron), 1)?.[0] : undefined;
  const upcoming = cron
    ? timestamp(+cron)
    : item.values.trigger === "SQS"
      ? "On queue message"
      : timestamp((last ? Date.parse(last.t) : at) + 35 * 60000);
  const pending = rows.filter((r) => r.state === "New" || r.state === "Matched").length;
  return (
    <CheckResults
      rows={checks.rows}
      facts={[
        ["Next check", enabled ? upcoming : "Paused"],
        ["Files to review", pending],
      ]}
      details={last?.ok === false && <AlertLink alert={providerFailure(data.alerts, item.id)} go={go} />}
    >
      <QuickActions>
        <ActionHint
          hint={
            enabled
              ? "Check this provider for new files and updates in the demo."
              : "Enable this provider in Settings to check it."
          }
        >
          <button
            disabled={!enabled || checking}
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
      </QuickActions>
    </CheckResults>
  );
}

export function ProviderFiles(props: Props & { editing: boolean }) {
  const {
    item,
    ctx: { demo, data, changed, go },
  } = props;
  const [q, search] = useState("");
  const [status, filter] = useState<string[]>([]);
  const [offset, set] = useState(0);
  const [paths, select] = useState<string[]>([]);
  const [expanded, expand] = useState(false);
  const [action, choose] = useState<"add" | "ignore" | "remove">("add");
  const [formats, setFormats] = useState(new Map<string, FeedFormat>());
  const [target, assign] = useState("");
  const [error, fail] = useState("");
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
    select(next);
    setFormats(new Map([...formats].filter(([path]) => next.includes(path))));
    if (!files.length || bundles.some((b) => b.id === target && !eligible(files, b.purpose))) assign("");
    if (!files.length || files.some((r) => (action === "remove" && !r.feed) || (action === "ignore" && r.state === "In use")))
      choose("add");
    expand(false);
    fail("");
  }
  function page(n: number) {
    set(n);
    expand(false);
    document.querySelector('.tab-body[data-panel="Files"]')?.scrollTo(0, 0);
  }
  function filters(next: string[]) {
    filter(next);
    page(0);
  }
  function apply() {
    try {
      demo.updateFiles(item.id, paths, action, formats, action === "add" ? target : undefined);
      changed(`${paths.length} file${(paths.length === 1 ? "" : "s")} updated`);
      selectFiles([]);
    } catch (e) {
      fail((e as Error).message);
    }
  }
  return (
    <div className="feed-records provider-files">
      <div className="record-tools">
        <label className="source-search">
          <Search />
          <input
            type="search"
            aria-label="Search files"
            placeholder={paths.length ? "Search files" : "Search files or folders"}
            value={q}
            onChange={(e) => {
              search(e.target.value);
              page(0);
            }}
          />
        </label>
        {!!paths.length && (
          <button
            className="text-link"
            title="File actions"
            aria-label={`File actions (${paths.length} selected)`}
            aria-expanded={expanded}
            onClick={() => expand(!expanded)}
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
          <div className="file-selection">
            <div className="row">
              <strong>File action</strong>
              <button className="text-link" onClick={() => selectFiles([])}>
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
              options={[
                ["add", "Add to bundle or create feeds"],
                ...(!affected.length ? [["ignore", "Ignore"] as [string, string]] : []),
                ...(canRemove ? [["remove", "Remove feeds"] as [string, string]] : []),
              ]}
              value={action}
              onChange={(v) => {
                choose(v as typeof action);
                fail("");
              }}
            />
            {action === "add" && detected.length > 0 && <p>Detected · {detected.join(", ")}</p>}
            {action === "add" && ambiguous.map(({ path }) => (
              <div key={path} className="field">
                {escapeControl(path)}
                <Choice
                  label={"Format for " + escapeControl(path)}
                  inherited="Choose format…"
                  options={formatOptions}
                  value={formats.get(path) ?? ""}
                  onChange={(value) => {
                    setFormats(new Map(formats).set(path, value as FeedFormat));
                    if (!acceptsFeed(bundles.find((b) => b.id === target)?.purpose, value as FeedFormat)) assign("");
                    fail("");
                  }}
                />
              </div>
            ))}
            {action === "add" && !unresolved && (
              <Choice
                label="Target bundle"
                value={target}
                onChange={assign}
                options={[["", "No bundle"], ...bundles.map((b) => [b.id, b.name] as [string, string])]}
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
            {used.length > 0 && (
              <p>
                Changes affect {used.length} profile{used.length === 1 ? "" : "s"}.
              </p>
            )}
            {props.editing && <Note severity="warning">Apply or cancel provider settings before changing files.</Note>}
            {error && <Note severity="warning">{error}</Note>}
            <button
              className={"action " + (action === "remove" ? "secondary danger" : "primary")}
              disabled={props.editing || (action === "add" && (unresolved || (!target && alreadyEnabled)))}
              onClick={apply}
            >
              {action === "add"
                ? target || alreadyEnabled
                  ? "Add to bundle"
                  : "Create feeds"
                : action === "ignore"
                  ? "Ignore files"
                  : "Confirm removal"}
            </button>
          </div>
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
              <td className={state === "New" ? "blue" : state === "In use" ? "green" : "muted"}>{state}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </div>
  );
}
