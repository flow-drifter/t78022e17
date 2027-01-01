import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Puzzle, Upload } from "lucide-react";
import { saysMore, whyWaiting } from "@/lib/plugins";
import { ApiError } from "@/api/errors";
import { useFirstReading, useMetricsRange } from "@/api/queries/metrics";
import {
  beginPluginUpload,
  dropPluginUpload,
  installPlugin,
  invalidatePlugins,
  lookPluginGoBack,
  lookPluginSwitchOn,
  sendPluginFile,
  switchPluginOff,
  switchPluginOn,
  usePlugins,
  useRemovePlugin,
} from "@/api/queries/plugins";
import type { PluginSummary } from "@/api/types";
import { PLUGIN_PERFORMANCE_SERIES, buildPluginPerformance, chartIntervals, metricsRangeParams } from "@/features/status/metrics";
import { escapeControl } from "@/lib/text";
import {
  PluginPanels,
  pluginBadge,
  PluginState,
  PluginUploadForm,
  type PluginUploads,
} from "../../console/plugins";
import { NamesCell } from "../../console/more";
import { Note, Panels, Section } from "../../console/primitives";
import { PluginPerformanceView, PluginResourceTitle } from "../../console/resource-charts";
import type { Go, LinkProps, SelectTab } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { rangeLabel, type TimeSpan } from "../../console/time-span";
import { MetricLoading } from "./chart-loading";
import { CreatePanel } from "./create-panel";
import { useCreateRoute } from "./create-route";
import { InspectorShell } from "./inspector-shell";
import { ListPage, ListRow } from "./list-page";
import { filteredRows } from "./row-filters";
import { sortedList, stateValue, timeValue, type ListRoute } from "./sorting";
import { loadingPanels } from "./loading";
import { useLiveSession } from "./provider";
import { PageReadNote, useLastRead } from "./read-note";
import { InspectorErrorState } from "./references";
import { PartialResultsNote, RangeErrorNote } from "./time-range";
import { mapWriteError } from "./write-feedback";

const uploads: PluginUploads = {
  begin: beginPluginUpload,
  send: sendPluginFile,
  async install(id) {
    try {
      await installPlugin(id);
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "network") throw e;
      throw new ApiError(0, "network", "Picket didn't answer. Look in the list whether the plugin was installed.");
    }
  },
  // Core drops it by itself after 15 minutes.
  drop: (id) => void dropPluginUpload(id).catch(() => undefined),
  describe: (e) => escapeControl(mapWriteError(e).message),
};

function UploadForm({
  maxSize,
  replacing,
  installed,
  go,
  close,
}: Readonly<{
  maxSize: number;
  replacing?: string;
  /** Closes a panel that has no address of its own. */
  installed?: () => void;
  go: Go;
  close: () => void;
}>) {
  const qc = useQueryClient();
  const { notify } = useLiveSession();
  return (
    <PluginUploadForm
      uploads={{
        ...uploads,
        install: (id) => uploads.install(id).finally(() => invalidatePlugins(qc)),
      }}
      maxSize={maxSize}
      replacing={replacing}
      onInstalled={({ module, name, version }: PluginSummary) => {
        notify(`Installed ${escapeControl(name ?? module)} ${escapeControl(version)}`);
        installed?.();
        go("plugins", module);
      }}
      close={close}
    />
  );
}

/** Opens at `/plugins/new`, once the largest size of a file is known. */
function NewPlugin({ maxSize, go }: Readonly<{ maxSize: number | undefined; go: Go }>) {
  const { open, link, close } = useCreateRoute();
  if (maxSize === undefined) return null;
  return (
    <>
      <a className="action secondary" {...link}>
        <Upload size={15} />
        Upload plugin
      </a>
      <CreatePanel open={open} title="Upload plugin" onClose={close}>
        {(leave) => <UploadForm maxSize={maxSize} go={go} close={leave} />}
      </CreatePanel>
    </>
  );
}

export function LivePluginsPage({
  selectedId,
  rowLink,
  go,
  ...route
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  go: Go;
} & ListRoute>) {
  const query = usePlugins();
  const plugins = query.data?.items ?? [];
  const shown = filteredRows(query, plugins, ["plugin", "plugins"], [
    { kind: "status", param: "state", of: (p) => ({ label: pluginBadge(p).label }) },
    { kind: "type", param: "type", of: (p) => ({ value: p.kind, label: p.kind === "lookup" ? "Lookup provider" : "Feed provider" }) },
  ], route);
  const list = sortedList(
    shown.rows,
    [
      { column: "name", name: "Plugin", value: (p) => p.name ?? p.module },
      { column: "version", name: "Version", className: "col-secondary", value: (p) => p.version },
      { column: "status", name: "Status", className: "col-status", value: (p) => stateValue(pluginBadge(p)) },
      { column: "providers", name: "Providers", className: "col-secondary", value: (p) => p.providers.length, desc: true },
      { column: "uploaded", name: "Uploaded", className: "col-time", value: (p) => timeValue(p.uploaded_at), desc: true },
    ],
    route,
  );

  return (
    <ListPage
      label="Plugins"
      className="plugins"
      actions={<NewPlugin maxSize={query.data?.max_size} go={go} />}
      notes={
        <PageReadNote query={query} severity="critical" title="Could not load plugins" />
      }
      tools={shown.tools}
      columns={list.columns}
      query={query}
      loading="Loading plugins…"
      empty={
        list.rows.length === 0 &&
        (plugins.length === 0
          ? "No plugins yet. A plugin adds a source of feeds or a lookup service that Picket doesn't have by itself."
          : shown.noMatch)
      }
      count={shown.count}
    >
      {list.rows.map((p) => (
        <ListRow
          key={p.module}
          selected={selectedId === p.module}
          link={rowLink(p.module)}
          icon={Puzzle}
          name={escapeControl(p.name ?? p.module)}
        >
          <td className="col-secondary">{escapeControl(p.version)}</td>
          <td>
            <PluginState plugin={p} />
            {p.waiting && saysMore(p.waiting, p) && <div className="under">{whyWaiting(p.waiting, { ...p, own: true })}</div>}
          </td>
          <td className="col-secondary"><NamesCell names={p.providers.map((used) => escapeControl(used.name))} none="None" /></td>
          <td>{relativeTime(p.uploaded_at, undefined, { inline: true })}</td>
        </ListRow>
      ))}
    </ListPage>
  );
}

function LivePluginPerformance({
  module,
  range,
  onRangeChange,
}: Readonly<{ module: string; range: TimeSpan; onRangeChange: (next: TimeSpan) => void }>) {
  const firstReading = useFirstReading();
  const query = useMetricsRange(PLUGIN_PERFORMANCE_SERIES, metricsRangeParams(range), "all", { keepPrevious: Boolean(range.hours) });
  const { data: chart, error } = useLastRead(query, range, module);
  if (error) {
    return (
      <Section title="Resource usage">
        <RangeErrorNote
          error={error}
          title="Could not load the plugin's resource usage"
          inCard
          onRetry={() => void query.refetch()}
          onResetRange={onRangeChange}
        />
      </Section>
    );
  }
  if (query.isPending || !chart) {
    return (
      <Section title={<PluginResourceTitle />} action={<small>{rangeLabel(range)}</small>}>
        <MetricLoading label="CPU" />
        <MetricLoading label="Memory" />
      </Section>
    );
  }
  const intervals = chartIntervals(chart, range, { completedOnly: true, now: range.to });
  return (
    <>
      <PartialResultsNote range={chart.range} />
      <PluginPerformanceView perf={buildPluginPerformance(chart, module, intervals)} range={range} firstReading={firstReading} />
    </>
  );
}

/** Says in words what was refused, for a dialog. */
async function told<T>(asked: Promise<T>): Promise<T> {
  try {
    return await asked;
  } catch (e) {
    throw new Error(uploads.describe(e), { cause: e });
  }
}

export function LivePluginInspector({
  module,
  tab,
  setTab,
  go,
  dismiss,
  range,
  onRangeChange,
}: Readonly<{
  module: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
  range: TimeSpan;
  onRangeChange: (next: TimeSpan) => void;
}>) {
  const { notify } = useLiveSession();
  const qc = useQueryClient();
  const query = usePlugins();
  const removal = useRemovePlugin(module);
  // The panel stays while the list is read again without the plugin that was removed here.
  const [removed, setRemoved] = useState(false);
  const plugin = query.data?.items.find((p) => p.module === module);

  async function remove(providers: string[], secretsTo: Record<string, string> = {}) {
    try {
      await removal.mutateAsync({ providers, secrets_to: secretsTo });
    } catch (e) {
      throw new Error(uploads.describe(e), { cause: e });
    }
    const name = plugin?.name ?? module;
    notify(plugin?.built_in ? `Picket's own ${module} runs again` : `Removed ${escapeControl(name)}`);
    if (providers.length > 0 && !plugin?.built_in) return;
    setRemoved(true);
    go.list();
  }

  const lookBack = () => told(lookPluginGoBack(module));

  /** Also after a refusal: another provider may use it by now, or somebody else switched it. */
  async function switched(asked: Promise<unknown>, to: string) {
    await told(asked.finally(() => invalidatePlugins(qc)));
    notify(`Switched ${escapeControl(plugin?.name ?? module)} ${to}`);
  }

  function content() {
    if (plugin) {
      return (
        <PluginPanels
          plugin={plugin}
          performance={<LivePluginPerformance module={module} range={range} onRangeChange={onRangeChange} />}
          tab={tab}
          setTab={setTab}
          go={go}
          renderUpload={(close) => <UploadForm maxSize={query.data?.max_size ?? 0} replacing={module} go={go} installed={close} close={close} />}
          remove={remove}
          lookBack={lookBack}
          power={{
            off: (providers, secretsTo) => switched(switchPluginOff(module, providers, secretsTo), "off"),
            on: (build, secretsTo) => switched(switchPluginOn(module, build, secretsTo), "on"),
            lookOn: () => told(lookPluginSwitchOn(module)),
          }}
        />
      );
    }
    if (query.isPending || removed) {
      return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Performance", "Settings"], tab, "Loading plugin…")} />;
    }
    return (
      <div className="tab-body">
        {query.isError ? (
          <InspectorErrorState title="Could not load plugin" error={query.error} onRetry={() => void query.refetch()} />
        ) : (
          <Note severity="warning" title="Plugin not found">
            <p>Picket has no plugin named {escapeControl(module)}.</p>
          </Note>
        )}
      </div>
    );
  }

  return (
    <InspectorShell title={escapeControl(plugin?.name ?? module)} dismiss={dismiss}>
      {content()}
    </InspectorShell>
  );
}
