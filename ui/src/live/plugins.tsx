import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Puzzle, Upload } from "lucide-react";
import { whyWaiting } from "@/lib/plugins";
import { ApiError } from "@/api/errors";
import {
  beginPluginUpload,
  dropPluginUpload,
  installPlugin,
  invalidatePlugins,
  lookPluginGoBack,
  sendPluginFile,
  usePluginLog,
  usePlugins,
  useRemovePlugin,
} from "@/api/queries/plugins";
import type { PluginSummary } from "@/api/types";
import { escapeControl } from "@/lib/text";
import {
  PluginLogLines,
  PluginPanels,
  PluginState,
  PluginUploadForm,
  UploadsOff,
  type PluginUploads,
} from "../../console/plugins";
import { ListSearch, Note, Panels } from "../../console/primitives";
import type { Go, LinkProps, SelectTab } from "../../console/routes";
import { relativeTime } from "../../console/time";
import { CreatePanel } from "./create-panel";
import { useCreateRoute } from "./create-route";
import { InspectorShell } from "./inspector-shell";
import { ListPage, ListRow } from "./list-page";
import { Loading, loadingPanels } from "./loading";
import { useLiveSession } from "./provider";
import { PageReadNote, ReadErrorNote } from "./read-note";
import { InspectorErrorState, liveCountText } from "./references";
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
  wrongPassword: (e) => e instanceof ApiError && e.status === 403 && e.code === "forbidden",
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
  const { account, notify } = useLiveSession();
  return (
    <PluginUploadForm
      uploads={{
        ...uploads,
        install: (id) => uploads.install(id).finally(() => invalidatePlugins(qc)),
      }}
      user={account?.user ?? "admin"}
      maxSize={maxSize}
      replacing={replacing}
      onInstalled={({ module, version }: PluginSummary) => {
        notify(`Installed ${module} ${version}`);
        installed?.();
        go("plugins", module);
      }}
      close={close}
    />
  );
}

/** Opens at `/new/plugins`. */
function NewPlugin({ allowed, maxSize, go }: Readonly<{ allowed: boolean; maxSize: number; go: Go }>) {
  const { open, link, close } = useCreateRoute();
  if (!allowed) return null;
  return (
    <>
      <a className="action primary" {...link}>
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
  selectRow,
  search,
  onSearchChange,
  go,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  go: Go;
}>) {
  const query = usePlugins();
  const plugins = query.data?.items ?? [];
  const needle = search.trim().toLowerCase();
  const shown = plugins.filter((p) =>
    [p.module, p.version, ...p.providers.map((used) => used.name)].some((text) => text.toLowerCase().includes(needle)),
  );
  return (
    <ListPage
      label="Plugins"
      className="plugins"
      tools={
        <>
          <ListSearch label="Search plugins" value={search} onChange={(e) => onSearchChange(e.target.value)} />
          <NewPlugin allowed={query.data?.uploads_allowed ?? false} maxSize={query.data?.max_size ?? 0} go={go} />
        </>
      }
      notes={
        <>
          <PageReadNote query={query} severity="critical" title="Could not load plugins" />
          {query.data?.uploads_allowed === false && (
            <div className="log-gap">
              <UploadsOff />
            </div>
          )}
        </>
      }
      columns={[
        "Plugin",
        { name: "Version", className: "col-secondary" },
        { name: "Status", className: "col-status" },
        { name: "Providers", className: "col-secondary" },
        { name: "Uploaded", className: "col-time" },
      ]}
      query={query}
      loading="Loading plugins…"
      empty={
        shown.length === 0 &&
        (needle ? "No plugins match this search." : "No plugins yet. A plugin adds a source of feeds or a lookup service that Picket doesn't have by itself.")
      }
      count={liveCountText(shown.length, plugins.length, "plugin", "plugins")}
    >
      {shown.map((p) => (
        <ListRow
          key={p.module}
          id={p.module}
          selected={selectedId === p.module}
          link={rowLink(p.module)}
          select={selectRow}
          icon={Puzzle}
          name={escapeControl(p.module)}
        >
          <td className="col-secondary">{escapeControl(p.version)}</td>
          <td>
            <PluginState plugin={p} />
            {p.waiting && <div className="under">{whyWaiting(p.waiting, p.module)}</div>}
          </td>
          <td className="col-secondary">{p.providers.map((used) => escapeControl(used.name)).join(", ") || "None"}</td>
          <td>{relativeTime(p.uploaded_at, undefined, { inline: true })}</td>
        </ListRow>
      ))}
    </ListPage>
  );
}

function PluginLog({ module }: Readonly<{ module: string }>) {
  const query = usePluginLog(module);
  if (query.isPending) return <Loading>Loading the log…</Loading>;
  return (
    <>
      {query.isError && (
        <ReadErrorNote title="Could not load the log" error={query.error} inCard={!query.data} onRetry={() => void query.refetch()} />
      )}
      {query.data && <PluginLogLines module={module} lines={query.data.lines} />}
    </>
  );
}

export function LivePluginInspector({
  module,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{ module: string; tab: string; setTab: SelectTab; go: Go; dismiss: () => void }>) {
  const { account, notify } = useLiveSession();
  const query = usePlugins();
  const removal = useRemovePlugin(module);
  // The panel stays while the list is read again without the plugin that was removed here.
  const [removed, setRemoved] = useState(false);
  const plugin = query.data?.items.find((p) => p.module === module);

  async function remove(password: string, providers: string[], secretsTo: Record<string, string> = {}) {
    try {
      await removal.mutateAsync({ password, providers, secrets_to: secretsTo });
    } catch (e) {
      throw new Error(uploads.describe(e), { cause: e });
    }
    notify(plugin?.built_in ? `Picket's own ${module} runs again` : `Removed ${module}`);
    if (providers.length > 0 && !plugin?.built_in) return;
    setRemoved(true);
    go("plugins");
  }

  async function lookBack() {
    try {
      return await lookPluginGoBack(module);
    } catch (e) {
      throw new Error(uploads.describe(e), { cause: e });
    }
  }

  function content() {
    if (plugin) {
      return (
        <PluginPanels
          plugin={plugin}
          uploadsAllowed={query.data?.uploads_allowed ?? false}
          user={account?.user ?? "admin"}
          log={plugin.set_aside ? <PluginLogLines module={module} lines={[]} /> : <PluginLog module={module} />}
          tab={tab}
          setTab={setTab}
          go={go}
          renderUpload={(close) => <UploadForm maxSize={query.data?.max_size ?? 0} replacing={module} go={go} installed={close} close={close} />}
          remove={remove}
          lookBack={lookBack}
        />
      );
    }
    if (query.isPending || removed) {
      return <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading plugin…")} />;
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
    <InspectorShell title={escapeControl(module)} dismiss={dismiss}>
      {content()}
    </InspectorShell>
  );
}
