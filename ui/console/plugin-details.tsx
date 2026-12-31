// A plugin's panel and upload in the demo, on its simulated plugins.
import type { PluginSummary } from "../src/api/types";
import { isPlainObject } from "../src/lib/merge";
import { applyPluginEdits, pluginConfigErrors, untouchedSwitches } from "../src/lib/plugin-config";
import type { DetailProps } from "./inventory";
import type { Data } from "./model";
import { PluginPerformance } from "./performance";
import { PluginSettings, WaitingSettings, type PluginDraft, type SecretPicker } from "./plugin-form";
import { PluginPanels, PluginUploadForm, type PluginUploads } from "./plugins";
import { HeaderLink } from "./primitives";
import { FieldError } from "./setting-focus";

type Ctx = Pick<DetailProps, "demo" | "data" | "changed" | "go">;

const describe = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function DemoPluginUpload({
  ctx,
  replacing,
  installed,
  close,
}: Readonly<{
  ctx: Ctx;
  replacing?: string;
  /** Closes a panel that has no address of its own. */
  installed?: () => void;
  close: () => void;
}>) {
  const { demo, changed, go } = ctx;
  const { plugins } = demo;
  const uploads: PluginUploads = {
    begin: () => plugins.begin(),
    send: (id, file, signal, onProgress) => plugins.send(id, file, signal, onProgress),
    install: (id) => {
      plugins.install(id);
      return Promise.resolve();
    },
    drop: plugins.drop,
    describe,
  };
  return (
    <PluginUploadForm
      uploads={uploads}
      maxSize={plugins.maxSize}
      replacing={replacing}
      onInstalled={({ module, name, version }: PluginSummary) => {
        changed(`Installed ${name ?? module} ${version}`);
        installed?.();
        go("plugins", module);
      }}
      close={close}
    />
  );
}

export function PluginDetails({ plugin, ctx }: Readonly<{ plugin: Data["plugins"][number]; ctx: DetailProps }>) {
  const { demo, changed, go } = ctx;
  return (
    <PluginPanels
      plugin={plugin}
      performance={<PluginPerformance module={plugin.module} demo={demo} range={ctx.range} />}
      tab={ctx.tab}
      setTab={ctx.setTab}
      go={go}
      renderUpload={(close) => <DemoPluginUpload ctx={ctx} replacing={plugin.module} installed={close} close={close} />}
      remove={(providers) => {
        demo.plugins.remove(plugin.module);
        if (providers.length === 0) go.list();
        changed(plugin.built_in ? `Picket's own ${plugin.module} runs again` : `Removed ${plugin.name}`);
        return Promise.resolve();
      }}
      lookBack={() => Promise.resolve(demo.plugins.lookBack(plugin.module))}
      power={{
        off: () => {
          demo.plugins.switchOff(plugin.module);
          changed(`Switched ${plugin.name} off`);
          return Promise.resolve();
        },
        on: () => {
          demo.plugins.switchOn(plugin.module);
          changed(`Switched ${plugin.name} on`);
          return Promise.resolve();
        },
        lookOn: () => Promise.resolve(demo.plugins.lookOn(plugin.module)),
      }}
    />
  );
}

/** What a provider's draft holds of its plugin's settings: a text, as the demo's other values are. */
interface PluginValue {
  config: Record<string, unknown>;
  draft?: PluginDraft;
}

/** The text is always one that this file wrote. */
function parsePluginValue(text: unknown): PluginValue {
  const value: unknown = typeof text === "string" && text ? JSON.parse(text) : undefined;
  return isPlainObject(value) && isPlainObject(value.config) ? { ...value, config: value.config } : { config: {} };
}

const NO_EDITS: PluginDraft = { edits: {}, reset: [] };

export function DemoPluginSettings({
  module,
  waiting,
  value,
  ctx,
  renderSecret,
  isNew,
  onChange,
}: Readonly<{ isNew: boolean; module: string; waiting: string | null | undefined; value: string; ctx: Ctx; renderSecret: SecretPicker; onChange: (next: string) => void }>) {
  const { config, draft = NO_EDITS } = parsePluginValue(value);
  if (waiting) {
    return <WaitingSettings config={config} waiting={waiting} plugin={{ module, name: ctx.data.plugins.find((p) => p.module === module)?.name }} action={<HeaderLink label="Open plugin" link={ctx.go.link("plugins", module)} />} />;
  }
  return (
    <PluginSettings
      schema={ctx.demo.plugins.schema(module)}
      config={config}
      stored={isNew ? undefined : config}
      draft={draft}
      errors={{}}
      renderSecret={renderSecret}
      onChange={(next) => {
        const edited = Object.keys(next.edits).length > 0 || next.reset.length > 0;
        const same = !edited && Object.keys(config).length === 0;
        const text = JSON.stringify(edited ? { config, draft: next } : { config });
        onChange(same ? "" : text);
      }}
    />
  );
}

/** The value to store of a draft. Refuses what the form shows as wrong. */
export function savedPluginValue(schema: unknown, text: unknown, isNew: boolean): string {
  const { config, draft = NO_EDITS } = parsePluginValue(text);
  const wrong = Object.values(pluginConfigErrors(schema, config, draft.edits, isNew))[0];
  if (wrong) throw new FieldError("Plugin settings", wrong);
  const kept = Object.fromEntries(Object.entries(config).filter(([key]) => !draft.reset.includes(key)));
  return JSON.stringify({ config: applyPluginEdits({ ...(isNew ? untouchedSwitches(schema, draft.edits) : {}), ...kept }, draft.edits) });
}
