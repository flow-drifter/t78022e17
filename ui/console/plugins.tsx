// What both consoles show of plugins: the upload in its steps and a plugin's panel.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Puzzle, RefreshCw, ScrollText, Trash2, Undo2 } from "lucide-react";
import type { PluginGoBack, PluginSummary, PluginView } from "../src/api/types";
import { formatBytes } from "../src/lib/format";
import { pluginComponent } from "../src/lib/log-components";
import { nameAsLabel } from "../src/lib/plugin-config";
import { settingText, tooLargeText, whyWaiting } from "../src/lib/plugins";
import { escapeControl } from "../src/lib/text";
import { CreatePanel } from "../src/live/create-panel";
import { Field } from "../src/live/field";
import {
  Action,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
} from "./primitives";
import { FirstOf } from "./more";
import { fmt, type Go, type SelectTab } from "./routes";
import { RelatedList } from "./table";
import { timestamp } from "./time";

/** The steps of an upload, as Core takes them. A refusal is an error that says why. */
export interface PluginUploads {
  begin: (size: number) => Promise<{ id: string }>;
  send: (id: string, file: File, signal: AbortSignal, onProgress: (sent: number, total: number) => void) => Promise<PluginSummary>;
  install: (id: string) => Promise<unknown>;
  /** Drops what was uploaded. */
  drop: (id: string) => void;
  describe: (error: unknown) => string;
}

export function PluginState({ plugin }: Readonly<{ plugin: Pick<PluginView, "waiting" | "set_aside"> }>) {
  if (plugin.set_aside) return <State tone="amber">Built-in version runs</State>;
  return plugin.waiting ? <State tone="amber">Waiting</State> : <State tone="green">Running</State>;
}

/** For a provider that fails: how to go on without the plugin. */
export function PluginInPlace({ name }: Readonly<{ name: string }>) {
  return (
    <p>
      The plugin {escapeControl(name)} runs in the place of Picket&rsquo;s own version. If it is at fault, open it and go back to the
      built-in version. Until then the feeds keep their last version.
    </p>
  );
}

type Step =
  | { at: "choose" }
  | { at: "sending"; sent: number; total: number }
  | { at: "confirm"; id: string; summary: PluginSummary }
  | { at: "installing"; id: string; summary: PluginSummary }
  | { at: "nothing"; summary: PluginSummary };

function SendingProgress({ sent, total }: Readonly<{ sent: number; total: number }>) {
  const done = sent >= total;
  return (
    <>
      {/* Only the change to the check is announced, not every percent. */}
      <output>{done ? "Picket checks the plugin. This can take a minute." : "Uploading the file…"}</output>
      <progress aria-label="Upload" max={total} value={done ? undefined : sent} />
      <p className="under">
        {formatBytes(sent)} of {formatBytes(total)}
      </p>
    </>
  );
}

const inWords = (names: readonly string[]) =>
  names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1) ?? ""}` : (names[0] ?? "");

function versionChange({ replaces, built_in: builtIn, version, older }: PluginSummary): string {
  const newer = older ? ", which is newer" : "";
  if (!replaces) return builtIn ? `Picket's own version, ${escapeControl(builtIn)}${newer}` : "None. This plugin is new.";
  if (replaces === version) return `Version ${escapeControl(replaces)}, another file`;
  return `Version ${escapeControl(replaces)}${newer}`;
}

const host = (name: string) => (name ? escapeControl(name) : "an unknown host");

type Changed = PluginSummary["changed"][number];
type Moved = PluginSummary["moved"][number];

type Named = PluginView["providers"][number];

const provided = <T extends { id: string }>(all: readonly T[], id: string) => all.find((p) => p.id === id);

/** Secrets that another host than before would get. */
function SecretsMove({ moved }: Readonly<{ moved: readonly Moved[] }>) {
  const sending = moved.filter((p) => p.secrets.length > 0);
  if (sending.length === 0) return null;
  return (
    <Note severity="warning" title="Secrets would go to another host">
      {sending.length > 1 && <p>{fmt(sending.length)} providers would send their secrets elsewhere. Look at each before you go on.</p>}
      <FirstOf items={sending}>
        {(some) =>
          some.map(({ id, name, from, to, secrets }) => (
            <p key={id}>
              {escapeControl(name)} would read from <strong>{host(to)}</strong> instead of {host(from)}. That host would get
              the {secrets.length === 1 ? "secret" : "secrets"} {inWords(secrets.map(escapeControl))}.
            </p>
          ))
        }
      </FirstOf>
    </Note>
  );
}

type Effect = "back" | PluginSummary["kind"];

const NEW_SETTINGS: Record<Effect, string> = {
  back: "It is checked again with:",
  download: "The plugin’s defaults changed. It is checked again at once, with:",
  lookup: "The plugin’s defaults changed. New lookups use:",
};

function NewSettings({ settings, effect }: Readonly<Pick<Changed, "settings"> & { effect: Effect }>) {
  return (
    <>
      <p>{NEW_SETTINGS[effect]}</p>
      <ul className="plugin-settings">
        {settings.map(({ key, old, new: next }) => (
          <li key={key}>
            {escapeControl(nameAsLabel(key))}: {settingText(old)} → {settingText(next)}
          </li>
        ))}
      </ul>
    </>
  );
}

/** What happens to the providers of the module, those that change first. `kept` and `kind` are missing on the way back to the built-in module. */
function ProviderEffects({ summary }: Readonly<{ summary: Pick<PluginSummary, "providers" | "changed" | "moved"> & Partial<Pick<PluginSummary, "kept" | "kind">> }>) {
  const { kind, providers, changed, moved, kept } = summary;
  if (providers.length === 0) return <p>No provider uses it yet.</p>;
  const effects = providers.map((provider) => ({
    ...provider,
    change: provided(changed, provider.id),
    move: provided(moved, provider.id),
    keeps: provided(kept ?? [], provider.id),
  }));
  const rank = ({ change, move, keeps }: (typeof effects)[number]) => [change, move, keeps, true].findIndex(Boolean);
  const different = effects.filter((e) => e.change ?? e.move ?? e.keeps).toSorted((a, b) => rank(a) - rank(b));
  const same = effects.length - different.length;
  return (
    <>
      <FirstOf items={different}>
        {(some) => (
          <ul className="plugin-effects">
            {some.map(({ id, name, change, move, keeps }) => (
              <li key={id}>
                <strong>{escapeControl(name)}</strong>
                {move && (
                  <p>
                    Reads from {host(move.to)} instead of {host(move.from)}.
                  </p>
                )}
                {change && <NewSettings settings={change.settings} effect={kind ?? "back"} />}
                {keeps && <p>Keeps its settings. The plugin refuses its new defaults for it: {escapeControl(keeps.reason)}</p>}
              </li>
            ))}
          </ul>
        )}
      </FirstOf>
      {same > 0 && <p>{staySame(same, effects)}</p>}
    </>
  );
}

function staySame(same: number, all: readonly Named[]): string {
  if (all.length === 1) return `${escapeControl(all[0]?.name ?? "")} stays as it is.`;
  if (same === all.length) return `All ${fmt(same)} stay as they are.`;
  return same === 1 ? "1 stays as it is." : `${fmt(same)} stay as they are.`;
}

/** How many providers there are, and the names of the first; the others on demand. */
export function ProviderNames({ providers }: Readonly<{ providers: readonly Named[] }>) {
  if (providers.length === 1) return <strong>{escapeControl(providers[0]?.name ?? "")}</strong>;
  return (
    <>
      {fmt(providers.length)} providers:{" "}
      <FirstOf items={providers}>{(some) => <strong>{some.map((p) => escapeControl(p.name)).join(", ")} </strong>}</FirstOf>
    </>
  );
}

function SummaryView({ summary, replacing }: Readonly<{ summary: PluginSummary; replacing: string | undefined }>) {
  const other = replacing !== undefined && replacing !== summary.module;
  return (
    <>
      {other && (
        <Note severity="warning" title="This is another plugin">
          <p>
            It doesn&rsquo;t replace the plugin that you opened, which stays as it is.
          </p>
        </Note>
      )}
      {summary.older && (
        <Note severity="warning" title="Older than the installed one">
          <p>
            Version {escapeControl(summary.version)} would replace version {escapeControl(summary.replaces ?? summary.built_in ?? "")}.
          </p>
        </Note>
      )}
      <SecretsMove moved={summary.moved} />
      <FactList
        rows={[
          { label: "Plugin", value: escapeControl(summary.name ?? summary.module) },
          { label: "Module", value: <code>{escapeControl(summary.module)}</code> },
          { label: "Version", value: escapeControl(summary.version) },
          { label: "Replaces", value: versionChange(summary) },
          { label: "File", value: `${escapeControl(summary.file_name)} · ${formatBytes(summary.size)}` },
        ]}
      />
    </>
  );
}

function ChooseFile({ file, onFile }: Readonly<{ file: File | undefined; onFile: (file: File | undefined) => void }>) {
  return (
    <>
      <p>A plugin can do everything that Picket can. Only upload a file that you trust.</p>
      <Field label="Plugin file">
        <input type="file" onChange={(e) => onFile(e.target.files?.[0])} />
      </Field>
      {file && (
        <p className="under">
          {escapeControl(file.name)} · {formatBytes(file.size)}
        </p>
      )}
    </>
  );
}

const stepTitles: Record<Step["at"], string> = {
  choose: "Choose the plugin",
  sending: "Uploading",
  confirm: "Check before you install",
  installing: "Check before you install",
  nothing: "Already installed",
};

function submitLabel(step: Step): string {
  if (step.at === "choose") return "Upload";
  if (step.at === "sending") return "Uploading…";
  if (step.at === "nothing") return "Done";
  return step.at === "installing" ? "Installing…" : "Install";
}

/** Uploads a plugin: the file, then what it is and changes, then the installation. */
export function PluginUploadForm({
  uploads,
  maxSize,
  replacing,
  onInstalled,
  close,
}: Readonly<{
  uploads: PluginUploads;
  maxSize: number;
  /** The plugin that this was opened from. The file decides which one is replaced. */
  replacing?: string;
  onInstalled: (summary: PluginSummary) => void;
  close: () => void;
}>) {
  const [file, setFile] = useState<File>();
  const [step, setStep] = useState<Step>({ at: "choose" });
  const [error, setError] = useState({ title: "Not uploaded", text: "" });
  const heading = useRef<HTMLDivElement>(null);
  /** The upload that Core holds, or that is on its way. It is dropped when the user leaves. */
  const running = useRef<{ stop: AbortController; id?: string } | null>(null);

  function drop() {
    const last = running.current;
    running.current = null;
    last?.stop.abort();
    if (last?.id) uploads.drop(last.id);
  }
  const dropLast = useRef(drop);
  useEffect(() => {
    dropLast.current = drop;
  });
  const left = useRef(false);
  useEffect(() => {
    left.current = false;
    return () => {
      left.current = true;
      dropLast.current();
    };
  }, []);

  // Each step takes the place of the one before, with its controls, so the focus goes to the new one.
  const at = step.at === "installing" ? "confirm" : step.at;
  const shown = useRef(at);
  useEffect(() => {
    if (shown.current === at) return;
    shown.current = at;
    heading.current?.focus();
  }, [at]);

  const clearError = () => setError({ title: "Not uploaded", text: "" });

  function refused(e: unknown, title = "Not uploaded") {
    running.current = null;
    setStep({ at: "choose" });
    setError({ title, text: uploads.describe(e) });
  }

  async function upload(chosen: File) {
    const run: { stop: AbortController; id?: string } = { stop: new AbortController() };
    running.current = run;
    const current = () => running.current === run;
    setStep({ at: "sending", sent: 0, total: chosen.size });
    try {
      const { id } = await uploads.begin(chosen.size);
      if (!current()) {
        uploads.drop(id);
        return;
      }
      run.id = id;
      const summary = await uploads.send(id, chosen, run.stop.signal, (sent, total) => {
        if (current()) setStep({ at: "sending", sent, total });
      });
      if (!current()) return;
      if (summary.already_installed) {
        running.current = null;
        setStep({ at: "nothing", summary });
      } else {
        setStep({ at: "confirm", id, summary });
      }
    } catch (e) {
      if (!current()) return;
      // A refusal ended it, but a broken connection didn't.
      if (run.id) uploads.drop(run.id);
      refused(e);
    }
  }

  async function install(id: string, summary: PluginSummary) {
    const run = running.current;
    setStep({ at: "installing", id, summary });
    // Leaving now doesn't stop it any more.
    running.current = null;
    try {
      await uploads.install(id);
      // Whoever left meanwhile stays where they are.
      if (!left.current) onInstalled(summary);
    } catch (e) {
      if (run) refused(e, "Not installed");
    }
  }

  function submit() {
    clearError();
    if (step.at === "nothing") close();
    else if (step.at === "confirm") void install(step.id, step.summary);
    else if (step.at === "choose") {
      if (!file) throw new Error("Choose the plugin’s file.");
      if (file.size > maxSize) throw new Error(tooLargeText(maxSize));
      void upload(file);
    }
  }

  function cancel() {
    if (step.at !== "sending") {
      close();
      return;
    }
    drop();
    setStep({ at: "choose" });
  }

  return (
    <InlineEdit
      dirty
      unsaved={step.at === "sending" || step.at === "confirm" || (step.at === "choose" && file !== undefined)}
      submit={submitLabel(step)}
      submitDisabled={step.at === "sending" || step.at === "installing"}
      saving={step.at === "installing"}
      noValidate
      error={error.text}
      errorTitle={error.title}
      place={at}
      cancel={cancel}
      apply={submit}
    >
      <section className="plugin-step" ref={heading} tabIndex={-1} aria-label={stepTitles[step.at]}>
        <Section title={stepTitles[step.at]}>
          {step.at === "choose" && (
            <ChooseFile
              file={file}
              onFile={(next) => {
                setFile(next);
                clearError();
              }}
            />
          )}
          {step.at === "sending" && <SendingProgress sent={step.sent} total={step.total} />}
          {step.at === "nothing" && (
            <p>
              This very file is installed and runs: {escapeControl(step.summary.name ?? step.summary.module)} {escapeControl(step.summary.version)}. There is
              nothing to do.
            </p>
          )}
          {(step.at === "confirm" || step.at === "installing") && <SummaryView summary={step.summary} replacing={replacing} />}
        </Section>
        {(step.at === "confirm" || step.at === "installing") && (
          <Section title="Providers that use it">
            <ProviderEffects summary={step.summary} />
          </Section>
        )}
      </section>
    </InlineEdit>
  );
}

/** Opens the upload over the plugin's own panel. */
function ReplacePlugin({ name, children }: Readonly<{ name: string; children: (close: () => void) => ReactNode }>) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="action secondary" onClick={() => setOpen(true)}>
        <RefreshCw /> Replace
      </button>
      <CreatePanel open={open} title={`Replace ${name}`} onClose={() => setOpen(false)}>
        {children}
      </CreatePanel>
    </>
  );
}

function RemovePlugin({
  name,
  kind,
  providers,
  remove,
}: Readonly<{ name: string; kind: PluginView["kind"]; providers: readonly Named[]; remove: (providers: string[]) => Promise<void> }>) {
  return (
    <div className="delete-row">
      <Action
        danger
        deletesRecord
        icon={<Trash2 />}
        label="Remove plugin"
        title={`Remove ${name}?`}
        submit="Remove"
        apply={() => remove(providers.map((p) => p.id))}
      >
        {providers.length > 0 ? (
          <>
            <div>
              <ProviderNames providers={providers} />
            </div>
            <p>
              {providers.length === 1 ? "It waits" : "They wait"} until the plugin is uploaded again. The settings stay, and{" "}
              {kind === "lookup" ? "new names aren’t looked up until then" : "the feeds keep their last version"}.
            </p>
          </>
        ) : (
          <p>No provider uses this plugin.</p>
        )}
      </Action>
    </div>
  );
}

/** Back to the module that Picket has itself. It says what that changes, and whether it can. */
function GoBackToBuiltIn({
  module,
  lookBack,
  remove,
}: Readonly<{ module: string; lookBack: () => Promise<PluginGoBack>; remove: (secretsTo: Record<string, string>) => Promise<void> }>) {
  const [effect, setEffect] = useState<PluginGoBack | Error>();
  const asked = useRef(0);
  const look = effect instanceof Error ? undefined : effect;
  const refused = look?.refused[0];

  function opened(open: boolean) {
    setEffect(undefined);
    const now = ++asked.current;
    if (!open) return;
    const tell = (next: PluginGoBack | Error) => {
      if (asked.current === now) setEffect(next);
    };
    lookBack().then(tell, (e: unknown) => tell(e instanceof Error ? e : new Error(String(e))));
  }

  return (
    <div className="delete-row">
      <Action
        danger
        deletesRecord
        icon={<Undo2 />}
        label="Go back to the built-in version"
        title="Go back to the built-in version?"
        submit="Go back"
        submitDisabled={!look || refused !== undefined}
        onOpenChange={opened}
        // Those of which the note below tells.
        apply={() => remove(Object.fromEntries((look?.moved ?? []).filter((p) => p.secrets.length > 0).map((p) => [p.id, p.to])))}
      >
        <p>
          Picket&rsquo;s own {module}{look && <>, version {escapeControl(look.version)},</>} takes the place of this plugin. The
          plugin is removed. The feeds and their lists stay, and the next check is a full one.
        </p>
        {!effect && <output>Checking the providers…</output>}
        {effect instanceof Error && <Note severity="warning" title="Could not check the providers">{effect.message}</Note>}
        {refused && (
          <Note severity="warning" title="The built-in version refuses a provider">
            <p>
              {escapeControl(refused.name)}: {escapeControl(refused.reason)}. Change its settings first.
            </p>
          </Note>
        )}
        {look && !refused && (
          <>
            <SecretsMove moved={look.moved} />
            {(look.changed.length > 0 || look.moved.length > 0) && <ProviderEffects summary={look} />}
          </>
        )}
      </Action>
    </div>
  );
}

/** Which of the two runs, for a plugin with the name of a built-in module. */
function BuiltInNote({ plugin }: Readonly<{ plugin: PluginView }>) {
  if (!plugin.built_in) return null;
  return plugin.set_aside ? (
    <Note severity="warning" title="The built-in version runs">
      <p>The plugin&rsquo;s file couldn&rsquo;t be read when Picket started, or the plugin can&rsquo;t take its place back. The alert about it says why.</p>
    </Note>
  ) : (
    <Note>It runs in the place of Picket&rsquo;s own version, {escapeControl(plugin.built_in)}.</Note>
  );
}

function processState(running: boolean, waiting: boolean): ReactNode {
  if (running) return <State tone="green">Running</State>;
  return waiting ? "Not running" : "Idle. It starts with the next lookup.";
}

/** The process of a lookup plugin, which stays while names are looked up. */
function ProcessSection({ process, waiting }: Readonly<{ process: NonNullable<PluginView["process"]>; waiting: boolean }>) {
  const { running, memory, crashes } = process;
  return (
    <Section title="Process">
      <FactList
        rows={[
          { label: "State", value: processState(running, waiting) },
          ...(running && memory != null ? [{ label: "Memory", value: formatBytes(memory) }] : []),
          { label: "Unexpected ends", value: crashes === 0 ? "None since Picket started" : `${crashes} since Picket started` },
        ]}
      />
    </Section>
  );
}

/** A plugin's panel. `log` shows its last lines. */
export function PluginPanels({
  plugin,
  performance,
  tab,
  setTab,
  go,
  renderUpload,
  remove,
  lookBack,
}: Readonly<{
  plugin: PluginView;
  performance: ReactNode;
  tab: string;
  setTab: SelectTab;
  go: Go;
  /** The form of an upload that replaces this plugin. */
  renderUpload: (close: () => void) => ReactNode;
  remove: (providers: string[], secretsTo?: Record<string, string>) => Promise<void>;
  /** What going back to the built-in module does, for a plugin with the name of one. */
  lookBack: () => Promise<PluginGoBack>;
}>) {
  const { module, version, waiting, providers, kind, process } = plugin;
  const lookup = kind === "lookup";
  const name = escapeControl(plugin.name ?? module);
  return (
    <Panels
      tab={tab}
      setTab={setTab}
      items={[
        {
          label: "Overview",
          content: (
            <>
              <Identity icon={<Puzzle size={22} />} title={name}>
                <PluginState plugin={plugin} />
                <span> · Version {escapeControl(version)}</span>
              </Identity>
              <BuiltInNote plugin={plugin} />
              {waiting && (
                <Note severity="warning" title="This plugin can't run">
                  <p>{whyWaiting(waiting, { ...plugin, own: true })}</p>
                  {providers.length > 0 && <p>Its providers wait, and {lookup ? "new names aren’t looked up" : "their feeds keep their last version"}.</p>}
                </Note>
              )}
              <QuickActions>
                <ReplacePlugin name={name}>{renderUpload}</ReplacePlugin>
                <a className="action secondary" {...go.link("diagnostics", "core", undefined, undefined, undefined, { component: pluginComponent(module) })}>
                  <ScrollText /> Plugin logs
                </a>
              </QuickActions>
              <Section title={providers.length > 0 ? `Providers that use it · ${fmt(providers.length)}` : "Providers that use it"}>
                {providers.length === 0 && <p>No provider uses this plugin.</p>}
                <RelatedList noun="providers">
                  {providers.map((p) => (
                    <LinkRow key={p.id} go={go} page={lookup ? "lookups" : "providers"} id={p.id} label={escapeControl(p.name)} />
                  ))}
                </RelatedList>
              </Section>
              {process && <ProcessSection process={process} waiting={Boolean(waiting)} />}
            </>
          ),
        },
        // Core runs the built-in version itself then.
        ...(plugin.set_aside ? [] : [{ label: "Performance" as const, content: performance }]),
        {
          label: "Settings",
          content: (
            <>
              <Section title="Installed file">
                <FactList
                  rows={[
                    { label: "Module", value: <code>{escapeControl(module)}</code> },
                    { label: "File", value: escapeControl(plugin.file_name) },
                    { label: "Size", value: formatBytes(plugin.size) },
                    { label: "Uploaded", value: timestamp(plugin.uploaded_at) },
                  ]}
                />
              </Section>
              {plugin.built_in ? (
                <GoBackToBuiltIn module={module} lookBack={lookBack} remove={(secretsTo) => remove([], secretsTo)} />
              ) : (
                !plugin.removed && <RemovePlugin name={name} kind={kind} providers={providers} remove={remove} />
              )}
            </>
          ),
        },
      ]}
    />
  );
}
