// What both consoles show of plugins: the upload in its steps and a plugin's panel.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Power, Puzzle, RefreshCw, ScrollText, Trash2, Undo2 } from "lucide-react";
import type { PluginGoBack, PluginSwitchOn, PluginSummary, PluginView } from "../src/api/types";
import { formatBytes } from "../src/lib/format";
import { pluginComponent } from "../src/lib/log-components";
import { nameAsLabel } from "../src/lib/plugin-config";
import { saysMore, settingText, tooLargeText, whyWaiting } from "../src/lib/plugins";
import { escapeControl } from "../src/lib/text";
import { CreatePanel } from "../src/live/create-panel";
import { Field } from "../src/live/field";
import {
  Action,
  ActionHint,
  FactList,
  HeaderLink,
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
import { fmt, type Go, type LinkProps, type SelectTab } from "./routes";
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

type PluginStanding = Pick<PluginView, "waiting" | "off" | "set_aside">;

export function pluginBadge({ waiting, off, set_aside }: PluginStanding): { tone?: string; label: string } {
  if (off) return { label: "Switched off" };
  if (set_aside) return { tone: "amber", label: "Built-in version runs" };
  return waiting ? { tone: "amber", label: "Waiting" } : { tone: "green", label: "Running" };
}

export function PluginState({ plugin }: Readonly<{ plugin: PluginStanding }>) {
  const { tone, label } = pluginBadge(plugin);
  return <State tone={tone}>{label}</State>;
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

type Named = PluginSummary["providers"][number];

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

type Effect = "back" | "off" | PluginSummary["kind"];

const NEW_SETTINGS: Record<Effect, string> = {
  back: "It is checked again with:",
  off: "The plugin’s defaults changed. With this version it has:",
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
function ProviderEffects({ summary }: Readonly<{ summary: Pick<PluginSummary, "providers" | "changed" | "moved"> & Partial<Pick<PluginSummary, "kept" | "kind" | "stays_off">> }>) {
  const { kind = "back", providers, changed, moved, kept, stays_off: off } = summary;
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
                {change && <NewSettings settings={change.settings} effect={off ? "off" : kind} />}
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
      {summary.stays_off && (
        <Note title="The plugin stays switched off">
          <p>It runs when somebody switches it on.</p>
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
      <ActionHint hint="Upload another version of this plugin in place of this one.">
        <button type="button" className="action secondary" onClick={() => setOpen(true)}>
          <RefreshCw /> Replace
        </button>
      </ActionHint>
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
        <ProvidersWait providers={providers} kind={kind} until="the plugin is uploaded again" />
      </Action>
    </div>
  );
}

/** What a dialog asks Core as it opens, and only the answer to the last opening. */
function useAskedOnOpen<T>(ask: () => Promise<T>) {
  const [answer, setAnswer] = useState<T | Error>();
  const asked = useRef(0);
  function onOpenChange(open: boolean) {
    setAnswer(undefined);
    const now = ++asked.current;
    if (!open) return;
    const tell = (next: T | Error) => {
      if (asked.current === now) setAnswer(next);
    };
    ask().then(tell, (e: unknown) => tell(e instanceof Error ? e : new Error(String(e))));
  }
  /** What the person was told can have changed when Core refuses, so it is asked again. */
  const orAskAgain = (change: Promise<void>) =>
    change.catch((e: unknown) => {
      onOpenChange(true);
      throw e;
    });
  return { look: answer instanceof Error ? undefined : answer, answer, onOpenChange, orAskAgain };
}

function AskedState({ answer }: Readonly<{ answer: unknown }>) {
  if (!answer) return <output>Checking the providers…</output>;
  return answer instanceof Error && <Note severity="warning" title="Could not check the providers">{answer.message}</Note>;
}

type Effects = Pick<PluginGoBack, "providers" | "changed" | "moved"> & { kept?: PluginSummary["kept"] };

/** Whose secrets go to which other host, as the dialog says it. */
const movesTold = (look: Effects | undefined): Record<string, string> =>
  Object.fromEntries((look?.moved ?? []).filter((p) => p.secrets.length > 0).map((p) => [p.id, p.to]));

/** Without `kind` it is a way back to the built-in module. */
function EffectsNote({ look, kind }: Readonly<{ look: Effects; kind?: PluginView["kind"] }>) {
  const none = look.changed.length + look.moved.length + (look.kept?.length ?? 0) === 0;
  return (
    <>
      <SecretsMove moved={look.moved} />
      {!none && <ProviderEffects summary={{ ...look, kind }} />}
    </>
  );
}

/** Back to the module that Picket has itself. It says what that changes, and whether it can. */
function GoBackToBuiltIn({
  module,
  runs,
  lookBack,
  remove,
}: Readonly<{ module: string; /** The built-in version runs already. */ runs: boolean; lookBack: () => Promise<PluginGoBack>; remove: (secretsTo: Record<string, string>) => Promise<void> }>) {
  const { look, answer, onOpenChange, orAskAgain } = useAskedOnOpen(lookBack);
  const refused = look?.refused[0];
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
        onOpenChange={onOpenChange}
        apply={() => orAskAgain(remove(movesTold(look)))}
      >
        {runs ? (
          <p>The plugin is removed, with its file. Picket&rsquo;s own {module} goes on running.</p>
        ) : (
          <p>
            Picket&rsquo;s own {module}{look && <>, version {escapeControl(look.version)},</>} takes the place of this plugin. The
            plugin is removed. The feeds and their lists stay, and the next check is a full one.
          </p>
        )}
        <AskedState answer={answer} />
        {refused && (
          <Note severity="warning" title="The built-in version refuses a provider">
            <p>
              {escapeControl(refused.name)}: {escapeControl(refused.reason)}. Change its settings first.
            </p>
          </Note>
        )}
        {look && !refused && <EffectsNote look={look} />}
      </Action>
    </div>
  );
}

/** What providers without their plugin do. */
function ProvidersWait({ providers, kind, until }: Readonly<{ providers: readonly Named[]; kind: PluginView["kind"]; until: string }>) {
  if (providers.length === 0) return <p>No provider uses this plugin.</p>;
  return (
    <>
      <div>
        <ProviderNames providers={providers} />
      </div>
      <p>
        {providers.length === 1 ? "It waits" : "They wait"} until {until}. The settings stay, and{" "}
        {kind === "lookup" ? "new names aren’t looked up until then" : "the feeds keep their last version"}.
      </p>
    </>
  );
}

const ids = (providers: readonly Named[]) => providers.map((p) => p.id);

/** What switching off does where a built-in module can stand in, as Core says it. */
function OffInPlace({ plugin, look }: Readonly<{ plugin: PluginView; look: PluginGoBack }>) {
  const refused = look.refused[0];
  if (refused) {
    return (
      <>
        <Note severity="warning" title="The built-in version can't run instead">
          <p>
            It refuses the settings of {escapeControl(refused.name)}: {escapeControl(refused.reason)}.
          </p>
        </Note>
        <ProvidersWait providers={look.providers} kind={plugin.kind} until="the plugin is switched on" />
      </>
    );
  }
  return (
    <>
      <p>
        Picket&rsquo;s own {plugin.module}, version {escapeControl(look.version)}, runs instead. The feeds and their lists stay, and the
        next check is a full one.
      </p>
      <EffectsNote look={look} />
    </>
  );
}

/** Of a plugin that is off, while neither of the two runs: the built-in version, once it takes the settings. */
function RunBuiltIn({ plugin, lookBack, off }: Readonly<{ plugin: PluginView; lookBack: () => Promise<PluginGoBack>; off: PluginSwitch["off"] }>) {
  const { look, answer, onOpenChange, orAskAgain } = useAskedOnOpen(lookBack);
  return (
    <Action
      icon={<Undo2 />}
      label="Run the built-in version"
      hint="Use Picket’s own version for its providers while this plugin is off."
      title="Run the built-in version?"
      submit="Run"
      submitDisabled={!look || look.refused.length > 0}
      onOpenChange={onOpenChange}
      apply={() => orAskAgain(off([], movesTold(look)))}
    >
      <p>The plugin stays switched off.</p>
      <AskedState answer={answer} />
      {look && <OffInPlace plugin={plugin} look={look} />}
    </Action>
  );
}

/** Off and on. It is one button, so that the focus stays on it when it changes. */
function PowerSwitch({ plugin, name, lookBack, power }: Readonly<{ plugin: PluginView; name: string; lookBack: () => Promise<PluginGoBack>; power: PluginSwitch }>) {
  const back = useAskedOnOpen(lookBack);
  const on = useAskedOnOpen(power.lookOn);
  // What the dialog was opened for. Somebody else can switch the plugin meanwhile, and the dialog's own switch is
  // known before it has closed: it must not ask the opposite then.
  const [asksOn, setAsksOn] = useState(plugin.off);
  const inPlace = plugin.built_in !== null;
  const button = {
    icon: <Power />,
    label: plugin.off ? "Switch on" : "Switch off",
    hint: plugin.off ? "Run this plugin again for its providers." : "Stop this plugin until it is switched on again. Its file stays.",
    onOpenChange: (open: boolean) => {
      const turnsOn = open ? plugin.off : asksOn;
      setAsksOn(turnsOn);
      if (turnsOn) on.onOpenChange(open);
      else if (inPlace) back.onOpenChange(open);
    },
  };
  if (asksOn) {
    const refused = on.look?.refused[0];
    return (
      <Action
        {...button}
        title={`Switch ${name} on?`}
        submit="Switch on"
        submitDisabled={!on.look || refused !== undefined}
        apply={() => on.orAskAgain(power.on(on.look?.build ?? "", movesTold(on.look)))}
      >
        <p>The plugin{on.look && <>, version {escapeControl(on.look.version)},</>} runs again for its providers.</p>
        <AskedState answer={on.answer} />
        {refused && (
          <Note severity="warning" title="The plugin refuses a provider">
            <p>
              {escapeControl(refused.name)}: {escapeControl(refused.reason)}. It stays off.
            </p>
          </Note>
        )}
        {on.look && !refused && <EffectsNote look={on.look} kind={plugin.kind} />}
      </Action>
    );
  }
  // Those who wait: none, if the built-in version runs instead.
  const waits = !inPlace || back.look?.refused.length ? (back.look ?? plugin).providers : [];
  const off = () => power.off(ids(waits), waits.length > 0 ? {} : movesTold(back.look));
  return (
    <Action
      {...button}
      title={`Switch ${name} off?`}
      submit="Switch off"
      submitDisabled={inPlace && !back.look}
      apply={() => (inPlace ? back.orAskAgain(off()) : off())}
    >
      <p>The plugin doesn&rsquo;t run until somebody switches it on again. Its file stays.</p>
      {!inPlace && <ProvidersWait providers={plugin.providers} kind={plugin.kind} until="the plugin is switched on" />}
      {inPlace && <AskedState answer={back.answer} />}
      {inPlace && back.look && <OffInPlace plugin={plugin} look={back.look} />}
    </Action>
  );
}

/** Switching a plugin off and on. `off` takes the providers that the person was told would wait. */
export interface PluginSwitch {
  off: (providers: string[], secretsTo: Record<string, string>) => Promise<void>;
  /** `build` is the one that `lookOn` told of. */
  on: (build: string, secretsTo: Record<string, string>) => Promise<void>;
  lookOn: () => Promise<PluginSwitchOn>;
}

/** On the page of a provider: why it waits. One that somebody switched off is no fault. */
export function WaitsForPlugin({
  reason,
  plugin,
  lookup = false,
  link,
}: Readonly<{ reason: string; plugin: { module?: string; name?: string | null; off?: boolean } | undefined; lookup?: boolean; link: LinkProps }>) {
  const off = plugin?.off ?? false;
  const back = off ? "switched on" : "back";
  return (
    <Note
      severity={off ? undefined : "warning"}
      title={off ? "Its plugin is switched off" : "Waiting for its plugin"}
      action={<HeaderLink label="Open plugin" link={link} />}
    >
      {saysMore(reason, plugin ?? {}) && <p>{whyWaiting(reason, plugin)}</p>}
      <p>
        {lookup
          ? `New names aren’t looked up until the plugin is ${back}.`
          : `The feeds keep their last version. They are updated again when the plugin is ${back}.`}
      </p>
    </Note>
  );
}

/** Why it doesn't run, on its own page. */
function OffNote({ plugin }: Readonly<{ plugin: PluginView }>) {
  const { waiting, built_in: builtIn, providers, kind } = plugin;
  return (
    <Note title="This plugin is switched off">
      {!waiting && builtIn && <p>Picket&rsquo;s own version, {escapeControl(builtIn)}, runs instead.</p>}
      {waiting && saysMore(waiting, plugin) && <p>{whyWaiting(waiting, plugin)}</p>}
      {waiting && providers.length > 0 && <p>Its providers wait, and {kind === "lookup" ? "new names aren’t looked up" : "their feeds keep their last version"}.</p>}
    </Note>
  );
}

/** Which of the two runs, for a plugin with the name of a built-in module. */
function BuiltInNote({ plugin }: Readonly<{ plugin: PluginView }>) {
  if (!plugin.built_in || plugin.off) return null;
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
  power,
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
  power: PluginSwitch;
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
              {plugin.off && <OffNote plugin={plugin} />}
              {waiting && !plugin.off && (
                <Note severity="warning" title="This plugin can't run">
                  <p>{whyWaiting(waiting, { ...plugin, own: true })}</p>
                  {providers.length > 0 && <p>Its providers wait, and {lookup ? "new names aren’t looked up" : "their feeds keep their last version"}.</p>}
                </Note>
              )}
              <QuickActions>
                <ReplacePlugin name={name}>{renderUpload}</ReplacePlugin>
                {!plugin.removed && <PowerSwitch plugin={plugin} name={name} lookBack={lookBack} power={power} />}
                {plugin.off && waiting && plugin.built_in && <RunBuiltIn plugin={plugin} lookBack={lookBack} off={power.off} />}
                <a className="action secondary" {...go.link("diagnostics", "core", undefined, undefined, undefined, { component: pluginComponent(module) })}>
                  <ScrollText /> Plugin logs
                </a>
              </QuickActions>
              <Section title={providers.length > 0 ? `Providers that use it · ${fmt(providers.length)}` : "Providers that use it"}>
                {providers.length === 0 && <p>No provider uses this plugin.</p>}
                <RelatedList noun="providers">
                  {providers.map((p) => (
                    <LinkRow key={p.id} go={go} page={lookup ? "lookups" : "providers"} id={p.id} label={escapeControl(p.name)} disabled={!p.enabled} />
                  ))}
                </RelatedList>
              </Section>
              {process && <ProcessSection process={process} waiting={Boolean(waiting)} />}
            </>
          ),
        },
        // Core runs the built-in version itself then.
        ...(plugin.set_aside || (plugin.off && plugin.built_in && !waiting) ? [] : [{ label: "Performance" as const, content: performance }]),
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
                <GoBackToBuiltIn module={module} runs={plugin.off && !waiting} lookBack={lookBack} remove={(secretsTo) => remove([], secretsTo)} />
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
