// What both consoles show of plugins: the upload in its steps, a plugin's panel, and how to allow uploads.
import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { Puzzle, RefreshCw, Trash2, Undo2 } from "lucide-react";
import type { PluginGoBack, PluginSummary, PluginView } from "../src/api/types";
import { formatBytes } from "../src/lib/format";
import { nameAsLabel } from "../src/lib/plugin-config";
import { ALLOW_UPLOADS_CONTAINER, ALLOW_UPLOADS_SERVICE, settingText, tooLargeText, whyWaiting } from "../src/lib/plugins";
import { escapeControl } from "../src/lib/text";
import { CreatePanel } from "../src/live/create-panel";
import { Field } from "../src/live/field";
import { CommandBlock, InstallationSelector } from "../src/live/offline-command";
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
  UnavailableAction,
} from "./primitives";
import type { Go, SelectTab } from "./routes";
import { RelatedList } from "./table";
import { relativeTime, timestamp } from "./time";

/** The steps of an upload, as Core takes them. A refusal is an error that says why. */
export interface PluginUploads {
  begin: (password: string, size: number) => Promise<{ id: string }>;
  send: (id: string, file: File, signal: AbortSignal, onProgress: (sent: number, total: number) => void) => Promise<PluginSummary>;
  install: (id: string) => Promise<unknown>;
  /** Drops what was uploaded. */
  drop: (id: string) => void;
  /** Whether the refusal is about the password. */
  wrongPassword: (error: unknown) => boolean;
  describe: (error: unknown) => string;
}

const OFF = "Uploads are switched off. The page Plugins says how to switch them on.";

export function PluginState({ plugin }: Readonly<{ plugin: Pick<PluginView, "waiting" | "set_aside"> }>) {
  if (plugin.set_aside) return <State tone="amber">Built-in version runs</State>;
  return plugin.waiting ? <State tone="amber">Waiting</State> : <State tone="green">Running</State>;
}

/** For a provider that fails: how to go on without the plugin. */
export function PluginInPlace({ module }: Readonly<{ module: string }>) {
  return (
    <p>
      The plugin {escapeControl(module)} runs in the place of Picket&rsquo;s own version. If it is at fault, open it and go back to the
      built-in version. Until then the feeds keep their last version.
    </p>
  );
}

/** Says how to switch uploads on, which can't be done in the console. */
export function UploadsOff() {
  const [container, setContainer] = useState(false);
  return (
    <Note title="Uploads are switched off">
      <p>Plugins that are installed keep running. To upload one, switch uploads on where Picket is started:</p>
      <InstallationSelector container={container} onSelectContainer={setContainer} />
      {container ? (
        <>
          <p>Add this option to the <code>docker run</code> command. Then create the container again with it.</p>
          <CommandBlock label="Copy the Docker option" value={ALLOW_UPLOADS_CONTAINER} />
        </>
      ) : (
        <>
          <p>Run this on the machine that Picket runs on. It adds the setting to the service and restarts it.</p>
          <CommandBlock label="Copy the Systemd commands" value={ALLOW_UPLOADS_SERVICE} />
        </>
      )}
    </Note>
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

const provided = <T extends { id: string }>(all: readonly T[], id: string) => all.find((p) => p.id === id);

/** Secrets that another host than before would get. */
function SecretsMove({ moved }: Readonly<{ moved: readonly Moved[] }>) {
  const sending = moved.filter((p) => p.secrets.length > 0);
  if (sending.length === 0) return null;
  return (
    <Note severity="warning" title="Secrets would go to another host">
      {sending.map(({ id, name, from, to, secrets }) => (
        <p key={id}>
          {escapeControl(name)} would read from <strong>{host(to)}</strong> instead of {host(from)}. That host would get
          the {secrets.length === 1 ? "secret" : "secrets"} {inWords(secrets.map(escapeControl))}.
        </p>
      ))}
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
  return (
    <ul className="plugin-effects">
      {effects.toSorted((a, b) => rank(a) - rank(b)).map(({ id, name, change, move, keeps }) => (
        <li key={id}>
          <strong>{escapeControl(name)}</strong>
          {move && (
            <p>
              Reads from {host(move.to)} instead of {host(move.from)}.
            </p>
          )}
          {change && <NewSettings settings={change.settings} effect={kind ?? "back"} />}
          {keeps && <p>Keeps its settings. The plugin refuses its new defaults for it: {escapeControl(keeps.reason)}</p>}
          {!change && !move && !keeps && <p>Stays as it is.</p>}
        </li>
      ))}
    </ul>
  );
}

function SummaryView({ summary, replacing }: Readonly<{ summary: PluginSummary; replacing: string | undefined }>) {
  const other = replacing !== undefined && replacing !== summary.module;
  return (
    <>
      {other && (
        <Note severity="warning" title="This is another plugin">
          <p>
            It doesn&rsquo;t replace {escapeControl(replacing)}, which stays as it is.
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
          { label: "Plugin", value: escapeControl(summary.module) },
          { label: "Version", value: escapeControl(summary.version) },
          { label: "Replaces", value: versionChange(summary) },
          { label: "File", value: `${escapeControl(summary.file_name)} · ${formatBytes(summary.size)}` },
        ]}
      />
    </>
  );
}

function ChooseFile({
  file,
  password,
  user,
  passwordError,
  passwordInput,
  onFile,
  onPassword,
}: Readonly<{
  file: File | undefined;
  password: string;
  user: string;
  passwordError: string;
  passwordInput: RefObject<HTMLInputElement | null>;
  onFile: (file: File | undefined) => void;
  onPassword: (password: string) => void;
}>) {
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
      <PasswordField user={user} value={password} error={passwordError} input={passwordInput} onChange={onPassword} />
    </>
  );
}

function PasswordField({
  user,
  value,
  error,
  input,
  onChange,
}: Readonly<{ user: string; value: string; error?: string; input?: RefObject<HTMLInputElement | null>; onChange: (next: string) => void }>) {
  return (
    <>
      <input type="text" name="username" autoComplete="username" value={user} readOnly className="sr" tabIndex={-1} aria-hidden="true" />
      <Field label="Your password" error={error}>
        <input ref={input} type="password" autoComplete="current-password" value={value} onChange={(e) => onChange(e.target.value)} />
      </Field>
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

/** Uploads a plugin: the file and the password, then what it is and changes, then the installation. */
export function PluginUploadForm({
  uploads,
  user,
  maxSize,
  replacing,
  onInstalled,
  close,
}: Readonly<{
  uploads: PluginUploads;
  user: string;
  maxSize: number;
  /** The plugin that this was opened from. The file decides which one is replaced. */
  replacing?: string;
  onInstalled: (summary: PluginSummary) => void;
  close: () => void;
}>) {
  const [file, setFile] = useState<File>();
  const [password, setPassword] = useState("");
  const [step, setStep] = useState<Step>({ at: "choose" });
  const [error, setError] = useState({ title: "Not uploaded", text: "" });
  const [passwordError, setPasswordError] = useState("");
  const passwordInput = useRef<HTMLInputElement>(null);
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

  // Each step takes the place of the one before, with its controls, so the focus goes to the new one: to its
  // password, if that was refused.
  const at = step.at === "installing" ? "confirm" : step.at;
  const shown = useRef(at);
  useEffect(() => {
    if (shown.current === at) return;
    shown.current = at;
    (passwordError ? passwordInput : heading).current?.focus();
  }, [at, passwordError]);

  const clearError = () => setError({ title: "Not uploaded", text: "" });

  function refused(e: unknown, title = "Not uploaded") {
    running.current = null;
    setStep({ at: "choose" });
    if (uploads.wrongPassword(e)) {
      setPassword("");
      setPasswordError(uploads.describe(e));
    } else {
      setError({ title, text: uploads.describe(e) });
    }
  }

  async function upload(chosen: File) {
    const run: { stop: AbortController; id?: string } = { stop: new AbortController() };
    running.current = run;
    const current = () => running.current === run;
    setStep({ at: "sending", sent: 0, total: chosen.size });
    try {
      const { id } = await uploads.begin(password, chosen.size);
      if (!current()) {
        uploads.drop(id);
        return;
      }
      run.id = id;
      const summary = await uploads.send(id, chosen, run.stop.signal, (sent, total) => {
        if (current()) setStep({ at: "sending", sent, total });
      });
      if (!current()) return;
      setPassword("");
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
    setPasswordError("");
    if (step.at === "nothing") close();
    else if (step.at === "confirm") void install(step.id, step.summary);
    else if (step.at === "choose") {
      if (!file) throw new Error("Choose the plugin’s file.");
      if (file.size > maxSize) throw new Error(tooLargeText(maxSize));
      if (!password) throw new Error("Enter your password.");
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
      unsaved={step.at === "sending" || step.at === "confirm" || (step.at === "choose" && (file !== undefined || password !== ""))}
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
              password={password}
              user={user}
              passwordError={passwordError}
              passwordInput={passwordInput}
              onFile={(next) => {
                setFile(next);
                clearError();
              }}
              onPassword={(next) => {
                setPassword(next);
                setPasswordError("");
              }}
            />
          )}
          {step.at === "sending" && <SendingProgress sent={step.sent} total={step.total} />}
          {step.at === "nothing" && (
            <p>
              This very file is installed and runs: {escapeControl(step.summary.module)} {escapeControl(step.summary.version)}. There is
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
function ReplacePlugin({ module, children }: Readonly<{ module: string; children: (close: () => void) => ReactNode }>) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="action secondary" onClick={() => setOpen(true)}>
        <RefreshCw /> Replace
      </button>
      <CreatePanel open={open} title={`Replace ${escapeControl(module)}`} onClose={() => setOpen(false)}>
        {children}
      </CreatePanel>
    </>
  );
}

type Named = PluginView["providers"][number];

function RemovePlugin({
  module,
  kind,
  providers,
  user,
  remove,
}: Readonly<{ module: string; kind: PluginView["kind"]; providers: readonly Named[]; user: string; remove: (password: string, providers: string[]) => Promise<void> }>) {
  const [password, setPassword] = useState("");
  return (
    <div className="delete-row">
      <Action
        danger
        deletesRecord
        icon={<Trash2 />}
        label="Remove plugin"
        title={`Remove ${escapeControl(module)}?`}
        submit="Remove"
        submitDisabled={!password}
        onOpenChange={() => setPassword("")}
        apply={() => remove(password, providers.map((p) => p.id))}
      >
        {providers.length > 0 ? (
          <p>
            {providers.length === 1 ? "This provider" : "These providers"} will wait until the plugin is uploaded again:{" "}
            <strong>{inWords(providers.map((p) => escapeControl(p.name)))}</strong>. The settings stay, and{" "}
            {kind === "lookup" ? "new names aren’t looked up until then" : "the feeds keep their last version"}.
          </p>
        ) : (
          <p>No provider uses this plugin.</p>
        )}
        <PasswordField user={user} value={password} onChange={setPassword} />
      </Action>
    </div>
  );
}

/** Back to the module that Picket has itself. It says what that changes, and whether it can. */
function GoBackToBuiltIn({
  module,
  user,
  lookBack,
  remove,
}: Readonly<{ module: string; user: string; lookBack: () => Promise<PluginGoBack>; remove: (password: string, secretsTo: Record<string, string>) => Promise<void> }>) {
  const [password, setPassword] = useState("");
  const [effect, setEffect] = useState<PluginGoBack | Error>();
  const asked = useRef(0);
  const look = effect instanceof Error ? undefined : effect;
  const refused = look?.refused[0];

  function opened(open: boolean) {
    setPassword("");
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
        submitDisabled={!password || !look || refused !== undefined}
        onOpenChange={opened}
        // Those of which the note below tells.
        apply={() => remove(password, Object.fromEntries((look?.moved ?? []).filter((p) => p.secrets.length > 0).map((p) => [p.id, p.to])))}
      >
        <p>
          Picket&rsquo;s own {escapeControl(module)}{look && <>, version {escapeControl(look.version)},</>} takes the place of this plugin. The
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
        <PasswordField user={user} value={password} onChange={setPassword} />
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
  uploadsAllowed,
  user,
  log,
  tab,
  setTab,
  go,
  renderUpload,
  remove,
  lookBack,
}: Readonly<{
  plugin: PluginView;
  uploadsAllowed: boolean;
  user: string;
  log: ReactNode;
  tab: string;
  setTab: SelectTab;
  go: Go;
  /** The form of an upload that replaces this plugin. */
  renderUpload: (close: () => void) => ReactNode;
  remove: (password: string, providers: string[], secretsTo?: Record<string, string>) => Promise<void>;
  /** What going back to the built-in module does, for a plugin with the name of one. */
  lookBack: () => Promise<PluginGoBack>;
}>) {
  const { module, version, waiting, providers, last_error: failed, kind, process } = plugin;
  const lookup = kind === "lookup";
  const name = escapeControl(module);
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
                  <p>{whyWaiting(waiting, module)}</p>
                  {providers.length > 0 && <p>Its providers wait, and {lookup ? "new names aren’t looked up" : "their feeds keep their last version"}.</p>}
                </Note>
              )}
              <QuickActions>
                {uploadsAllowed ? (
                  <ReplacePlugin module={module}>{renderUpload}</ReplacePlugin>
                ) : (
                  <UnavailableAction reason={OFF}>
                    <RefreshCw /> Replace
                  </UnavailableAction>
                )}
              </QuickActions>
              <Section title="Providers that use it">
                {providers.length === 0 && <p>No provider uses this plugin.</p>}
                <RelatedList noun="providers">
                  {providers.map((p) => (
                    <LinkRow key={p.id} go={go} page={lookup ? "lookups" : "providers"} id={p.id} label={escapeControl(p.name)} />
                  ))}
                </RelatedList>
              </Section>
              {process && <ProcessSection process={process} waiting={Boolean(waiting)} />}
              <Section title="Last error">
                {failed ? (
                  <>
                    <p>{escapeControl(failed.message)}</p>
                    <p className="under">{relativeTime(failed.at)}</p>
                  </>
                ) : (
                  <p>None since Picket started.</p>
                )}
              </Section>
              <Section title="Log">{log}</Section>
            </>
          ),
        },
        {
          label: "Settings",
          content: (
            <>
              <Section title="Installed file">
                <FactList
                  rows={[
                    { label: "File", value: escapeControl(plugin.file_name) },
                    { label: "Size", value: formatBytes(plugin.size) },
                    { label: "Uploaded", value: timestamp(plugin.uploaded_at) },
                  ]}
                />
              </Section>
              {plugin.built_in ? (
                <GoBackToBuiltIn module={module} user={user} lookBack={lookBack} remove={(password, secretsTo) => remove(password, [], secretsTo)} />
              ) : (
                !plugin.removed && <RemovePlugin module={module} kind={kind} providers={providers} user={user} remove={remove} />
              )}
            </>
          ),
        },
      ]}
    />
  );
}

/** What scrolls has to be in a keyboard's reach. Not every browser sees to that. */
const SCROLLS = { tabIndex: 0 };

/** The last lines that a plugin wrote, the newest at the end. */
export function PluginLogLines({ module, lines }: Readonly<{ module: string; lines: readonly string[] }>) {
  if (lines.length === 0) return <p>It wrote nothing since Picket started.</p>;
  return (
    <pre className="plugin-log" {...SCROLLS} role="log" aria-label={`Log of ${escapeControl(module)}`}>
      {lines.map(escapeControl).join("\n")}
    </pre>
  );
}
