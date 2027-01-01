import { useState } from "react";
import { useEntities } from "@/api/queries/entities";
import { useFeedPresets, useInstallFeedPreset } from "@/api/queries/lists";
import type { Installed, Pending } from "@/api/schema";
import type {
  BundleDef,
  FeedProviderDef,
  PresetView,
  ProxyDef,
  SecretView,
  SqsQueueDef,
  TrustStoreDef,
} from "@/api/types";
import { disabledLabel } from "@/features/feeds/state";
import { secretRefs } from "@/lib/secret-refs";
import { escapeControl } from "@/lib/text";
import { Choice, DisabledMark, FactList, Note } from "../../console/primitives";
import { type Go } from "../../console/routes";
import { nameIn, presetTitleIn } from "./entity-name";
import { Field } from "./field";
import { ReadErrorNote } from "./read-note";
import { secretPresence } from "./references";
import { mapWriteError } from "./write-feedback";

export interface PresetInstallOutcome {
  preset: PresetView;
  installed: Installed;
}

function pendingSummary(pending: Pending, bundles?: readonly BundleDef[]): { severity: "warning" | undefined; title: string; body: string } {
  const bundle = escapeControl(nameIn(bundles, pending.bundle));
  if (pending.state === "source_changed") {
    return {
      severity: "warning",
      title: "Automatic bundle attachment skipped (source changed)",
      body: `The provider source differs from the preset, so pending files will not be added to bundle ${bundle} automatically.`,
    };
  }
  if (pending.state === "bundle_missing") {
    return {
      severity: "warning",
      title: "Target bundle not found",
      body: `Bundle ${bundle} does not exist, so preset feeds could not be added to it.`,
    };
  }
  if (pending.state === "refused") {
    return {
      severity: "warning",
      title: "Bundle refused preset feeds",
      body: `Bundle ${bundle} refused the preset feeds.`,
    };
  }
  return {
    severity: undefined,
    title: "Waiting for provider check",
    body: `Core will create the preset feeds and add them to bundle ${bundle} once the provider lists these files.`,
  };
}

function PendingAttachmentDetails({ pending }: Readonly<{ pending: Pending }>) {
  const info = pendingSummary(pending, useEntities("bundles").data);
  return (
    <>
      <p>{info.body}</p>
      {pending.detail && <p>{escapeControl(pending.detail)}</p>}
      {pending.files.length > 0 && (
        <p className="under">Pending files: {pending.files.map(escapeControl).join(", ")}</p>
      )}
    </>
  );
}

function PendingAttachmentNote({ pending }: Readonly<{ pending: Pending }>) {
  const info = pendingSummary(pending);
  return (
    <Note severity={info.severity} title={info.title}>
      <PendingAttachmentDetails pending={pending} />
    </Note>
  );
}

function presetWasRestored(installed: Installed): boolean {
  return !installed.created && (installed.file_restored || installed.bundle_added);
}

export function presetInstallToastMessage(outcome: PresetInstallOutcome): string {
  const title = outcome.preset.title;
  if (outcome.installed.created) return `Installed preset ${title}`;
  if (presetWasRestored(outcome.installed)) return `Restored preset ${title}`;
  return `Preset ${title} is already up to date`;
}

function outcomeTitle(preset: PresetView, installed: Installed): { severity: "warning" | undefined; title: string } {
  const title = escapeControl(preset.title);
  if (installed.pending) {
    if (installed.pending.state === "waiting") {
      return { severity: undefined, title: `${title} installed — waiting for files` };
    }
    return { severity: "warning", title: `${title} installed with pending attachment issue` };
  }
  if (presetWasRestored(installed)) {
    return { severity: undefined, title: `Restored preset ${title}` };
  }
  if (!installed.created) {
    return { severity: undefined, title: `Preset ${title} is up to date` };
  }
  return { severity: undefined, title: `Installed preset ${title}` };
}

export function PresetInstallOutcomeBanner({
  outcome,
  go,
  onDismiss,
}: Readonly<{
  outcome: PresetInstallOutcome;
  go: Go;
  onDismiss: () => void;
}>) {
  const { preset, installed } = outcome;
  const header = outcomeTitle(preset, installed);
  const isManual = !installed.provider;
  const providers = useEntities("feed-providers").data;
  const feeds = useEntities("feeds").data;
  const provider = providers?.find((p) => p.id === installed.provider);
  const links = installed.feeds.map((id) => ({ id, disabled: disabledLabel(feeds?.find((f) => f.id === id), providers) }));
  const ready = links.some((f) => f.disabled) ? "Manual preset feed is disabled. Its file is read once it is enabled." : "Manual preset feed is ready.";

  return (
    <div className="log-gap">
      <Note
        severity={header.severity}
        title={header.title}
        action={
          <button type="button" className="text-link" onClick={onDismiss}>
            Dismiss
          </button>
        }
      >
        {installed.pending ? (
          <PendingAttachmentDetails pending={installed.pending} />
        ) : (
          <p>
            {isManual
              ? ready
              : "Preset provider and feed selections are up to date."}
          </p>
        )}
        <div className="live-banner-actions">
          {installed.provider && (
            <a className="text-link" {...go.link("providers", installed.provider)}>
              Open provider {escapeControl(nameIn(providers, installed.provider))}
              {provider?.enabled === false && <DisabledMark />}
            </a>
          )}
          {links.map(({ id, disabled }) => (
            <a key={id} className="text-link" {...go.link("feeds", id)}>
              Open feed {escapeControl(nameIn(feeds, id))}
              {disabled && <DisabledMark>{disabled}</DisabledMark>}
            </a>
          ))}
        </div>
      </Note>
    </div>
  );
}

/** The "Preset" field of a new feed provider or manual feed. Its settings can be changed once it is there. */
export function useFeedPreset(creates: "provider" | "feed", onInstalled: (outcome: PresetInstallOutcome) => void) {
  const presetsQuery = useFeedPresets();
  const bundles = useEntities("bundles").data;
  const installPreset = useInstallFeedPreset();
  const [chosenId, setChosenId] = useState("");
  const presets = (presetsQuery.data ?? []).filter((p) => Boolean(p.provider) === (creates === "provider"));
  const chosen = presets.find((p) => p.id === chosenId);

  async function install(preset: PresetView) {
    try {
      onInstalled({ preset, installed: await installPreset.mutateAsync(preset.id) });
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const field = (
    <>
      <Field
        label="Preset"
        help="A preset fills in the settings and keeps them up to date with Picket. You can change any of them afterwards, which overrides the preset."
      >
        <Choice
          label="Preset"
          value={chosenId}
          options={[
            { value: "", label: "Custom (no preset)" },
            ...presets.map((p) => ({
              value: p.id,
              label: escapeControl(p.title) + (p.installed ? " (installed)" : ""),
            })),
          ]}
          onChange={setChosenId}
        />
      </Field>
      {presetsQuery.error && (
        <ReadErrorNote title="Could not load presets" error={presetsQuery.error} inCard onRetry={() => void presetsQuery.refetch()} />
      )}
      {chosen && (
        <>
          <p>{escapeControl(chosen.description)}</p>
          {chosen.bundle && <FactList rows={[{ label: "Adds feeds to", value: escapeControl(nameIn(bundles, chosen.bundle)) }]} />}
          {chosen.installed && (
            <p>Restore puts back deleted feeds and file selections. It leaves your other settings as they are.</p>
          )}
          {chosen.pending && <PendingAttachmentNote pending={chosen.pending} />}
        </>
      )}
    </>
  );
  return { field, chosen, restores: Boolean(chosen?.installed), install, clear: () => setChosenId("") };
}

interface DetachDependencyContext {
  presetProblem: string | null | undefined;
  secrets: readonly SecretView[];
  secretsConfirmed: boolean;
  proxies: readonly ProxyDef[];
  proxiesConfirmed: boolean;
  stores: readonly TrustStoreDef[];
  storesConfirmed: boolean;
  queues: readonly SqsQueueDef[];
  queuesConfirmed: boolean;
}

function missingSecretIssues(provider: FeedProviderDef, deps: DetachDependencyContext): string[] {
  if (!deps.secretsConfirmed) return [];
  return [...secretRefs(provider.config)].flatMap((ref) => {
    const presence = secretPresence(deps.secrets, ref);
    if (presence === "missing") return [`Secret "${escapeControl(ref)}" is missing or was moved.`];
    if (presence === "source_unavailable") {
      return [`Secret "${escapeControl(ref)}" could not be checked: its source is unavailable.`];
    }
    return [];
  });
}

function unresolvedProxyIssue(proxyId: string | null | undefined, deps: DetachDependencyContext): string | null {
  if (!proxyId) return null;
  const found = deps.proxies.find((p) => p.id === proxyId);
  if (found?.reachable_from?.core === false) {
    return `Proxy "${escapeControl(found.name || found.id)}" is gateway-only (Core must be able to reach it).`;
  }
  if (!found && deps.proxiesConfirmed) {
    return `Proxy "${escapeControl(proxyId)}" no longer exists.`;
  }
  return null;
}

function collectUnresolvedDependencies(
  provider: FeedProviderDef,
  deps: DetachDependencyContext,
): string[] {
  const issues: string[] = [];
  if (deps.presetProblem) issues.push(`Preset issue: ${escapeControl(deps.presetProblem)}`);
  issues.push(...missingSecretIssues(provider, deps));
  const proxyMsg = unresolvedProxyIssue(provider.proxy, deps);
  if (proxyMsg) issues.push(proxyMsg);
  if (provider.trust_store && deps.storesConfirmed && !deps.stores.some((t) => t.id === provider.trust_store)) {
    issues.push(`Trust store "${escapeControl(provider.trust_store)}" no longer exists.`);
  }
  const sqsQueue = provider.trigger?.kind === "sqs" ? provider.trigger.queue : undefined;
  if (sqsQueue && deps.queuesConfirmed && !deps.queues.some((q) => q.id === sqsQueue)) {
    issues.push(`SQS queue "${escapeControl(sqsQueue)}" no longer exists.`);
  }
  return issues;
}

export function presetIdOf(preset: unknown): string | undefined {
  if (preset && typeof preset === "object" && "id" in preset && typeof preset.id === "string" && preset.id) {
    return preset.id;
  }
  return undefined;
}

export function ProviderPresetSection({
  provider,
  detached,
  deps,
  onDetach,
  onKeepPreset,
}: Readonly<{
  provider: FeedProviderDef;
  detached: boolean;
  deps: DetachDependencyContext;
  onDetach: () => void;
  onKeepPreset: () => void;
}>) {
  const presetId = presetIdOf(provider.preset);
  const presets = useFeedPresets(presetId !== undefined).data;
  const presetTitle = presetId && escapeControl(presetTitleIn(presets, presetId));
  const unresolved = detached ? collectUnresolvedDependencies(provider, deps) : [];

  return (
    <>
      {deps.presetProblem && (
        <Note severity="warning" title="Preset problem">
          <p>{escapeControl(deps.presetProblem)}</p>
        </Note>
      )}
      {presetId && !detached && (
        <Note
          title={`Using preset ${presetTitle}`}
          action={
            <button type="button" className="text-link" onClick={onDetach}>
              Detach from preset
            </button>
          }
        >
          <p>
            Inherited fields follow this preset until overridden. Detach to keep a standalone provider with all
            effective settings, overrides, and credential references.
          </p>
        </Note>
      )}
      {presetId && detached && (
        <>
          <Note
            title={`Detaching from preset ${presetTitle}`}
            action={
              <button type="button" className="text-link" onClick={onKeepPreset}>
                Keep preset
              </button>
            }
          >
            <p>
              Applying changes removes the preset link and saves a standalone copy of all effective settings,
              overrides, and credential references. Cancel to leave the saved provider attached.
            </p>
          </Note>
          {unresolved.length > 0 && (
            <Note severity="warning" title="Unresolved dependencies">
              <p>Review these unresolved dependencies before or after detaching:</p>
              <ul>
                {unresolved.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </Note>
          )}
        </>
      )}
    </>
  );
}
