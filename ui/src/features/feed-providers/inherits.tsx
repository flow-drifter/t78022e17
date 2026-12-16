// Where a feed provider's settings come from (#70, decision record 0220 "Feed providers"): the
// chain of layers (Picket's defaults → Preset: OISD big → this provider), what is set here, why a
// preset it names is not applied, and Change preset… and Remove preset (which keeps, set here,
// what the preset gave, so the provider reads the same source), saved with the form. A
// preset's changes in a later release reach the provider on their own; its `files` were copied
// once, at its install, and stay the provider's own.
import * as React from "react";
import { PencilIcon, XIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Button } from "@/components/ui/button";
import type { ModuleInfo, ResolvedView } from "@/api/types";
import { humanize } from "@/lib/format";
import type { SchemaRoot } from "@/lib/schema";
import { keysOf, leafPaths, presetRefOf, presetTitle, sameJson, under } from "@/features/lists/inherit";
import { moduleSettingOf, overriddenIn } from "@/features/lists/settings";
import { ChangePresetDialog, InheritsPanel, RemovePresetDialog, presetOfView, presetText, type PresetField } from "@/features/lists/live";
import { presetLayerLink } from "@/features/presets/preset-link";
import { resolveProviderDraft, useModulePresets } from "./data";
import { PROVIDER_LABELS, valueWords, type ProviderForm } from "./settings";

/** A setting by its label: "The module's settings: url", "When it is checked". */
export function providerSettingLabel(path: string): string {
  if (path === "config" || !under(path, "config")) return PROVIDER_LABELS[path] ?? humanize(path);
  return `${PROVIDER_LABELS.config}: ${humanize(keysOf(path.slice("config.".length)).join(" ")).toLowerCase()}`;
}

/** The settings a preset gives a provider, for a preset change's preview: the module's settings and the trigger. */
function presetFields(module: ModuleInfo | undefined): PresetField[] {
  const schema = module?.config_schema as SchemaRoot | undefined;
  const keys = Object.keys((schema as { properties?: Record<string, unknown> } | undefined)?.properties ?? {});
  return [...keys.map((k) => ({ path: `config.${k}`, label: providerSettingLabel(`config.${k}`), say: valueWords })), { path: "trigger", label: PROVIDER_LABELS.trigger ?? "Trigger", say: valueWords }];
}

/**
 * The paths Remove preset sets here: those core says the preset gives, or, while the preset does
 * not build (`broken`: the view of the last definition core runs), every setting of that
 * definition not set here.
 */
export function keptOnRemove(source: ResolvedView, broken: ResolvedView | null, isSet: (path: string) => boolean): string[] {
  if (broken) {
    const effective = (broken.effective ?? {}) as { config?: unknown; trigger?: unknown };
    return [...leafPaths(effective.config ?? {}, "config"), ...(effective.trigger !== undefined ? ["trigger"] : [])].filter((p) => !isSet(p));
  }
  return Object.entries(source.provenance)
    .filter(([p, prov]) => prov.source === "preset" && !isSet(p))
    .map(([p]) => p);
}

/** What a draft's preset choice makes the provider inherit from, in words. */
export function presetNote(preset: unknown): string {
  return preset
    ? "Saving makes the provider inherit from this preset: its source and when it is checked follow the preset wherever nothing is overridden. Its files stay as they are."
    : "Without a preset, the source and schedule it gave are no longer inherited: where nothing is overridden, Picket's and the module's own defaults apply.";
}

export function ProviderInherits({ view, source, api, module }: Readonly<{ view: ResolvedView; /** What the draft inherits now (another preset's view while one is chosen). */ source: ResolvedView; api: ProviderForm; module: ModuleInfo | undefined }>) {
  const [open, setOpen] = React.useState<"change" | "remove" | null>(null);
  const stored = (view.stored ?? {}) as { id?: unknown };
  const id = typeof stored.id === "string" ? stored.id : "";
  const presets = useModulePresets(api.v.module);
  const title = presetTitle(view);
  const named = presetRefOf(view.stored)?.id ?? null;
  const draftPreset = presetRefOf(api.v);
  const changed = !sameJson(draftPreset, presetRefOf(view.stored));
  const current = presetOfView(source);
  const named_ = current ? presetText(current.title, current.id) : "The preset";
  const fields = presetFields(module);
  const isSet = (p: string) => api.inheritance?.isSet(p) ?? false;
  const intent = api.inheritance?.intent ?? {};
  // What Remove preset keeps, set here: each leaf core says comes from the preset, whatever the
  // module's schema lists (read or not yet); for a preset core cannot build, each setting of the
  // last definition core keeps running that is not set here.
  // The broken preset's fallback while it is still the one named; another chosen in the draft
  // gives its own values (the draft's view).
  const kept = keptOnRemove(source, view.preset_problem && !changed ? view : null, isSet);
  // Another preset chosen whose view core has not given yet: what it gives isn't known, so
  // nothing can be kept from it yet.
  const pending = changed && draftPreset !== null && source === view;
  return (
    <InheritsPanel view={source} own="This provider" what="provider" onInherit={(keys) => keys.forEach(api.reset)} items={overriddenIn(api, { settingOf: moduleSettingOf, label: providerSettingLabel, say: (_, v) => valueWords(v) })} preset={presetLayerLink("feed")}>
      {view.preset_problem && (
        <AttentionCallout
          className="w-full"
          item={{
            tone: "critical",
            title: `The preset ${title || named || ""} is not applied`,
            effect: `${view.preset_problem}. Core keeps running the provider with the last definition it applied.`,
            next: changed && draftPreset === null ? "Removed in the draft: save to run without a preset." : "Choose another preset with Change preset…, remove it, or set its source here.",
          }}
        />
      )}
      {presets.length > 0 && (
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("change")}>
          <PencilIcon /> {draftPreset ? "Change preset…" : "Inherit from a preset…"}
        </Button>
      )}
      {draftPreset && (
        <Button type="button" variant="outline" size="sm" disabled={pending} title={pending ? "Core has not said yet what the chosen preset gives" : undefined} onClick={() => setOpen("remove")}>
          <XIcon /> Remove preset
        </Button>
      )}
      {changed && (
        <p className="w-full text-small text-muted-foreground" data-slot="preset-note">
          {presetNote(draftPreset)}
        </p>
      )}
      {open === "change" && (
        <ChangePresetDialog
          heading={draftPreset ? "Change preset" : "Inherit from a preset"}
          description="The source and the schedule follow the preset you choose wherever nothing is overridden. The provider's files stay as they are. Nothing is saved until you save the provider."
          presets={presets}
          current={draftPreset}
          view={source}
          resolve={(preset) => resolveProviderDraft({ ...intent, module: api.v.module, preset })}
          queryKey={["feed-provider-resolve", "change", id, api.v.module]}
          fields={fields}
          isSet={isSet}
          onApply={(p) => {
            api.set("preset", { id: p.id });
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
      {open === "remove" && !pending && (
        <RemovePresetDialog
          title={named_}
          view={source}
          resolve={() => resolveProviderDraft({ ...intent, module: api.v.module, preset: null })}
          queryKey={["feed-provider-resolve", "remove", id, api.v.module]}
          fields={fields}
          isSet={(p) => isSet(p) || kept.some((k) => under(k, p) || under(p, k))}
          description={`${named_} stops being inherited from the save on. What it gives is kept, set here, so the provider goes on reading the same files on the same schedule; a later release's change to the preset no longer reaches it.`}
          onApply={() => {
            // Detached, it keeps the source and schedule it ran with: each value the preset gave
            // (or, for a preset core can no longer build, each one the provider ran with) is set
            // here first.
            for (const p of kept) api.inheritance?.pin(p);
            api.set("preset", null);
            setOpen(null);
          }}
          onClose={() => setOpen(null)}
        />
      )}
    </InheritsPanel>
  );
}
