// "Preset: Quad9 (`quad9`)" wherever an object names a preset, linking to the preset's entry on the
// Presets page (every preset the release ships, by kind: features/presets/presets-page.tsx).
import { Link } from "@tanstack/react-router";
import type { ResolvedLayer } from "@/api/types";
import { presetRefOf } from "@/features/lists/inherit";
import { PresetName } from "@/features/lists/live";
import { cn } from "@/lib/utils";

/** The kinds of presets, each a tab of the Presets page. */
export type PresetKind = "group" | "upstream" | "lookup" | "feed";

/** The Presets page's tab for a kind of preset. */
export const PRESET_TAB = { group: "groups", upstream: "upstreams", lookup: "lookup", feed: "feeds" } as const satisfies Record<PresetKind, string>;
export type PresetsTab = (typeof PRESET_TAB)[PresetKind];

/** The anchor of a preset on the Presets page (a lookup module's presets are per module). */
export const presetAnchor = (kind: PresetKind, id: string, module?: string) => (module ? `${kind}-${module}-${id}` : `${kind}-${id}`);

/** A preset by title and id, linking to its entry on the Presets page; `badge` draws it as a chip. */
export function PresetLink({ kind, title, id, module, badge, className }: { kind: PresetKind; title: string; id: string; module?: string; badge?: boolean; className?: string }) {
  return (
    <Link
      to="/presets"
      search={{ tab: PRESET_TAB[kind] }}
      hash={presetAnchor(kind, id, module)}
      className={cn(badge ? "inline-flex items-center rounded-md border px-1.5 py-0.5 text-caption hover:bg-accent" : "underline-offset-2 hover:underline", className)}
      data-slot="preset-link"
    >
      <PresetName title={title} id={id} />
    </Link>
  );
}

/** The badge of the preset an object names, by its title from core's list (its id while that is read); nothing without one. */
export function PresetOf({ kind, def, presets, module }: { kind: PresetKind; def: { preset?: unknown }; presets: { id: string; title: string }[] | undefined; module?: string }) {
  const ref = presetRefOf(def);
  if (!ref) return null;
  return <PresetLink kind={kind} module={module} id={ref.id} title={presets?.find((p) => p.id === ref.id)?.title ?? ref.id} badge />;
}

/** A preset layer of an inherits chain as a link to the preset, for `InheritsPanel`'s `preset`. */
export function presetLayerLink(kind: PresetKind, module?: string) {
  return (l: ResolvedLayer) => <PresetLink kind={kind} module={module} title={l.title || l.id || ""} id={l.id ?? ""} />;
}
