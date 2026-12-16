// The preset picker's place in a collection page's address: `?presets=all` opens it, and
// `?presets=lookup-dns-quad9` opens it on one preset, so a preset badge, Back and a shared link
// all land there. Pure: the routes read it.
import { searchText } from "@/lib/time-range";

/** The kinds of presets. A lookup preset belongs to a module. */
export type PresetKind = "group" | "upstream" | "lookup" | "feed";

export interface PresetsSearch {
  presets?: string;
}

/** A preset's name in the address, and its entry's id in the picker (a lookup module's presets are per module). */
export const presetAnchor = (kind: PresetKind, id: string, module?: string) => (module ? `${kind}-${module}-${id}` : `${kind}-${id}`);

export function parsePresetsSearch(s: Record<string, unknown>): PresetsSearch {
  const v = searchText(s.presets, 160);
  return { presets: v !== undefined && (v === "all" || /^(group|upstream|lookup|feed)-[\w-]+$/.test(v)) ? v : undefined };
}

/** What a create page starts from: `?preset=quad9`, with `?module=dns` for a lookup provider. */
export interface NewFromPresetSearch {
  preset?: string;
  module?: string;
}

export function parseNewFromPresetSearch(s: Record<string, unknown>): NewFromPresetSearch {
  return { preset: searchText(s.preset, 64), module: searchText(s.module, 64) };
}
