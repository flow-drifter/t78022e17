// Ids derived from names, shown before saving and editable: core derives none for the UI and
// refuses an empty id (422).

/**
 * feeds.md §1's rule for new feed ids, used for every entity id core takes as a slug
 * (1–64 of a-z, 0-9, `-`, `_`): lowercased, characters outside a-z0-9 turned into `-`
 * (one for a run of them), no `-` at either end, at most 64 characters.
 */
export function slugFromName(name: string, max = 64): string {
  let out = "";
  for (const c of name.toLowerCase()) {
    const ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9");
    if (ok) out += c;
    else if (!out.endsWith("-")) out += "-";
  }
  return out.replace(/^-+/, "").slice(0, max).replace(/-+$/, "");
}

/** `slug` as the id of a new object. Core refuses `new`, as the page that adds one is at `/<list>/new`: it gets a number, as a taken id does. */
export const newObjectId = (slug: string) => (slug === "new" ? "new-2" : slug);

/** The id of a new object by its name. */
export const idFromName = (name: string) => newObjectId(slugFromName(name));

/**
 * A profile id: a DNS label (lowercase letters, digits, hyphens; at most 63; no hyphen at either
 * end) that never ends in `-all`, since that names the full browser list.
 */
export function profileIdFromName(name: string): string {
  let id = slugFromName(name, 63);
  while (id.endsWith("-all")) id = id.slice(0, -"-all".length).replace(/-+$/, "");
  return id === "none" ? "" : newObjectId(id);
}

/** core's check for slug ids (config/validate.rs `is_slug`). */
export function isSlug(id: string): boolean {
  return /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id);
}

/** core's check for a lowercase DNS label (`picket_api::edge_config::is_dns_label`). */
export function isDnsLabel(label: string): boolean {
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label);
}

/** core's check for profile ids (config/validate.rs `is_profile_id`). */
export function isProfileId(id: string): boolean {
  return isDnsLabel(id) && id !== "none" && !id.endsWith("-all");
}

/**
 * Generates a unique lowercase UUID v4 suitable for any Core slug entity ID (manual feeds,
 * feed providers, bundles). Falls back to `crypto.getRandomValues` when `randomUUID` is
 * unavailable (e.g. non-secure origins).
 */
export function generateEntityId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID().toLowerCase();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
