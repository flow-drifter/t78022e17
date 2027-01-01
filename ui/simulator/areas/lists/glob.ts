/**
 * Whether a pattern of a provider's `files` or `exclude` matches a path, as Core matches it
 * (crates/picket-provider-sdk/src/download/glob.rs): `*` within a folder, `**` across any number of them, and `\*` for
 * a star in a name.
 */
export function glob(pattern: string, path: string): boolean {
  if (!pattern.includes("*")) return pattern === path;
  const parts = [...pattern.matchAll(/\\([*\\])|\*\*\/|\*\*|\*|[^*\\]+|\\/g)].map(([part, literal]) => {
    if (literal !== undefined) return `\\${literal}`;
    if (part === "**/") return "(?:[^/]+/)*";
    if (part === "**") return ".*";
    return part === "*" ? "[^/]*" : part.replace(/[.+?^${}()|[\]\\]/g, String.raw`\$&`);
  });
  return new RegExp(`^${parts.join("")}$`).test(path);
}

/** A path as a pattern that matches nothing else. */
export const literal = (path: string) => (path.includes("*") ? path.replace(/[\\*]/g, String.raw`\$&`) : path);
