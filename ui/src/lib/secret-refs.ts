// How Picket's settings refer to a stored secret (#122), kept in this one place: a field that
// takes a secret stores a reference to it, and the UI shows the secret's name, never the syntax.

/** Core's rule for a secret's name. */
export const SECRET_NAME = /^[a-z0-9_-]{1,64}$/;

/** What a field stores to use the secret `name` (module settings and proxies alike). */
export const secretReference = (name: string) => `\${secret:${name}}`;

/** The secret a stored value refers to when the value is exactly one reference; null for anything else. */
export function secretNameOf(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const m = /^\$\{secret:([a-z0-9_-]{1,64})\}$/.exec(value.trim());
  return m?.[1] ?? null;
}

/** A credential header's value: an optional scheme word (`Bearer`), then exactly one reference; null for anything else. */
export function schemedSecretOf(value: unknown): { scheme: string; name: string } | null {
  if (typeof value !== "string") return null;
  const text = value.trim();
  const space = text.indexOf(" ");
  const scheme = space < 0 ? "" : text.slice(0, space);
  const name = secretNameOf(space < 0 ? text : text.slice(space + 1));
  if (name === null || (scheme !== "" && !/^[A-Za-z][A-Za-z0-9._-]{0,31}$/.test(scheme))) return null;
  return { scheme, name };
}

/** What a credential header stores: its scheme word, if any, then the reference. */
export const schemedReference = (scheme: string, name: string) => (scheme.trim() ? `${scheme.trim()} ${secretReference(name)}` : secretReference(name));

/** The secret names a value refers to, anywhere inside it (config/model.rs `collect_secret_refs`). */
export function secretRefs(value: unknown, out = new Set<string>()): Set<string> {
  if (typeof value === "string") {
    for (const m of value.matchAll(/\$\{secret:([^}]*)\}/g)) if (m[1] !== undefined) out.add(m[1]);
  } else if (Array.isArray(value)) {
    for (const v of value) secretRefs(v, out);
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value)) secretRefs(v, out);
  }
  return out;
}

/** Header names a feed download may send in clear (picket_download::LITERAL_HEADERS); a feed provider's other headers take only a stored secret. */
export const LITERAL_HEADERS = ["accept", "accept-language", "cache-control", "content-type", "pragma", "user-agent"] as const;
