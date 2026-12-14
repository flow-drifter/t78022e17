// How Picket's settings refer to a stored secret (#122), kept in this one place: a field that
// takes a secret stores a reference to it, and the UI shows the secret's name, never the syntax.
import type { ProxyDef, SqsQueueDef } from "@/api/types";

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

/** Headers whose value is an authentication scheme then a credential (`Bearer …`, `Basic …`). */
export const SCHEME_HEADERS = ["authorization", "proxy-authorization"] as const;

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

/** What uses a secret: a provider whose settings name it, a proxy, or an SQS queue. */
export interface SecretUser {
  kind: "Feed provider" | "Lookup provider" | "Proxy" | "SQS queue" | "UniFi controller";
  id: string;
  label: string;
}

/**
 * Who uses each secret, read the way core reads it before it refuses a delete: a feed provider's
 * settings, a lookup provider's settings, a proxy's sign-in, and an SQS queue's AWS keys.
 */
export function secretUsers(feedProviders: { id?: string | null; name?: string | null; config?: unknown }[], lookupProviders: { id?: string | null; name?: string | null; config?: unknown }[], proxies: ProxyDef[] = [], queues: SqsQueueDef[] = [], controller?: { api_key_secret: string; edge: string } | null): Map<string, SecretUser[]> {
  const out = new Map<string, SecretUser[]>();
  const add = (name: string, u: SecretUser) => out.set(name, [...(out.get(name) ?? []), u]);
  if (controller) add(controller.api_key_secret, { kind: "UniFi controller", id: controller.edge, label: controller.edge });
  for (const p of feedProviders) for (const n of secretRefs(p.config)) add(n, { kind: "Feed provider", id: p.id ?? "", label: p.name || p.id || "" });
  for (const q of queues) for (const n of secretRefs([q.access_key_id, q.secret_access_key])) add(n, { kind: "SQS queue", id: q.id, label: q.name || q.id });
  for (const p of lookupProviders) for (const n of secretRefs(p.config)) add(n, { kind: "Lookup provider", id: p.id ?? "", label: p.name || p.id || "" });
  for (const p of proxies) for (const n of proxySecrets(p)) add(n, { kind: "Proxy", id: p.id, label: p.name });
  return out;
}

/** The secrets a proxy's sign-in names: its password, and its username when that is a secret; an mTLS tunnel's client key. */
function proxySecrets(p: ProxyDef): Set<string> {
  const auth = p.authentication;
  if (!auth) return new Set();
  if ("client_certificate" in auth) return secretRefs([auth.client_key_secret]);
  return secretRefs("username_secret" in auth ? [auth.password_secret, auth.username_secret] : [auth.password_secret]);
}

/** How a field takes a secret: always a stored secret, or typed text with a stored secret as the other choice. */
export type SecretKind = "secret" | "text-or-secret";

/** Header names that always carry a credential: their value is always a stored secret. */
export const CREDENTIAL_HEADERS = ["authorization", "proxy-authorization", "cookie", "x-api-key"] as const;

/**
 * Header names a feed download may send in clear (picket_download::LITERAL_HEADERS); a feed
 * provider's other headers take only a stored secret.
 */
export const LITERAL_HEADERS = ["accept", "accept-language", "cache-control", "content-type", "pragma", "user-agent"] as const;

/**
 * How one header's value takes a secret. A credential header always does; so does every header
 * but the literal ones where the module takes only references for the rest (its map's
 * description says "takes only"); any other header is text or a secret.
 */
export function headerSecretKind(name: string, mapDescription: string | undefined): SecretKind {
  const n = name.trim().toLowerCase();
  if ((CREDENTIAL_HEADERS as readonly string[]).includes(n)) return "secret";
  if (/takes only/i.test(mapDescription ?? "") && !(LITERAL_HEADERS as readonly string[]).includes(n)) return "secret";
  return "text-or-secret";
}

/**
 * How a module field whose description mentions a secret reference takes one: text or a secret
 * when the description offers both ("… or `${secret:name}`", "may reference secrets"), always a
 * secret otherwise (a token, a key).
 */
export function fieldSecretKind(description: string | undefined): SecretKind {
  return /\bor `?\$\{secret|\bmay (?:reference|use|hold)\b/i.test(description ?? "") ? "text-or-secret" : "secret";
}

/** "as `${secret:…}`": what a description says after the value it takes from a secret. */
const AS_REFERENCE = /as\s+`\$\{secret:[^`]*\}`/g;

/**
 * Each "as `${secret:…}`", with the comma and the spaces before it (both optional), as " from a
 * stored secret". The comma and the spaces are found by walking back from "as", not by the
 * pattern: one that starts with optional spaces is tried again from every space of a long run.
 */
function asReferencesInWords(text: string): string {
  let out = "";
  let last = 0;
  for (const m of text.matchAll(AS_REFERENCE)) {
    let start = m.index;
    while (start > last && /\s/.test(text.charAt(start - 1))) start--;
    if (start > last && text.charAt(start - 1) === ",") start--;
    out += `${text.slice(last, start)} from a stored secret`;
    last = m.index + m[0].length;
  }
  return out + text.slice(last);
}

/**
 * A description from core's schema in the UI's words: the reference syntax is the API's, so a
 * description says "a stored secret" instead.
 */
export function withoutSecretSyntax(text: string): string;
export function withoutSecretSyntax(text: string | undefined): string | undefined;
export function withoutSecretSyntax(text: string | undefined): string | undefined {
  if (text === undefined || !text.includes("${secret")) return text;
  return asReferencesInWords(text.replace(/(?:values )?may reference secrets as `\$\{secret:[^`]*\}`/gi, "may use stored secrets"))
    .replace(/`\$\{secret:[^`]*\}`\s+references?/g, "stored secrets")
    .replace(/a\s+`\$\{secret:[^`]*\}`\s+reference/g, "a stored secret")
    .replace(/^`\$\{secret:[^`]*\}`[:.]?\s*/g, "A stored secret. ")
    .replace(/`\$\{secret:[^`]*\}`/g, "a stored secret")
    .replace(/\$\{secret:[^}\s]*\}/g, "a stored secret")
    .replace(/A stored secret\. $/, "A stored secret.")
    .replace(/\s{2,}/g, " ")
    .trim();
}
