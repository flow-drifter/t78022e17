// What a LAN CA zones change is and does, apart from the page that shows it (core.md §11
// `lanca.zones`, §12; security.md §2; lanca::rotation): a new root, made by core inside the
// request that changes the zones, when the request names the root it replaces
// (`lanca.rotate_from`). The new root therefore does not exist before the change: nothing can be
// installed beforehand, and with `web.tls` managed (the default) core's own web certificate comes
// from the new root as soon as the change is made. Core keeps no previous root (#160, decision
// record 0041): the old one is not trusted from that moment, by core either, and nothing about
// the edges holds the next change up; `lanca.listeners` shows what each edge serves.
import { LANCA_ROOT_CHANGED, StaleRoot, isCoreUnavailable } from "@/api/queries";
import { ApiError, errorMessage } from "@/api/errors";
import type { LancaEvent, LancaView, ListenerCertView, SettingsView } from "@/api/types";
import { nameInZones } from "@/features/network/addresses";

export { answerLost } from "@/api/queries";

/** Core's web settings as far as a rotation concerns this browser: its certificate, the plain-HTTP port and core's names. */
export type WebTls = { tls?: string | null; downloads_http?: string | null; root?: string | null; names?: string[] | null } | undefined;

/** Where core's web certificate comes from: the LAN CA (`managed`, core's default), files, or none (plain HTTP). */
export function webCertificate(web: WebTls): "managed" | "file" | "off" {
  const tls = web?.tls ?? "managed";
  return tls === "file" || tls === "off" ? tls : "managed";
}

/** True when core's web certificate comes from the LAN CA (`web.tls` managed, the default): a rotation re-issues it at once. */
const managedWeb = (web: WebTls) => webCertificate(web) === "managed";

/** Use the running bootstrap listener, even if a saved change is awaiting restart. */
export function plainRootUrl(web: WebTls, download: string): string | null {
  return web?.downloads_http ? web.downloads_http + download : null;
}

/**
 * What a zones change does (core.md §11: "a new CA root, trusted again on every device";
 * lanca::rotation), said before it is made, for core's web settings: the devices fail as soon as
 * their edge re-issues its certificates, and with `web.tls` managed core's web certificate is
 * re-issued at once, so this browser loses the page on its next connection. `rename`: the edges'
 * name before and after, when it follows the zones (`edgeRename`); `core` is core's own (`coreRename`).
 */
export function rotationSteps(web: WebTls, rename: Rename | null = null, core: Rename | null = null): string[] {
  const steps = [
    "Core makes a new CA root for the new zones. Each edge re-issues its DoT and DoH certificates from it by itself, an online edge within moments, an offline one when it reconnects; devices using encrypted DNS fail as soon as it does, until they trust the new root. Install it on each device right after the change.",
  ];
  if (rename)
    steps.push(`The edges' name for encrypted DNS changes from ${rename.from} to ${rename.to}, as it follows the first zone. Devices set to the old name lose DNS until you change it on them. To keep the name, set it under Settings first; it has to be under one of the new zones.`);
  if (core) steps.push(`Core's own name changes from ${core.from} to ${core.to}, as it follows the first zone. Core refuses the old name at once: open Picket by the new one, or by its IP address.`);
  if (managedWeb(web))
    steps.push(
      `Core's web certificate is re-issued from the new root at once: this browser loses this page on its next connection to core. The new root can't be installed beforehand, since core makes it with this change: this page keeps the new root from the response for you to save and install${web?.downloads_http ? `; it is also served over the plain-HTTP port ${new URL(web.downloads_http).port || "80"}` : ""}.`,
    );
  steps.push(
    "Core stops trusting the old root at once. Until an edge has re-issued, devices that trust only the new root reject its encrypted DNS. Edge certificates on this page shows what each edge serves. Nothing waits for the edges: the zones can change again at any time.",
  );
  return steps;
}

/**
 * What a zones change means for the browser showing this page, by where core's web certificate
 * comes from. Only a certificate from the LAN CA (`managed`) changes with the root. `lost` is core's
 * name changing while this page is open under it.
 */
export function browserEffect(web: WebTls, lost: Rename | null = null): { affected: boolean; text: string } {
  if (lost && !managedWeb(web)) return { affected: true, text: `This page is open under ${lost.from}, which core refuses from then on. Open Picket by ${lost.to}, or by its IP address.` };
  switch (webCertificate(web)) {
    case "file":
      return { affected: false, text: "Core's web certificate comes from certificate files (web.tls is file), not from the LAN CA: this browser keeps working through a zones change." };
    case "off":
      return { affected: false, text: "Core serves its pages without TLS (web.tls is off): a zones change does not affect this browser." };
    default:
      return {
        affected: true,
        text: "Core's web certificate comes from the LAN CA (web.tls is managed): a zones change replaces it at once, and this browser stops trusting core on its next connection, until it trusts the new root.",
      };
  }
}

/** One way back in: a sentence, with the address it names as a link when there is one. */
export interface WayBack {
  text: string;
  link?: { href: string; label: string };
  rest?: string;
}

/**
 * How to get back to Picket when this browser no longer trusts core's certificate after a zones
 * change, in the order to try. Core sends no HSTS header (web/protect.rs: it would take away the
 * click-through and break the root's download over plain HTTP), so the browser's certificate
 * warning can be accepted; `downloads.http_port`, when set, serves the root without TLS; core keeps the
 * root as `lanca/ca.crt` (PEM text) in its data directory. Empty when the browser isn't affected.
 */
export function recoverySteps(web: WebTls, download: string): WayBack[] {
  if (!managedWeb(web)) return [];
  const plain = plainRootUrl(web, download);
  return [
    { text: "Open Picket again and accept the browser's certificate warning once. Picket sends no HSTS header, so the browser offers to continue. Then download the root on this page and install it." },
    plain
      ? { text: "Or get the root without TLS, over the ", link: { href: plain, label: `plain-HTTP port ${new URL(plain).port || "80"}` }, rest: ` (${plain}): that port serves only the lists and this root.` }
      : { text: "Core's plain-HTTP port is not set (downloads.http_port), so no address serves the root without TLS." },
    { text: "Or read the root on core's host: the file lanca/ca.crt in core's data directory (PEM text)." },
  ];
}

/** A way back in as one string (its address written out). */
export const wayBackText = (w: WayBack) => `${w.text}${w.link?.label ?? ""}${w.rest ?? ""}`;

/** A name before and after a zones change. */
export interface Rename {
  from: string;
  to: string;
}

/** A name in use that the new zones would not cover. */
export interface Uncovered {
  name: string;
  /** The edges' name (`edge_dns.name`), or one of core's own names (`web.names`). */
  use: "edges" | "web";
  /** This page is open under that name. */
  here: boolean;
}

/**
 * The names in use that `zones` would not cover (lanca::rotation `orphans`: the edges' name, then
 * `web.names`): core refuses the change with a 422 while any exists. `edges` is the edges' name
 * when it is set, else null: one that isn't set follows the zones. `hostname` is the
 * name this page is open under: renaming it in `web.names` also changes the names core answers to
 * (its `Host` allowlist), so the person needs another way in.
 */
export function uncoveredNames(zones: string[], web: WebTls, edges: string | null, hostname: string): Uncovered[] {
  const z = normalizeZones(zones);
  const host = hostname.replace(/\.$/, "").toLowerCase();
  const here = (n: string) => n.replace(/\.$/, "").toLowerCase() === host;
  const out: Uncovered[] = [];
  if (edges && !nameInZones(edges, z)) out.push({ name: edges, use: "edges", here: here(edges) });
  for (const n of web?.names ?? []) if (!nameInZones(n, z)) out.push({ name: n, use: "web", here: here(n) });
  return out;
}

/**
 * How a zones change renames the edges for encrypted DNS: their name follows the first zone unless
 * it is set. Null when it stays.
 */
export function edgeRename(view: Pick<SettingsView, "settings" | "stored">, zones: string[]): Rename | null {
  const from = view.settings.edge_dns?.name ?? "";
  const first = normalizeZones(zones)[0];
  if (!first || view.stored.includes("edge_dns.name")) return null;
  const to = `dns.${first}`;
  return to === from ? null : { from, to };
}

/** The same for core's own name, which follows the first zone while `web.names` is empty. */
export function coreRename(view: Pick<SettingsView, "settings">, zones: string[]): Rename | null {
  const [from] = normalizeZones(view.settings.lanca?.zones ?? []);
  const [to] = normalizeZones(zones);
  if (!from || !to || from === to || (view.settings.web?.names ?? []).length > 0) return null;
  return { from: `picket.${from}`, to: `picket.${to}` };
}

/** A root certificate as the LAN CA page holds it: its DER, and a PEM made from exactly those bytes. */
export interface RootCertificate {
  der: Uint8Array;
  pem: string;
}

const UNREADABLE = "the certificate in the answer can't be read";

/**
 * The root in core's answer for `/lanca/ca.pem`, which serves the root alone: exactly one
 * certificate block, decoded. Any other answer is refused, saying why: no certificate, several
 * (which of them would be the root isn't known, so none is taken), or one that doesn't decode.
 * The PEM is made again from the DER, never copied from the answer, so what the page checks
 * (`derFingerprint`) and what it gives to save or copy are the same certificate, and nothing else
 * the answer held goes with it.
 */
export function rootCertificate(text: string): RootCertificate | { why: string } {
  const blocks = text.match(/-----BEGIN CERTIFICATE-----/g)?.length ?? 0;
  if (blocks === 0) return { why: "the answer holds no certificate" };
  if (blocks > 1) return { why: `the answer holds ${blocks} certificates, not the one root` };
  const body = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/.exec(text)?.[1]?.replace(/\s+/g, "");
  if (!body) return { why: UNREADABLE };
  let bin: string;
  try {
    bin = atob(body);
  } catch {
    return { why: UNREADABLE };
  }
  const der = binaryBytes(bin);
  if (!der?.length) return { why: UNREADABLE };
  const lines = btoa(bin).match(/.{1,64}/g) ?? [];
  return { der, pem: `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n` };
}

/**
 * The bytes of a binary string, as `atob` gives one: one character per byte, each below U+0100.
 * Null for any other string, rather than bytes that would differ from what it holds.
 */
function binaryBytes(bin: string): Uint8Array | null {
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    const b = bin.codePointAt(i);
    if (b === undefined || b > 0xff) return null;
    bytes[i] = b;
  }
  return bytes;
}

/**
 * A certificate's fingerprint as core writes it (`SHA256:` and the lowercase hex SHA-256 of its
 * DER). Null when the browser has no `crypto.subtle` here (a page served over plain HTTP).
 */
export async function derFingerprint(der: Uint8Array): Promise<string | null> {
  const subtle = (globalThis.crypto as { subtle?: SubtleCrypto } | undefined)?.subtle;
  if (!subtle) return null;
  try {
    const hash = new Uint8Array(await subtle.digest("SHA-256", new Uint8Array(der)));
    return `SHA256:${[...hash].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
  } catch {
    return null;
  }
}

/**
 * The fingerprint of the one certificate a PEM text holds (`rootCertificate`). Null when it holds
 * none, several or an unreadable one, or the browser can't compute it here.
 */
export async function pemFingerprint(pem: string): Promise<string | null> {
  const root = rootCertificate(pem);
  return "why" in root ? null : derFingerprint(root.der);
}

/** How often the LAN CA page reads the settings again while core's clock isn't synchronised (core sends no event when it is). */
export const CLOCK_POLL_MS = 30_000;

/** The LAN CA page's polling: while the view read last says the clock isn't synchronised. */
export const clockPoll = (view: Partial<SettingsView> | undefined) => (view?.lanca?.clock_synced === false ? CLOCK_POLL_MS : false);

/** What a rotation did (`rotationOutcome`). */
export type RotationOutcome =
  | { kind: "rotated" | "kept"; fingerprint: string; zones: string[] }
  | { kind: "unknown"; why: "unchanged" | "elsewhere" | "unreadable" };

/**
 * What a rotation from root `from` to `zones` did, by the LAN CA core has after it (`now`; null
 * when it couldn't be read). `answered`: `now` is core's own answer to the request, so a new root
 * is its rotation (or, to the same zones, one that finished meanwhile) and the same root means
 * core kept it (the zones are the ones it has). After a lost answer, a new root for these zones
 * is taken as this rotation (either way the root to trust now); one for other zones is another
 * change's; the same root (or none read) leaves the outcome unknown, since core may still commit.
 */
export function rotationOutcome(from: string, zones: string[], now: Pick<LancaView, "fingerprint" | "zones"> | null, answered: boolean): RotationOutcome {
  if (!now) return { kind: "unknown", why: "unreadable" };
  if (now.fingerprint === from) return answered ? { kind: "kept", fingerprint: now.fingerprint, zones: now.zones } : { kind: "unknown", why: "unchanged" };
  if (answered || sameZones(now.zones, zones)) return { kind: "rotated", fingerprint: now.fingerprint, zones: now.zones };
  return { kind: "unknown", why: "elsewhere" };
}

/** lanca::normalize_zones as far as the UI can: trimmed, lowercase, no trailing dot, each once (core checks the names and refuses public suffixes). */
export function normalizeZones(zones: string[]): string[] {
  const out: string[] = [];
  for (const z of zones) {
    const n = z.trim().replace(/\.$/, "").toLowerCase();
    if (n && !out.includes(n)) out.push(n);
  }
  return out;
}

/** lanca::same_zones: zones compare as sets. */
export function sameZones(a: string[], b: string[]): boolean {
  const x = new Set(normalizeZones(a));
  const y = new Set(normalizeZones(b));
  return x.size === y.size && [...x].every((z) => y.has(z));
}

/** A refusal of a zones change, in words. */
export interface ZonesRefusal {
  /**
   * `stale`: the root the change named is no longer the current one (409 `lanca_root_changed`,
   * another change replaced it); `clock`: core's clock isn't synchronised (503); `orphans`: names
   * the new zones wouldn't cover (422); `other`: anything else.
   */
  kind: "stale" | "clock" | "orphans" | "other";
  title: string;
  /** Core's own message: it names the edges, the roots, or the names. */
  message: string;
}

/**
 * Core's refusals of a zones change (PUT settings, lanca::rotation), told apart by status and code
 * (core 07acc1c): `409 lanca_root_changed` when the root named in `lanca.rotate_from` was replaced
 * meanwhile (`StaleRoot`: reload and decide again), `503 unavailable` while core's clock isn't
 * synchronised (a 503 without core's code is a proxy's: the answer was lost, `answerLost`), `422`
 * for names in use the new zones wouldn't cover (`edge_dns.name`, `web.names`), or zones
 * core won't take (not a DNS name, a public suffix). Nothing changes on a refusal. What the
 * edges serve is never a reason (#160).
 */
export function zonesRefusal(e: unknown): ZonesRefusal {
  const message = errorMessage(e);
  if (e instanceof StaleRoot || (e instanceof ApiError && e.status === 409 && e.code === LANCA_ROOT_CHANGED))
    return { kind: "stale", title: "The LAN CA root changed since you started editing", message };
  if (isCoreUnavailable(e)) return { kind: "clock", title: "Core's clock isn't synchronised yet", message };
  if (e instanceof ApiError && e.status === 422 && /would orphan names in use/.test(e.message)) return { kind: "orphans", title: "Names to move first", message };
  return { kind: "other", title: "Core refused the zones", message };
}

/** Why the zones can't change now (the settings' LAN CA view), or null when they can: core makes no root while its clock isn't synchronised. */
export function rotationBlocked(ca: Pick<LancaView, "clock_synced">): "clock" | null {
  return ca.clock_synced ? null : "clock";
}

/**
 * The edges' DoT and DoH that do not serve a certificate from the current root now
 * (`lanca.listeners`): on another root, without a certificate, or on an edge that is offline. A
 * zones change does not wait for them; the page lists them before the change so it is made
 * knowing which edges were already behind.
 */
export function listenersBehind(listeners: readonly ListenerCertView[]): ListenerCertView[] {
  return listeners.filter((l) => l.state !== "current");
}

/** How many serve a certificate from the current root, in words. */
export function servedSummary(listeners: readonly ListenerCertView[]): { ok: boolean; text: string } {
  const n = listeners.length;
  const behind = listenersBehind(listeners);
  if (n === 0) return { ok: true, text: "No edge has a certificate to report: there is no edge yet, or encrypted DNS is off." };
  if (behind.length === 0) return { ok: true, text: "Every edge serves its certificates from the current root." };
  const count = (state: ListenerCertView["state"]) => behind.filter((l) => l.state === state).length;
  const parts = [
    count("other_root") > 0 && `${count("other_root")} on another root`,
    count("none") > 0 && `${count("none")} without a certificate yet`,
    count("offline") > 0 && `${count("offline")} on an edge that is offline`,
  ].filter(Boolean);
  const rest = behind.length - count("other_root") - count("none") - count("offline");
  if (rest > 0) parts.push(`${rest} whose state is not known`);
  return { ok: false, text: `${n - behind.length} of ${n} ${n === 1 ? "certificate is" : "certificates are"} from the current root; ${parts.join(", ")}.` };
}

/** The root the current one replaced, when the last `lanca` event says so (`rotated` to this root). Null otherwise. */
export function replacedRoot(last: LancaEvent | undefined, current: string): string | null {
  return last?.event === "rotated" && last.root === current ? last.previous : null;
}
