/** Whether text pasted as a certificate has a private key in it. A form doesn't keep such text, not even until it is saved. */
export const holdsPrivateKey = (text: string): boolean => text.includes("PRIVATE KEY");
export const PRIVATE_KEY_DISCARDED = "That text holds a private key, so it was discarded. Paste only the certificate.";

/** Most PEM text one store holds (picket_api::edge_limits::TRUST_STORE_BYTES). */
export const MAX_PEM_BYTES = 64 * 1024;

/** One line of pasted PEM read: whether a certificate block is open after it, or what is wrong with it. */
function readPemLine(line: string, open: boolean): { open: boolean; problem?: string } {
  if (open) {
    if (line === "-----END CERTIFICATE-----") return { open: false };
    return line.startsWith("-----") ? { open, problem: "A certificate block is not closed by -----END CERTIFICATE-----." } : { open };
  }
  if (line === "") return { open };
  const label = /^-----BEGIN (.*)-----$/.exec(line)?.[1];
  if (label === undefined) return { open, problem: "Only certificates can be pasted here: remove the text outside the -----BEGIN CERTIFICATE----- blocks." };
  if (label !== "CERTIFICATE") return { open, problem: `A ${label.slice(0, 40)} block is not a certificate. A trust store holds certificates only: never paste a key here.` };
  return { open: true };
}

/**
 * The form's own first look at pasted PEM: core reads every section and refuses anything but
 * certificate blocks (a private key above all), so the form says the same before sending it.
 * None is fine while the store trusts Mozilla's roots too (#73). Core's check of each certificate
 * is the one that counts.
 */
export function pemProblem(pem: string, mozillaRoots: boolean): string | null {
  if (pem.trim() === "") return mozillaRoots ? null : "Paste one or more certificates, each from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----, or trust Mozilla's roots too.";
  if (new TextEncoder().encode(pem).length > MAX_PEM_BYTES) return "A trust store holds at most 64 KiB of certificates.";
  let open = false;
  let blocks = 0;
  for (const raw of pem.split("\n")) {
    const read = readPemLine(raw.trim(), open);
    if (read.problem) return read.problem;
    if (open && !read.open) blocks += 1;
    open = read.open;
  }
  if (open) return "The last certificate block is not closed by -----END CERTIFICATE-----.";
  return blocks === 0 ? "Paste at least one certificate." : null;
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
