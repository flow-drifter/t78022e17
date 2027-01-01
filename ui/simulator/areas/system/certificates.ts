// What a certificate says of itself, read from its DER: names, validity, and whether it is a CA.
import type { CertificateSummary } from "../../../src/api/types";
import { pemProblem } from "../../../src/lib/pem";
import { plainIso } from "../../time";

interface Item {
  tag: number;
  /** Where its content starts and ends. */
  from: number;
  to: number;
}

const SEQUENCE = 0x30;
const UTC_TIME = 0x17;
const EXTENSIONS = 0xa3;
const BASIC_CONSTRAINTS = "551d13";
/** The parts of a distinguished name. */
const NAME_PARTS: Record<string, string> = { "550403": "CN", "550406": "C", "550407": "L", "550408": "ST", "55040a": "O", "55040b": "OU" };

const unreadable = () => new Error("not an X.509 certificate");

function itemAt(der: Uint8Array, at: number): Item {
  const [tag, first] = [der[at], der[at + 1]];
  if (tag === undefined || first === undefined) throw unreadable();
  const more = first < 0x80 ? 0 : first & 0x7f;
  const length = more === 0 ? first : der.slice(at + 2, at + 2 + more).reduce((n, byte) => n * 256 + byte, 0);
  const from = at + 2 + more;
  if (more > 4 || from + length > der.length) throw unreadable();
  return { tag, from, to: from + length };
}

function itemsIn(der: Uint8Array, { from, to }: Item): Item[] {
  const out: Item[] = [];
  for (let at = from; at < to; at = out.at(-1)?.to ?? to) out.push(itemAt(der, at));
  return out;
}

const hexOf = (der: Uint8Array, { from, to }: Item) => Array.from(der.slice(from, to), (b) => b.toString(16).padStart(2, "0")).join("");
const textOf = (der: Uint8Array, { from, to }: Item) => new TextDecoder().decode(der.slice(from, to));

function nameOf(der: Uint8Array, name: Item): string {
  return itemsIn(der, name).flatMap((set) => itemsIn(der, set)).map((pair) => {
    const [kind, value] = itemsIn(der, pair);
    if (!kind || !value) throw unreadable();
    const oid = hexOf(der, kind);
    return `${NAME_PARTS[oid] ?? oid}=${textOf(der, value)}`;
  }).join(", ");
}

function timeOf(der: Uint8Array, item: Item): string {
  const text = textOf(der, item);
  // Two digits of a year stand for 1950 to 2049.
  const century = text < "50" ? "20" : "19";
  const full = item.tag === UTC_TIME ? century + text : text;
  const at = new Date(full.replace(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/, "$1-$2-$3T$4:$5:$6Z"));
  if (Number.isNaN(at.getTime())) throw unreadable();
  return plainIso(at.getTime());
}

function isCa(der: Uint8Array, extensions: Item | undefined): boolean {
  const list = extensions && itemsIn(der, extensions)[0];
  for (const extension of list ? itemsIn(der, list) : []) {
    const parts = itemsIn(der, extension);
    const value = parts.at(-1);
    if (!parts[0] || !value || hexOf(der, parts[0]) !== BASIC_CONSTRAINTS) continue;
    const flag = itemsIn(der, itemAt(der, value.from))[0];
    return flag?.tag === 0x01 && der[flag.from] !== 0;
  }
  return false;
}

function summaryOf(der: Uint8Array): CertificateSummary {
  const whole = itemAt(der, 0);
  const body = itemsIn(der, whole)[0];
  if (whole.tag !== SEQUENCE || whole.to !== der.length || !body) throw unreadable();
  const parts = itemsIn(der, body);
  // The version comes first where there is one; the serial number and the algorithm follow.
  const [issuer, validity, subject] = parts.slice(parts[0]?.tag === 0xa0 ? 3 : 2);
  const [from, until] = validity ? itemsIn(der, validity) : [];
  if (!issuer || !subject || !from || !until) throw unreadable();
  return {
    subject: nameOf(der, subject),
    issuer: nameOf(der, issuer),
    not_before: timeOf(der, from),
    not_after: timeOf(der, until),
    ca: isCa(der, parts.find((p) => p.tag === EXTENSIONS)),
  };
}

/** The certificates of a PEM text. Throws an error that says what is wrong with it. */
export function readCertificates(pem: string, mayBeEmpty: boolean): CertificateSummary[] {
  const problem = pemProblem(pem, mayBeEmpty);
  if (problem) throw new Error(problem);
  const blocks = [...pem.matchAll(/-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/g)];
  return blocks.map(([, body = ""], i) => {
    try {
      return summaryOf(Uint8Array.from(atob(body.replace(/\s/g, "")), (c) => c.codePointAt(0) ?? 0));
    } catch {
      throw new Error(`certificate ${i + 1} isn't an X.509 certificate`);
    }
  });
}
