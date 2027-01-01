// The ids of the sample records, in the forms Core and the console give them: a gateway gets "gw-" and 8 hex
// digits, and what a person creates gets a UUID. Ids made from a name are written out where they are used.
export const EDGE_HOME = "gw-3f9a1c07";
export const EDGE_OFFICE = "gw-b27d5e10";
export const EDGE_CABIN = "gw-0c8e46a2";
/** Two more of the full sample: one in trouble, and one whose controller refuses Picket's key. */
export const EDGE_WAREHOUSE = "gw-5e21b8d4";
export const EDGE_ANNEX = "gw-91c7f03a";

/** Digits of an id that Core or a gateway would draw, the same on every start. */
export function random(seed: string, length: number): string {
  let h = 2166136261;
  let out = "";
  let i = 0;
  while (out.length < length) {
    for (const c of `${seed}:${i++}`) h = Math.imul(h ^ (c.codePointAt(0) ?? 0), 16777619);
    // The last bits of a short text barely differ: mix them.
    h = Math.imul(h ^ (h >>> 15), 2246822507);
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, length);
}

/** An id that Core draws, after the letter of its kind. */
export const drawn = (kind: string, seed: string, length = 12) => `${kind}-${random(seed, length)}`;

/** Texts in the order of the alphabet. */
export const sorted = (texts: Iterable<string>): string[] => [...texts].sort((a, b) => a.localeCompare(b));

/** A version or an address with another last number. */
export function withLast(text: string, change: (last: number) => number): string {
  const at = text.lastIndexOf(".") + 1;
  return text.slice(0, at) + String(change(Number(text.slice(at))));
}

/** A content hash. */
export const hash = (seed: string) => random(seed, 64);

/** A UUID, the same for the same seed. */
export function uuid(seed: string): string {
  const h = random(`uuid:${seed}`, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const draw = (alphabet: string, seed: string, length: number) =>
  Array.from({ length }, (_, i) => alphabet[Number.parseInt(random(`${seed}:${i}`, 4), 16) % alphabet.length]).join("");
const LETTERS = "abcdefghijklmnopqrstuvwxyz";
/** A gateway's public key as its fingerprint. */
export const fingerprint = (seed: string) => "SHA256:" + draw(LETTERS + LETTERS.toUpperCase() + "0123456789+/", seed, 43);
/** The number that a block page shows. */
export const blockId = (name: string) => draw(LETTERS + "234567", `block:${name}`, 8);

/** A locally administered MAC address, which no real device has. */
export const mac = (block: number, n: number) =>
  ["02", "00", "00", block.toString(16).padStart(2, "0"), (n >> 8).toString(16).padStart(2, "0"), (n & 255).toString(16).padStart(2, "0")].join(":");

/** Numbers between 0 and 1, the same for the same seed. */
export function randomNumbers(seed: number): () => number {
  let a = seed;
  return () => {
    a += 0x6d2b79f5;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** A whole number for a text, as a seed of `randomNumbers`. */
export const seedOf = (text: string) => Number.parseInt(random(text, 8), 16);
