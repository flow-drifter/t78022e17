// The ids of the demo's records whose real ones are random: a gateway gets "gw-" and 8 hex digits from Core,
// and what a person creates in the console gets a UUID (`generateEntityId`). Records from a preset, and those
// whose id is made from their name, are written out where they are.
export const EDGE_HOME = "gw-3f9a1c07";
export const EDGE_OFFICE = "gw-b27d5e10";
export const EDGE_CABIN = "gw-0c8e46a2";

/** Feed providers. One with a single file gives its feed the same id. */
export const PARTNER_THREATS = "5b0f3c62-9d1e-4a7b-8c35-e21f60a94d78";
export const COMMUNITY_IDS = "c48e2a19-07b6-4f3d-9a52-71d3be805f6c";
export const MISP_EVENTS = "e9d47b30-52c8-4e16-b0a7-3f86c21d95ea";
export const EXAMPLE_THREATS = "2f6a8d04-b3e1-47c9-85d2-60c97e1ba43f";
export const OFFICE_LIST = "8a15c7e2-64f0-4db8-93ae-d07b25f6c819";

/** The id that Core gives a new feed of a provider for `file` (feeds/select.rs `feed_id`), if no other has it. */
export function providerFeedId(provider: string, file: string): string {
  const stem = file.replace(/(?<=[^/])\.[^./]*$/, "").split("?")[0];
  return trimDashes(trimDashes(`${provider}-${stem}`.toLowerCase().replace(/[^a-z0-9]+/g, "-")).slice(0, 58));
}
const trimDashes = (id: string) => id.replace(/^-/, "").replace(/-$/, "");

/** Manual feeds. */
export const LOCAL_IDS = "71e3b9f8-2c4d-4506-af17-9be80d63c2a5";
export const KIDS_VIDEO = "d36c0e5a-81f7-4b29-a4c8-15e9f27db063";
export const KIDS_SOCIAL = "06b92fd1-e75a-4c83-b61e-c4a03d8f7e92";

/** Bundles. */
export const KIDS_BUNDLE = "b7a4d218-3e90-4f6c-8d05-2c61f9e7ab34";
export const SOCIAL_TRIAL = "4d8f61c3-a925-4e7b-9f30-86b5d0c2e71a";

/** Digits of an id that Core or an edge would draw, the same on every start. */
export function random(seed: string, length: number): string {
  let h = 2166136261;
  let out = "";
  let i = 0;
  while (out.length < length) {
    for (const c of `${seed}:${i++}`) h = Math.imul(h ^ (c.codePointAt(0) ?? 0), 16777619);
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, length);
}

const draw = (alphabet: string, seed: string, length: number) =>
  Array.from({ length }, (_, i) => alphabet[Number.parseInt(random(`${seed}:${i}`, 4), 16) % alphabet.length]).join("");
const LETTERS = "abcdefghijklmnopqrstuvwxyz";
/** An edge's public key as its fingerprint. */
export const fingerprint = (seed: string) => "SHA256:" + draw(LETTERS + LETTERS.toUpperCase() + "0123456789+/", seed, 43);
/** The number that a block page shows. */
export const blockId = (name: string) => draw(LETTERS + "234567", `block:${name}`, 8);

/** The Full records' numbered UUIDs, one block for each kind. */
export const numbered = (kind: number, n: number) => `${String(kind).padStart(8, "0")}-0000-4000-8000-${String(n).padStart(12, "0")}`;
export const fullFeed = (n: number) => numbered(21, n);
export const fullBundle = (n: number) => numbered(22, n);
