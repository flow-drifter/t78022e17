import { KIDS_SOCIAL, SOCIAL_TRIAL } from "./ids";
// The demo's stand-in for what the profile and trial pages read and write (DESIGN §10): profiles
// created, replaced and deleted with the refusals core makes, and the trials their saves start and end.
// A trial counts from when it starts and never looks back, as in core.
import type { LogRecord, ProfileDef } from "../src/api/types";
import { LISTED, type DemoRequest, type DemoState } from "./seed";
import { intents } from "./intents";
import { profileIntentView } from "../src/test/local-core";

interface Answer {
  status: number;
  body: unknown;
}

const ok = (body: unknown): Answer => ({ status: 200, body });
const HOUR = 3_600_000;

/** Names the demo's social-network feed lists that devices outside the Kids profile ask for. */
const SOCIAL: Record<string, { feed: string; rule: string; line: number }> = {
  "music.example.fm": { feed: KIDS_SOCIAL, rule: "||music.example.fm^", line: 21 },
  "photos.example.cloud": { feed: KIDS_SOCIAL, rule: "||photos.example.cloud^", line: 33 },
};

interface Trial {
  profile: string;
  bundle: string;
  from: number;
  to: number | null;
}

interface Protect {
  trials: Trial[];
}

const states = new WeakMap<DemoState, Protect>();

/** The Protect part of the demo's state: made on first use, so the seed stays as it is. */
function protectOf(s: DemoState): Protect {
  const had = states.get(s);
  if (had) return had;
  const t = s.startedAt;
  const kids = s.profiles.find((p) => p.id === "kids");
  // The Kids profile asks a lookup provider before answering.
  if (kids) kids.lookup_providers = [{ provider: "q9", timing: "before_answer", include_bundles: [], exclude_bundles: [] }];
  const made: Protect = {
    trials: [{ profile: "default", bundle: SOCIAL_TRIAL, from: t - 22 * HOUR, to: null }],
  };
  states.set(s, made);
  return made;
}

export function trialStarted(s: DemoState, profile: string, bundle: string) {
  return protectOf(s).trials.find((t) => t.profile === profile && t.bundle === bundle && t.to === null)?.from;
}

/** The rule of `bundle` that lists a name, if one does. */
function ruleOf(s: DemoState, bundle: string, name: string): { feed: string; rule: string; line: number } | null {
  const def = s.bundles.find((b) => b.def.id === bundle)?.def;
  if (!def) return null;
  const feeds = new Set((def.feeds ?? []).map((f) => f.feed));
  const listed = LISTED[name];
  if (listed && feeds.has(listed.feed)) return listed;
  const social = SOCIAL[name];
  return social && feeds.has(social.feed) ? social : null;
}

/**
 * The trials a record counts under: it was allowed, its profile had the bundle on trial when it
 * was answered, and the bundle lists its name.
 */
export function wouldBlocks(s: DemoState, r: LogRecord): { bundle: string; feed: string; rule: string; line: number }[] {
  if (r.decision !== "allow") return [];
  const at = Date.parse(r.ts);
  const out: { bundle: string; feed: string; rule: string; line: number }[] = [];
  for (const t of protectOf(s).trials) {
    if (t.profile !== r.profile || at < t.from || (t.to !== null && at >= t.to)) continue;
    const rule = ruleOf(s, t.bundle, r.qname);
    if (rule && !out.some((o) => o.bundle === t.bundle)) out.push({ bundle: t.bundle, ...rule });
  }
  return out;
}

const refused = (issues: { field?: string; code: string; message: string }[], profile: string): Answer => ({
  status: 422,
  body: { error: { code: "validation", message: "the change was refused", issues: issues.map((i) => ({ severity: "error", entity: "profile", id: profile, ...i })) } },
});

const isDnsLabel = (s: string) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(s);
const isProfileId = (id: string) => isDnsLabel(id) && !id.endsWith("-all");

/** Whether a save changed any setting of the profile. */
const differs = (before: ProfileDef, after: ProfileDef) => {
  const a = before as Record<string, unknown>;
  const b = after as Record<string, unknown>;
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].some((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
};

/** Moves the demo's trials with a profile's trial list: a trial starts when it is saved and ends when it leaves the list. */
function followTrials(p: Protect, profile: string, before: string[], after: string[], now: number) {
  for (const t of p.trials) if (t.profile === profile && t.to === null && !after.includes(t.bundle)) t.to = now;
  for (const b of after) if (!before.includes(b)) p.trials.push({ profile, bundle: b, from: now, to: null });
}

/**
 * Answers what the Protect pages need, or null for anything else. `publish` is what a saved
 * configuration change does next: core names a new configuration for every edge.
 */
export function protect(s: DemoState, req: DemoRequest): Answer | null {
  const { method, seg } = req;
  const p = protectOf(s);
  if (seg[0] !== "profiles") return null;
  if (method === "POST" && seg.length === 1) return createProfile(s, p, req);
  const i = s.profiles.findIndex((x) => x.id === seg[1]);
  const before = s.profiles[i];
  if (seg.length !== 2 || !seg[1] || !before) return method === "PUT" || method === "DELETE" ? { status: 404, body: { error: { code: "not_found", message: "no such profile" } } } : null;
  if (method === "PUT") return updateProfile(s, p, req, i, before, seg[1]);
  if (method === "DELETE") return deleteProfile(s, p, req, i, before, seg[1]);
  return null;
}

function createProfile(s: DemoState, p: Protect, { body, now, publish }: DemoRequest): Answer {
  const def = body as ProfileDef;
  const id = def.id ?? "";
  const dnsName = def.dns_name ?? id;
  if (!isProfileId(id)) return refused([{ field: "id", code: "bad_profile_id", message: `"${id}" is not a profile id` }], id);
  if (!isDnsLabel(dnsName)) return refused([{ field: "dns_name", code: "bad_dns_name", message: `"${dnsName}" is not a valid DNS name` }], id);
  if (s.profiles.some((x) => x.id === id)) return { status: 409, body: { error: { code: "conflict", message: `a profile with the id ${id} exists` } } };
  if (s.profiles.some((x) => (x.dns_name || x.id) === dnsName)) return refused([{ field: "dns_name", code: "duplicate_dns_name", message: `another profile uses the DNS name "${dnsName}"` }], id);
  // The body is the profile's intent (#71): it is kept, and the profile runs with what it resolves to.
  const nextIntent = { ...(def as Record<string, unknown>), dns_name: dnsName, system: false };
  intents(s, "profiles").set(id, nextIntent);
  const created = { ...(profileIntentView(nextIntent).effective as ProfileDef), system: false };
  s.profiles.push(created);
  followTrials(p, id, [], created.trial_bundles ?? [], now);
  publish();
  return { status: 201, body: { id, entity: created, warnings: [] } };
}

function updateProfile(s: DemoState, p: Protect, { body, now, publish }: DemoRequest, i: number, before: ProfileDef, id: string): Answer {
  const def = body as ProfileDef;
  // The body is the profile's intent (#71): it is kept, and the profile runs with what it resolves to.
  // Kept only once the save is taken: a refused one changes nothing, its view included.
  const dnsName = def.dns_name ?? before.dns_name ?? before.id ?? "";
  if (!isDnsLabel(dnsName)) return refused([{ field: "dns_name", code: "bad_dns_name", message: `"${dnsName}" is not a valid DNS name` }], id);
  if (s.profiles.some((x) => x.id !== before.id && (x.dns_name || x.id) === dnsName)) return refused([{ field: "dns_name", code: "duplicate_dns_name", message: `another profile uses the DNS name "${dnsName}"` }], id);
  const intent = { ...(def as Record<string, unknown>), id: before.id, dns_name: dnsName, system: before.system };
  const after = { ...(profileIntentView(intent).effective as ProfileDef), id: before.id, dns_name: dnsName, system: before.system };
  const twice = (after.trial_bundles ?? []).filter((b) => (after.block ?? []).includes(b));
  if (twice.length > 0) return refused([{ field: "trial_bundles", code: "trial_in_block", message: `${twice.join(", ")} is also a block bundle of the profile` }], id);
  intents(s, "profiles").set(before.id ?? id, intent);
  s.profiles[i] = after;
  if (differs(before, after)) {
    followTrials(p, id, before.trial_bundles ?? [], after.trial_bundles ?? [], now);
    publish();
  }
  return ok({ id, entity: after, warnings: [] });
}

function deleteProfile(s: DemoState, p: Protect, { now, publish }: DemoRequest, i: number, before: ProfileDef, id: string): Answer {
  if (s.unifi.bindings.some(b => b.profile === id)) return { status: 409, body: { error: { code: "conflict", message: "A network uses the profile." } } };
  if (before.system) return { status: 409, body: { error: { code: "conflict", message: "a system profile cannot be deleted" } } };
  s.profiles.splice(i, 1);
  // Its groups and tags go with it.
  for (const d of s.unifi.stations) {
    d.profiles = d.profiles.filter((x) => x !== id);
    d.allowed = d.allowed.filter((x) => x !== id);
  }
  intents(s, "profiles").delete(id);
  followTrials(p, id, before.trial_bundles ?? [], [], now);
  publish();
  return ok({ id, entity: null, warnings: [] });
}
