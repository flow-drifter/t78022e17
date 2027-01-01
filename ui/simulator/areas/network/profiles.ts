// The profiles, and the trials of block bundles on them.
import { slugFromName } from "../../../src/lib/ids";
import type { EntityTypes } from "../../../src/api/entities";
import type { Core } from "../../core";
import { entityRoutes } from "../../entities";
import { drawn } from "../../ids";
import { allReferences } from "../../references";
import { found, invalid, notFound, Refusal, type Routes, type Schemas } from "../../routes";
import { DAY, HOUR } from "../../time";
import { BUNDLE, GROUP, LOOKUP, MANY_PROFILES, PROFILE, ZONE } from "../../world";
import { checkName, effectiveScope } from "./check-name";
import { NO_DEFAULT } from "./unifi";

type Profile = EntityTypes["profiles"];

/** A bundle's trial on a profile. It counts from when it starts. */
export interface Trial {
  profile: string;
  bundle: string;
  from: number;
  /** Null while it runs. */
  to: number | null;
}

export class Trials {
  readonly #core: Core;
  readonly #all: Trial[] = [];
  readonly #created = new Map<string, number>();
  readonly #made = new Map<string, string | undefined>();

  constructor(core: Core) {
    this.#core = core;
    const { startedAt } = core;
    seedProfiles(core);
    for (const p of core.config.profiles.list()) for (const bundle of p.trial_bundles ?? []) this.#all.push({ profile: p.id ?? "", bundle, from: startedAt - 22 * HOUR, to: null });
    for (const b of core.config.bundles.list()) if (b.trial_profile) this.made(b.id ?? "");
    if (core.sample === "full") this.#all.push({ profile: PROFILE.work, bundle: BUNDLE.kids, from: startedAt - 9 * DAY, to: startedAt - 2 * DAY });
  }

  /** A trial created the bundle: what it holds then is the trial's own. */
  made(bundle: string) {
    this.#made.set(bundle, this.#core.config.bundles.revision(bundle));
  }

  unedited = (bundle: string) => this.#made.get(bundle) === this.#core.config.bundles.revision(bundle);

  /** Every trial, those that ended too. */
  all = (): readonly Trial[] => this.#all;
  createdAt = (profile: string) => this.#created.get(profile);

  /** A trial starts when it is saved and ends when it leaves the profile's list. */
  follow(next: Profile | undefined, before: Profile | undefined) {
    const now = this.#core.now();
    const profile = next?.id ?? before?.id ?? "";
    if (!before) this.#created.set(profile, now);
    const [was, is] = [before?.trial_bundles ?? [], next?.trial_bundles ?? []];
    for (const t of this.#all) if (t.profile === profile && t.to === null && !is.includes(t.bundle)) t.to = now;
    for (const bundle of is) if (!was.includes(bundle)) this.#all.push({ profile, bundle, from: now, to: null });
  }
}

const COLOURS = ["teal", "orange", "indigo", "cyan", "magenta", "olive", "pink", "brown"] as const;

function seedProfiles(core: Core) {
  const { config, sample } = core;
  // The sample's other areas may leave out what a new installation has none of.
  const bundles = (...ids: string[]) => ids.filter((id) => config.bundles.has(id));
  const save = (p: Profile) => config.profiles.save({ dns_name: p.id, system: false, ...p });
  const common = { allow: bundles(BUNDLE.allow), block: bundles(BUNDLE.block) };
  if (sample === "new") {
    save({ id: PROFILE.default, name: "Default", ...common });
    return;
  }
  const asks = (provider: string, timing: "before_answer" | "after_answer") =>
    (config["lookup-providers"].has(provider) ? [{ provider, timing, include_bundles: [], exclude_bundles: bundles(BUNDLE.lookupExclude) }] : []);
  const zones = Object.values(ZONE).filter((id) => config["forward-zones"].has(id));
  const quad9 = config["upstream-groups"].has(GROUP.quad9) ? { upstream_group: GROUP.quad9 } : {};
  save({
    id: PROFILE.default, name: "Default", colour: "teal", ...common, trial_bundles: bundles(BUNDLE.trial), forward_zones: zones,
    lookup_providers: asks(LOOKUP.reputation, "after_answer"), temporary_allows: { self_service: true, ips: true, max_duration: "1d" },
  });
  save({
    id: PROFILE.kids, name: "Kids", colour: "orange", allow: common.allow, block: bundles(BUNDLE.block, BUNDLE.kids), forward_zones: zones,
    lookup_providers: asks(LOOKUP.quad9, "before_answer"), temporary_allows: { self_service: true, ips: false, max_duration: "1h" }, response_checks: "all",
  });
  save({ id: PROFILE.guests, name: "Guests", colour: "indigo", block: common.block, allow: [], query_log: "blocked_and_problems" });
  save({ id: PROFILE.work, name: "Work", colour: "cyan", ...common, ...quad9, forward_zones: zones, private_reverse: "upstream", block_response: { type: "nxdomain", ttl: 10 } });
  save({ id: PROFILE.media, name: "Television", dns_name: "tv", colour: "magenta", ...common, ttl: { min: 60, max: 3600 } });
  if (sample !== "full") return;
  const more = config.bundles.list().filter((b) => (b.purpose ?? "block") === "block" && !b.trial_profile && b.id !== BUNDLE.block && b.id !== BUNDLE.trial).map((b) => b.id ?? "");
  for (const [n, { id, name }] of MANY_PROFILES.entries()) {
    const own = more.slice(n, n + (n % 12));
    save({
      id, name, colour: COLOURS[n % COLOURS.length], allow: common.allow, block: [...common.block, ...own], forward_zones: n % 3 ? [] : zones,
      trial_bundles: n % 10 ? [] : more.filter((b) => !own.includes(b)).slice(0, 3), ...(n % 4 ? {} : quad9),
      lookup_providers: n % 5 ? [] : [...asks(LOOKUP.quad9, "before_answer"), ...asks(LOOKUP.reputation, "after_answer")],
    });
  }
}

const isLabel = (text: string) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(text);

function checked(core: Core, given: Profile, before: Profile | undefined): Profile {
  const id = given.id ?? "";
  const refuse = (field: string, code: string, message: string) => invalid("profile", id, field, message, code);
  if (!before && (!isLabel(id) || id.endsWith("-all") || id === NO_DEFAULT || id === "new")) throw refuse("id", "bad_profile_id", `"${id}" is not a profile id`);
  const dnsName = given.dns_name ?? before?.dns_name ?? id;
  if (!isLabel(dnsName) || dnsName === NO_DEFAULT) throw refuse("dns_name", "bad_dns_name", `"${dnsName}" is not a valid DNS name`);
  const others = core.config.profiles.list().filter((p) => p.id !== id);
  if (others.some((p) => (p.dns_name ?? p.id) === dnsName)) throw refuse("dns_name", "duplicate_dns_name", `another profile uses the DNS name "${dnsName}"`);
  const twice = (given.trial_bundles ?? []).filter((b) => given.block?.includes(b));
  if (twice.length > 0) throw refuse("trial_bundles", "trial_in_block", `${twice.join(", ")} is also a block bundle of the profile`);
  if ((given.trial_bundles?.length ?? 0) > 64) throw refuse("trial_bundles", "too_many", "a profile has at most 64 trial bundles");
  const unknown = [["allow", given.allow], ["block", given.block], ["trial_bundles", given.trial_bundles]] as const;
  for (const [field, ids] of unknown) for (const b of ids ?? []) if (!core.config.bundles.has(b)) throw refuse(field, "unknown_bundle", `bundle "${b}" doesn't exist`);
  const routed = new Map<string, string>();
  for (const z of given.forward_zones ?? []) {
    const zone = core.config["forward-zones"].get(z)?.zone ?? "";
    const other = routed.get(zone);
    if (other !== undefined) throw refuse("forward_zones", "duplicate_zone", `forward zones "${other}" and "${z}" both route "${zone}"`);
    routed.set(zone, z);
  }
  return { ...given, dns_name: dnsName };
}

/**
 * Deletes the bundles that trials on the profile created, once the trial ended and nothing else names them. One that a
 * person edited stays as an ordinary bundle, unless it is the one whose trial they just `ended`.
 */
function dropTrialBundles(core: Core, profile: string, ended?: string): string[] {
  const { bundles, profiles } = core.config;
  const active = profiles.get(profile)?.trial_bundles ?? [];
  const over = bundles.list().filter((b) => b.trial_profile === profile && !active.includes(b.id ?? ""));
  if (over.length === 0) return [];
  const named = new Set(allReferences(core).filter((r) => r.to[0] === "bundle").map((r) => r.to[1]));
  return over.flatMap((b) => {
    const id = b.id ?? "";
    if (!named.has(id) && (id === ended || core.areas.network.trials.unedited(id))) {
      bundles.remove(id);
      return [id];
    }
    bundles.save({ ...b, trial_profile: null });
    return [];
  });
}

const entity = entityRoutes("profiles", {
  check: checked,
  saved: (core, next, before) => {
    core.areas.network.trials.follow(next, before);
    if (before) dropTrialBundles(core, next.id ?? "");
    return undefined;
  },
  deleted: (core, gone) => {
    const { trials, unifi } = core.areas.network;
    trials.follow(undefined, gone);
    unifi.forgetProfile(gone.id ?? "");
    dropTrialBundles(core, gone.id ?? "");
    return undefined;
  },
});

// ---- Starting and ending a trial ----

interface Ended {
  query: { base_revision?: string; bundle_revision?: string };
  path: { id: string; bundle: string };
}

/** The profile as it is stored, unless it changed since it was read. */
function stored(core: Core, id: string, base: string | undefined): Profile {
  const p = found(core.config.profiles.intent(id) as Profile | undefined, "profile");
  if (base !== undefined && base !== core.config.profiles.revision(id)) {
    throw new Refusal(409, "intent_changed", "this profile changed since its settings were read: read it again and act on what it holds now");
  }
  return p;
}

function saveTrial(core: Core, next: Profile, { bundle, into, builds = [] }: { bundle: string; into?: string; builds?: string[] }): Schemas["TrialOutcome"] {
  const { profiles, bundles } = core.config;
  const id = next.id ?? "";
  const before = profiles.get(id);
  const saved = profiles.save(checked(core, next, before));
  core.areas.network.trials.follow(saved, before);
  const deleted = dropTrialBundles(core, id, bundle).includes(bundle);
  return {
    profile: id, bundle, into: into ?? null, deleted, revision: profiles.revision(id) ?? "", bundle_revision: bundles.revision(bundle) ?? null,
    effects: core.rollout.publish(builds),
  };
}

function startTrial(core: Core, id: string, feed: string, base: string | undefined): Schemas["TrialOutcome"] {
  const p = stored(core, id, base);
  const source = core.config.feeds.get(feed);
  if (!source) throw new Refusal(422, "invalid", `feed: no feed "${feed}"`);
  const started = core.areas.network.trials.all().length;
  const bundle = drawn(slugFromName(`trial-${feed}`, 52), `trial:${id}:${feed}:${started}`, 8);
  core.config.bundles.save({ id: bundle, name: source.name, purpose: "block", feeds: [{ feed }], trial_profile: id });
  core.areas.network.trials.made(bundle);
  return saveTrial(core, { ...p, trial_bundles: [...(p.trial_bundles ?? []), bundle] }, { bundle, builds: [bundle] });
}

/** The profile without the trial; refused where there is none, or where its bundle changed since it was read. */
function withoutTrial(core: Core, { path, query }: Ended): Profile {
  const p = stored(core, path.id, query.base_revision);
  if (!p.trial_bundles?.includes(path.bundle)) throw notFound(`trial of bundle "${path.bundle}" on profile "${path.id}"`);
  if (query.bundle_revision !== undefined && query.bundle_revision !== core.config.bundles.revision(path.bundle)) {
    throw new Refusal(409, "bundle_changed", `trial bundle "${path.bundle}" changed since it was read: read it again and act on what it holds now`);
  }
  return { ...p, trial_bundles: p.trial_bundles.filter((b) => b !== path.bundle) };
}

function promote(core: Core, call: Ended, into: string): Schemas["TrialOutcome"] {
  const next = withoutTrial(core, call);
  const { bundles } = core.config;
  const { bundle } = call.path;
  const target = bundles.get(into);
  if (!target || (target.purpose ?? "block") !== "block" || target.trial_profile || into === bundle) {
    throw new Refusal(422, "invalid", `into: "${into}" is not another block bundle, or is one a trial created`);
  }
  const missing = (bundles.get(bundle)?.feeds ?? []).filter((f) => !target.feeds?.some((t) => t.feed === f.feed));
  if (missing.length > 0) bundles.save({ ...target, feeds: [...(target.feeds ?? []), ...missing] });
  return saveTrial(core, next, { bundle, into, builds: missing.length > 0 ? [into] : [] });
}

function keep(core: Core, call: Ended): Schemas["TrialOutcome"] {
  const next = withoutTrial(core, call);
  const { bundle } = call.path;
  return saveTrial(core, { ...next, block: [...(next.block ?? []), bundle] }, { bundle });
}

function lookupScopes(core: Core, id: string): Schemas["ProfileLookupScopes"] {
  const p = found(core.config.profiles.get(id), "profile");
  return {
    profile: id,
    items: (p.lookup_providers ?? []).map((a) => {
      const provider = core.config["lookup-providers"].get(a.provider);
      const others = core.config.profiles.list().filter((x) => x.id !== id && x.lookup_providers?.some((l) => l.provider === a.provider));
      return {
        provider: a.provider ?? "", exists: provider !== undefined, timing: a.timing ?? "before_answer", effective_scope: effectiveScope(core, a),
        attachment_include_bundles: a.include_bundles ?? [], attachment_exclude_bundles: a.exclude_bundles ?? [],
        provider_exclude_bundles: provider?.scope?.exclude_bundles ?? [], shared_profiles: others.map((x) => x.id ?? ""),
      };
    }),
  };
}

export const profileRoutes = {
  ...entity,
  "GET /profiles/{id}/resolved": (core, { path }) => found(core.config.profiles.view(path.id), "profile"),
  "POST /profile-drafts/resolve": (core, { body }) => core.config.profiles.draft(body),
  "GET /profiles/{id}/lookup-scopes": (core, { path }) => lookupScopes(core, path.id),
  "POST /profiles/{id}/check-name": (core, { path, body }) => checkName(core, path.id, body),
  "POST /profiles/{id}/trials": (core, { path, query, body }) => startTrial(core, path.id, body.feed, query.base_revision),
  "DELETE /profiles/{id}/trials/{bundle}": (core, call) => saveTrial(core, withoutTrial(core, call), { bundle: call.path.bundle }),
  "POST /profiles/{id}/trials/{bundle}/promote": (core, call) => promote(core, call, call.body.into),
  "POST /profiles/{id}/trials/{bundle}/keep": (core, call) => keep(core, call),
} satisfies Partial<Routes>;
