import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import type {
  BundleDef,
  Explanation,
  FeedDef,
  ForwardZoneDef,
  LookupProviderDef,
  ProfileDef,
  UpstreamGroupDef,
} from "@/api/types";
import {
  bundlesToExplain,
  previewFromLists,
  validateDomainInput,
  type LookupScope,
  type Preview,
} from "@/features/check/preview";
import { effectiveScope } from "@/features/profiles/model";
import { escapeControl } from "@/lib/text";
import { Note, Section, State } from "../../console/primitives";

interface FormattedProfileDecision {
  label: string;
  tone: string;
  reason: string;
  notes: string[];
}

function buildLookupScopes(
  profile: ProfileDef,
  providers: readonly LookupProviderDef[],
): LookupScope[] {
  return (profile.lookup_providers ?? [])
    .filter((a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider))
    .map((a) => {
      const id = a.provider ?? "";
      const def = providers.find((p) => p.id === id);
      const scope = effectiveScope(
        {
          provider: id,
          timing: "before_answer",
          include_bundles: a.include_bundles ?? [],
          exclude_bundles: a.exclude_bundles ?? [],
        },
        def,
      );
      if (!scope) return { provider: id, skips: [], onlyIn: [], missing: true };
      return {
        provider: id,
        skips: scope.skips,
        onlyIn: scope.onlyIn,
        qtypes: def?.scope?.qtypes,
      };
    });
}

function decisiveMatchReason(
  bundleId: string,
  explanations: Record<string, Explanation | undefined>,
  bundles: readonly BundleDef[],
  feeds: readonly FeedDef[],
): string {
  const bundleName = bundles.find((b) => b.id === bundleId)?.name || bundleId;
  const hit = explanations[bundleId]?.matches.find((m) => m.role === "decisive");
  if (!hit) return `Matched ${escapeControl(bundleName)}.`;
  const feedName = feeds.find((f) => f.id === hit.feed)?.name || hit.feed;
  return `Matched ${escapeControl(feedName)} in ${escapeControl(bundleName)} (${escapeControl(hit.rule)}).`;
}

function staleBundlesNotice(preview: Preview, bundles: readonly BundleDef[]): string | undefined {
  const staleIds = Array.from(
    new Set(
      preview.steps
        .filter((s) => s.built === "differs" || s.built === "not_built")
        .map((s) => s.id),
    ),
  );
  if (staleIds.length === 0) return undefined;
  const names = staleIds.map((id) => escapeControl(bundles.find((b) => b.id === id)?.name || id));
  return `This check uses current feed entries for ${names.join(", ")}. Published bundle builds may differ until rebuilt.`;
}

function askedLookupsDetail(preview: Preview, providers: readonly LookupProviderDef[]): string | undefined {
  const asked = preview.steps
    .filter((s) => s.step === "lookup" && s.result === "asked")
    .map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
  if (asked.length === 0) return undefined;
  const noun = asked.length === 1 ? "provider" : "providers";
  return `Before-answer lookup ${noun} ${asked.join(", ")} will also be asked for a real query and can still block it.`;
}

function unknownLookupsDetail(preview: Preview, providers: readonly LookupProviderDef[]): string | undefined {
  const unknown = preview.steps
    .filter((s) => s.step === "lookup" && s.result === "unknown")
    .map((s) => escapeControl(providers.find((p) => p.id === s.id)?.name || s.id));
  if (unknown.length === 0) return undefined;
  const noun = unknown.length === 1 ? "provider" : "providers";
  return `Scope bundles for before-answer lookup ${noun} ${unknown.join(", ")} could not be checked; a real query may still be blocked by them.`;
}

function collectDecisionNotes(
  preview: Preview,
  bundles: readonly BundleDef[],
  providers: readonly LookupProviderDef[],
): string[] {
  const notes: string[] = [];
  const asked = askedLookupsDetail(preview, providers);
  if (asked) notes.push(asked);
  const unknownLookups = unknownLookupsDetail(preview, providers);
  if (unknownLookups) notes.push(unknownLookups);
  for (const caveat of preview.could_change) {
    if (
      caveat.includes("private-range address") ||
      caveat.includes("checks every answer")
    ) {
      notes.push(caveat);
    }
  }
  const stale = staleBundlesNotice(preview, bundles);
  if (stale) notes.push(stale);
  return notes;
}

function formatProfileDecision(params: {
  name: string;
  preview: Preview;
  explanations: Record<string, Explanation | undefined>;
  explainErrors: Record<string, string>;
  zones: readonly ForwardZoneDef[];
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
}): FormattedProfileDecision {
  const { name, preview, explanations, explainErrors, zones, groups, bundles, feeds, providers } = params;
  const bundleName = (id: string) => escapeControl(bundles.find((b) => b.id === id)?.name || id);
  const notes = collectDecisionNotes(preview, bundles, providers);
  const { decision, steps } = preview;

  switch (decision.kind) {
    case "local":
      return {
        label: "Local answer",
        tone: "blue",
        reason: `The edge answers ${escapeControl(name)} locally with ${decision.answer}.`,
        notes: [],
      };
    case "forward": {
      const zone = zones.find((z) => z.id === decision.zone);
      const zoneLabel = zone?.zone || steps.find((s) => s.step === "forward_zone")?.note || decision.zone;
      const groupId = decision.group ?? zone?.group ?? "";
      const groupLabel = groupId ? groups.find((g) => g.id === groupId)?.name || groupId : "its upstream group";
      return {
        label: "Forwarded",
        tone: "blue",
        reason: `Matches forward zone ${escapeControl(zoneLabel)} and routes to ${escapeControl(groupLabel)}.`,
        notes: [],
      };
    }
    case "allow":
      return {
        label: "Allowed",
        tone: "green",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes,
      };
    case "block":
      return {
        label: "Blocked",
        tone: "red",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes,
      };
    case "replace":
      return {
        label: decision.records ? "Rewritten" : "Refused",
        tone: decision.records ? "amber" : "red",
        reason: decisiveMatchReason(decision.bundle, explanations, bundles, feeds),
        notes,
      };
    case "unknown": {
      const err = explainErrors[decision.bundle];
      return {
        label: "Unknown",
        tone: "amber",
        reason: err
          ? `Could not check ${bundleName(decision.bundle)}: ${err}`
          : `Could not check ${bundleName(decision.bundle)}.`,
        notes,
      };
    }
    case "none": {
      if (decision.exception) {
        return {
          label: "Allowed",
          tone: "green",
          reason: `An exception in ${bundleName(decision.exception)} passes over that bundle; no other block bundle matched.`,
          notes,
        };
      }
      const trial = steps.find((s) => s.result === "would_block");
      return {
        label: "Allowed",
        tone: "green",
        reason: trial
          ? `${bundleName(trial.id)} is on trial and only monitors matches.`
          : "No blocking rule matched in this profile's saved lists.",
        notes,
      };
    }
  }
}

function prerequisiteError(params: {
  profile: ProfileDef;
  zonesPending: boolean;
  zonesError: unknown;
  providersPending: boolean;
  providersError: unknown;
}): string | null {
  const { profile, zonesPending, zonesError, providersPending, providersError } = params;
  const hasZones = (profile.forward_zones?.length ?? 0) > 0;
  if (hasZones && zonesError) return `Could not load forward zones: ${errorMessage(zonesError)}`;
  if (hasZones && zonesPending) return "Forward zones are still loading. Try again in a moment.";
  const hasBeforeLookups = (profile.lookup_providers ?? []).some(
    (a) => (a.timing ?? "before_answer") === "before_answer" && Boolean(a.provider),
  );
  if (hasBeforeLookups && providersError) return `Could not load lookup providers: ${errorMessage(providersError)}`;
  if (hasBeforeLookups && providersPending) return "Lookup providers are still loading. Try again in a moment.";
  return null;
}

async function explainSingleBundle(
  bundleId: string,
  name: string,
  signal: AbortSignal,
): Promise<{ explanation?: Explanation; missing?: boolean; error?: string }> {
  try {
    const explanation = await unwrap(
      client.GET("/api/ui/v1/bundles/{id}/explain", {
        params: { path: { id: bundleId }, query: { name, qtype: "A" } },
        signal,
      }),
    );
    return { explanation };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { missing: true };
    return { error: errorMessage(err) };
  }
}

async function explainProfileBundles(
  bundleIds: readonly string[],
  name: string,
  signal: AbortSignal,
  isCurrent: () => boolean,
): Promise<{
  explanations: Record<string, Explanation | undefined>;
  explainErrors: Record<string, string>;
  missing: string[];
} | null> {
  const explanations = Object.create(null) as Record<string, Explanation | undefined>;
  const explainErrors = Object.create(null) as Record<string, string>;
  const missing: string[] = [];

  for (const bundleId of bundleIds) {
    if (!isCurrent()) return null;
    const result = await explainSingleBundle(bundleId, name, signal);
    if (!isCurrent()) return null;
    if (result.explanation) explanations[bundleId] = result.explanation;
    else if (result.missing) missing.push(bundleId);
    else if (result.error) explainErrors[bundleId] = result.error;
  }

  return { explanations, explainErrors, missing };
}

export function ProfileCheckName({
  profile,
  zones,
  zonesPending,
  zonesError,
  groups,
  bundles,
  feeds,
  providers,
  providersPending,
  providersError,
}: Readonly<{
  profile: ProfileDef;
  zones: readonly ForwardZoneDef[];
  zonesPending: boolean;
  zonesError: unknown;
  groups: readonly UpstreamGroupDef[];
  bundles: readonly BundleDef[];
  feeds: readonly FeedDef[];
  providers: readonly LookupProviderDef[];
  providersPending: boolean;
  providersError: unknown;
}>) {
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [checked, setChecked] = useState<{
    name: string;
    snapshot: string;
    formatted: FormattedProfileDecision;
  } | null>(null);
  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const savedSnapshot = useMemo(
    () =>
      JSON.stringify({
        id: profile.id,
        forward_zones: profile.forward_zones ?? [],
        allow: profile.allow ?? [],
        block: profile.block ?? [],
        trial_bundles: profile.trial_bundles ?? [],
        lookup_providers: profile.lookup_providers ?? [],
        private_reverse: profile.private_reverse ?? null,
        response_checks: profile.response_checks ?? null,
        zones: zones.map((z) => [z.id, z.zone, z.group]),
        groups: groups.map((g) => [g.id, g.name]),
        providers: providers.map((p) => [p.id, p.name, p.scope]),
      }),
    [profile, zones, groups, providers],
  );

  useEffect(() => {
    return () => {
      reqIdRef.current += 1;
      abortRef.current?.abort();
    };
  }, []);

  async function runCheck(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    abortRef.current?.abort();
    const cleaned = validateDomainInput(input);
    if (!cleaned) {
      setError("Enter a valid domain name such as ads.example.net.");
      setChecked(null);
      return;
    }
    const prereq = prerequisiteError({
      profile,
      zonesPending,
      zonesError,
      providersPending,
      providersError,
    });
    if (prereq) {
      setError(prereq);
      setChecked(null);
      return;
    }

    const reqId = ++reqIdRef.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    setError("");

    try {
      const isCurrent = () => reqId === reqIdRef.current;
      const lookups = buildLookupScopes(profile, providers);
      const quick = previewFromLists(
        { name: cleaned, profile, forwardZones: [...zones], explanations: {}, qtype: "A" },
        lookups,
      );
      if (quick.decision.kind === "local" || quick.decision.kind === "forward") {
        const formatted = formatProfileDecision({
          name: cleaned,
          preview: quick,
          explanations: {},
          explainErrors: {},
          zones,
          groups,
          bundles,
          feeds,
          providers,
        });
        setChecked({ name: cleaned, snapshot: savedSnapshot, formatted });
        return;
      }

      const scopeBundleIds = lookups.flatMap((l) => [...l.skips, ...l.onlyIn.flat()]);
      const bundleIds = bundlesToExplain(profile, scopeBundleIds);
      const explained = await explainProfileBundles(bundleIds, cleaned, controller.signal, isCurrent);
      if (!explained) return;

      const preview = previewFromLists(
        {
          name: cleaned,
          profile,
          forwardZones: [...zones],
          explanations: explained.explanations,
          missing: explained.missing,
          qtype: "A",
        },
        lookups,
      );
      const formatted = formatProfileDecision({
        name: cleaned,
        preview,
        explanations: explained.explanations,
        explainErrors: explained.explainErrors,
        zones,
        groups,
        bundles,
        feeds,
        providers,
      });
      setChecked({ name: cleaned, snapshot: savedSnapshot, formatted });
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(errorMessage(err));
      setChecked(null);
    } finally {
      if (reqId === reqIdRef.current) setBusy(false);
    }
  }

  const normalizedInput = validateDomainInput(input);
  const active =
    checked && checked.snapshot === savedSnapshot && checked.name === normalizedInput
      ? checked.formatted
      : null;

  return (
    <Section title="Check a name" icon={Search}>
      <p>Check how this saved profile handles a domain name using its forward zones and current bundle lists.</p>
      <form className="profile-check" onSubmit={(e) => void runCheck(e)}>
        <input
          aria-label="Domain name"
          placeholder="ads.example.net"
          value={input}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(e) => {
            abortRef.current?.abort();
            reqIdRef.current += 1;
            setInput(e.target.value);
            setBusy(false);
            setError("");
            setChecked(null);
          }}
        />
        <button className="primary action" type="submit" disabled={busy}>
          {busy ? "Checking…" : "Check"}
        </button>
      </form>
      <output className="check-result">
        {error && <Note severity="warning">{error}</Note>}
        {active && (
          <>
            <State tone={active.tone}>{active.label}</State> {active.reason}
            {active.notes.map((note) => (
              <p key={note}>{note}</p>
            ))}
          </>
        )}
      </output>
    </Section>
  );
}
