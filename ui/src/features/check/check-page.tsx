// Check a name: what a profile's lists say about a name today, as one statement and then step by
// step in the order an edge consults them. Core has no query preview yet (API-NEEDS A-16, #183):
// the page asks each bundle (`GET bundles/{id}/explain`) and composes the answers (preview.ts),
// and says what a device's real reply can differ by. Nothing here is a decision an edge made.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { SearchIcon } from "lucide-react";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { ModeBadge, StatusText, TONE_SURFACE, type Tone } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useBundleStatuses, useEntities } from "@/api/queries";
import { ApiError, NO_SUCH_ENDPOINT, errorMessage } from "@/api/errors";
import type { ClientDef, Explanation, ProfileDef } from "@/api/types";
import { isIpAddress } from "@/features/network/addresses";
import { effectiveScope } from "@/features/profiles/model";
import { fetchExplain } from "@/features/queries/explain";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";
import { bundlesToExplain, headline, isAddress, outcomeName, previewFromLists, wireName, type LookupScope, type Preview, type PreviewStep } from "./preview";
import { QTYPES, type CheckSearch } from "./search";

const STEP: Record<PreviewStep["step"], string> = {
  special_name: "Special name",
  forward_zone: "Forward zone",
  allow_bundle: "Allow bundle",
  block_bundle: "Block bundle",
  trial_bundle: "Bundle on trial",
  lookup: "Lookup provider",
};

/** What a step found, in a few words. */
function stepWords(s: PreviewStep): { tone: Tone; text: string } {
  const o = outcomeName(s.outcome);
  switch (s.result) {
    case "decides":
      if (s.step === "special_name") return { tone: "info", text: "Answered by the edge itself" };
      if (s.step === "forward_zone") return { tone: "info", text: "The name is sent here" };
      if (s.step === "allow_bundle") return { tone: "ok", text: "An allow rule matches" };
      return o === "block" ? { tone: "critical", text: "A block rule matches" } : { tone: "info", text: "A rule replaces the answer" };
    case "exception":
      return { tone: "info", text: "An exception rule matches" };
    case "would_block":
      return { tone: "observing", text: "Would block" };
    case "skipped":
      return { tone: "neutral", text: "Not consulted" };
    case "asked":
      return { tone: "info", text: "Asked for a real request" };
    case "unknown":
      return { tone: "attention", text: "Could not be checked" };
    default:
      return { tone: "neutral", text: o === "none" || s.outcome === undefined ? "No rule matches" : `No deciding rule (${o.replace(/_/g, " ")})` };
  }
}

const BUILT: Record<string, string> = {
  same: "The built version holds this content.",
  differs: "Its feeds changed since the bundle was built: the built version does not hold this content yet.",
  not_built: "The bundle has not been built: no edge has it.",
  unknown: "Whether the built version holds this content is not known.",
};

const DECISION_TONE: Record<Preview["decision"]["kind"], keyof typeof TONE_SURFACE> = { local: "info", forward: "info", allow: "ok", block: "critical", replace: "info", none: "neutral", unknown: "attention" };

export function CheckNamePage() {
  const search: CheckSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const profiles = useEntities("profiles");
  const clients = useEntities("clients");
  const [name, setName] = React.useState(search.name ?? "");
  const [qtype, setQtype] = React.useState(search.qtype ?? "A");
  const [profile, setProfile] = React.useState<string | null>(search.profile ?? null);
  const [clientName, setClientName] = React.useState<string | null>(search.client ?? null);
  const [source, setSource] = React.useState(search.address ?? "");
  // The form follows the URL (a link, Back), and the URL follows the form on Check.
  const urlKey = `${search.name ?? ""}\n${search.qtype ?? ""}\n${search.profile ?? ""}\n${search.client ?? ""}\n${search.address ?? ""}`;
  const [at, setAt] = React.useState(urlKey);
  if (at !== urlKey) {
    setAt(urlKey);
    setName(search.name ?? "");
    setQtype(search.qtype ?? "A");
    setProfile(search.profile ?? null);
    setClientName(search.client ?? null);
    setSource(search.address ?? "");
  }
  const sourceProblem = source.trim() && !isIpAddress(source.trim()) ? "This is not an address." : null;
  const address = isAddress(name);
  const wire = address ? null : wireName(name);
  const problem = !name.trim() ? null : address ? "This is an address. Lists are checked here by the name a device asks for; an address is matched only inside an answer." : wire === null ? "This is not a name a device can ask for." : null;
  const submit = (e: React.SubmitEvent) => {
    e.preventDefault();
    if (!wire || !profile || sourceProblem) return;
    void navigate({ to: "/check", search: { name: wire, qtype: qtype === "A" ? undefined : qtype, profile, client: clientName ?? undefined, address: source.trim() || undefined } });
  };
  // A client entry chooses the profile it names, and its name and tags go to rules that ask for them.
  const pickClient = (v: string | null) => {
    setClientName(v);
    const p = (clients.data ?? []).find((c) => c.name === v)?.profile;
    if (p) setProfile(p);
  };
  const asked = search.name && search.profile && !isAddress(search.name) ? { name: search.name, qtype: search.qtype ?? "A", profile: search.profile } : null;
  const chosen = asked ? (profiles.data ?? []).find((p) => p.id === asked.profile) : undefined;
  const client = search.client ? (clients.data ?? []).find((c) => c.name === search.client) : undefined;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Check a name"
        description="What a profile's lists say about a name, as the lists stand today. Nothing is sent to a device, a resolver or a lookup provider, and nothing is changed."
      />
      <Panel>
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3" aria-label="Check a name">
          <div className="min-w-0 flex-1 basis-64 space-y-1.5">
            <Label htmlFor="check-name">Name</Label>
            <Input id="check-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="ads.example.com" className="font-mono" autoComplete="off" spellCheck={false} aria-invalid={problem ? true : undefined} aria-describedby={problem ? "check-name-problem" : undefined} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="check-qtype">Type</Label>
            <Select value={qtype} onValueChange={setQtype}>
              <SelectTrigger id="check-qtype" aria-label="Type" className="w-28 min-w-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {[...new Set([...QTYPES, qtype])].map((t) => (
                  <SelectItem key={t} value={t}>
                    {t}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="min-w-0 basis-56 space-y-1.5">
            <Label htmlFor="check-profile">Profile</Label>
            <IdSelect id="check-profile" value={profile} onChange={setProfile} options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.name ? `${p.name} (${p.id})` : p.id }))} />
          </div>
          <div className="min-w-0 basis-56 space-y-1.5">
            <Label htmlFor="check-client">As the client entry (optional)</Label>
            <IdSelect id="check-client" value={clientName} onChange={pickClient} nullable noneLabel="No client entry" options={(clients.data ?? []).map((c) => ({ value: c.name ?? "" }))} />
          </div>
          <div className="min-w-0 basis-48 space-y-1.5">
            <Label htmlFor="check-source">From the address (optional)</Label>
            <Input id="check-source" value={source} onChange={(e) => setSource(e.target.value)} placeholder="192.168.1.50" className="font-mono" autoComplete="off" spellCheck={false} aria-invalid={sourceProblem ? true : undefined} aria-describedby={sourceProblem ? "check-source-problem" : undefined} />
          </div>
          <Button type="submit" disabled={!wire || !profile || !!sourceProblem}>
            <SearchIcon /> Check
          </Button>
        </form>
        {problem && (
          <p id="check-name-problem" role="alert" className="mt-2 text-small text-critical-foreground">
            {problem}
          </p>
        )}
        {sourceProblem && (
          <p id="check-source-problem" role="alert" className="mt-2 text-small text-critical-foreground">
            {sourceProblem}
          </p>
        )}
        {wire && wire !== name.trim().replace(/\.$/, "").toLowerCase() && (
          <p className="mt-2 text-small text-muted-foreground">
            Checked as <SafeText mono>{wire}</SafeText>, the form the name has in a DNS request.
          </p>
        )}
        <p className="mt-2 text-small text-muted-foreground">A few rules apply only to a named client entry, its tags, or a source address or range; choose the entry and give the address to have them count. The entry also fills in its profile.</p>
        {profiles.error && (
          <p role="alert" className="mt-2 text-small text-critical-foreground">
            The profiles could not be read: {errorMessage(profiles.error)}
          </p>
        )}
      </Panel>
      {!asked ? (
        <Empty title="Enter a name and choose a profile.">A device&apos;s profile is on its page under Devices; a blocked request&apos;s page links here with both filled in.</Empty>
      ) : profiles.data === undefined ? (
        profiles.error ? (
          <ErrorState error={profiles.error} onRetry={() => void profiles.refetch()} />
        ) : (
          <LoadingState rows={4} />
        )
      ) : !chosen ? (
        <Empty title={`There is no profile ${escapeControl(asked.profile)}.`}>Choose one of the profiles above.</Empty>
      ) : (
        <Result name={asked.name} qtype={asked.qtype} profile={chosen} client={client} address={search.address} />
      )}
    </div>
  );
}

type Answers = Record<string, Explanation | { error: unknown }>;

function Result({ name, qtype, profile, client, address }: { name: string; qtype: string; profile: ProfileDef; client: ClientDef | undefined; address: string | undefined }) {
  const zones = useEntities("forward-zones");
  const providers = useEntities("lookup-providers");
  const statuses = useBundleStatuses();
  // Only lookups that run before the reply can change it; each one's scope is the provider's and the attachment's together.
  const lookups: LookupScope[] | null = providers.data
    ? (profile.lookup_providers ?? [])
        .filter((a) => (a.timing ?? "before_answer") === "before_answer" && a.provider)
        .map((a) => {
          const def = providers.data.find((p) => p.id === a.provider);
          const s = effectiveScope({ provider: a.provider ?? "", timing: a.timing ?? "before_answer", include_bundles: a.include_bundles ?? [], exclude_bundles: a.exclude_bundles ?? [] }, def);
          // A provider that does not exist is not asked; one that does is called only for its scope's query types (an empty list: for none).
          return s ? { provider: a.provider ?? "", skips: s.skips, onlyIn: s.onlyIn, qtypes: def?.scope?.qtypes } : { provider: a.provider ?? "", skips: [], onlyIn: [], missing: true };
        })
    : null;
  const bundles = bundlesToExplain(profile, (lookups ?? []).flatMap((l) => [...l.skips, ...l.onlyIn.flat()]));
  const tags = (client?.tags ?? []).join(",");
  // One bundle at a time: each Explain reads up to 200,000 pattern rules. For the same reason the
  // answers are read once per check, not again on every return to the window: "Check again" asks anew.
  const answers = useQuery({
    queryKey: ["bundle-explain", name, qtype, client?.name ?? "", tags, address ?? "", bundles],
    enabled: lookups !== null,
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    queryFn: async ({ signal }): Promise<Answers> => {
      const out: Answers = {};
      for (const b of bundles) {
        try {
          out[b] = await fetchExplain(b, name, qtype, signal, { sourceAddr: address, client: client?.name, tags: tags || undefined });
        } catch (error) {
          if (signal.aborted) throw error;
          out[b] = { error };
        }
      }
      return out;
    },
  });
  const profileName = profile.name || profile.id || "";
  if (zones.data === undefined || answers.data === undefined || lookups === null) {
    const error = zones.error ?? providers.error ?? answers.error;
    const asking = `Asking each of the profile's ${bundles.length} bundles, one at a time…`;
    return (
      <>
        {/* The same element holds the result's statement once it is there, so the statement is announced when it arrives. */}
        <p role="status" className="sr-only">
          {error ? "" : asking}
        </p>
        {error ? (
          <ErrorState error={error} onRetry={() => void (zones.error ? zones.refetch() : providers.error ? providers.refetch() : answers.refetch())} />
        ) : (
          <div className="space-y-2">
            <p className="text-small text-muted-foreground" aria-hidden>
              {asking}
            </p>
            <LoadingState rows={3} />
          </div>
        )}
      </>
    );
  }
  const explanations: Record<string, Explanation | undefined> = {};
  const errors: Record<string, unknown> = {};
  const missing: string[] = [];
  for (const [b, a] of Object.entries(answers.data)) {
    // A bundle the profile still names that no longer exists (core's 404 for the bundle, not for the path): the edge skips it, so it is not "unknown".
    if ("error" in a && a.error instanceof ApiError && a.error.status === 404 && a.error.message !== NO_SUCH_ENDPOINT) missing.push(b);
    else if ("error" in a) errors[b] = a.error;
    else explanations[b] = a;
  }
  const byBundle = Object.fromEntries((statuses.data ?? []).map((s) => [s.bundle, s]));
  const preview = previewFromLists({ name, profile, forwardZones: zones.data, explanations, statuses: statuses.data ? byBundle : undefined, missing, qtype, sourceAddress: !!address }, lookups);
  const said = headline(preview, name, profileName);
  return (
    <>
      <p role="status" className="sr-only">
        {said}
      </p>
      <section aria-label="What the lists say" data-slot="check-headline" data-decision={preview.decision.kind} className={cn("space-y-2 rounded-lg border p-3", TONE_SURFACE[DECISION_TONE[preview.decision.kind]])}>
        <p className="text-body font-medium text-foreground">{escapeControl(said)}</p>
        <p className="text-small text-foreground/80">
          About the lists as they stand now, for{" "}
          <Link to="/profiles/$profileId" params={{ profileId: profile.id ?? "" }} className="underline underline-offset-2">
            <SafeText>{profileName}</SafeText>
          </Link>
          {client ? (
            <>
              {" "}
              and the client entry <SafeText mono>{client.name}</SafeText>
            </>
          ) : null}
          , type {escapeControl(qtype)}
          {address ? (
            <>
              , from <SafeText mono>{address}</SafeText>
            </>
          ) : null}
          . Not a reply any device got: see below for what can differ.
        </p>
        {answers.isFetching && <p className="text-small text-foreground/80">Checking again…</p>}
      </section>
      <Panel title="Step by step" description="In the order an edge consults them. The first step that decides ends it; later ones are not consulted.">
        <ol className="space-y-2" aria-label="Steps">
          {preview.steps.map((s, i) => {
            const w = stepWords(s);
            return (
              <li key={`${s.step}/${s.id}`} className="rounded-md border p-3" data-step={s.step} data-result={s.result}>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="text-small text-muted-foreground">
                    {i + 1}. {STEP[s.step]}
                  </span>
                  {s.step === "special_name" ? (
                    <SafeText mono>{s.id}</SafeText>
                  ) : s.step === "forward_zone" ? (
                    <span className="font-medium">
                      <SafeText>{s.id}</SafeText> {s.note && <span className="font-normal text-muted-foreground">({escapeControl(s.note)})</span>}
                    </span>
                  ) : s.step === "lookup" ? (
                    <Link to="/lookup-providers/$providerId" params={{ providerId: s.id }} className="font-medium underline underline-offset-2">
                      <SafeText>{s.id}</SafeText>
                    </Link>
                  ) : (
                    <Link to="/bundles/$bundleId" params={{ bundleId: s.id }} className="font-medium underline underline-offset-2">
                      <SafeText>{s.id}</SafeText>
                    </Link>
                  )}
                  {s.step === "trial_bundle" && <ModeBadge mode="observing" />}
                  <StatusText tone={w.tone}>{w.text}</StatusText>
                </div>
                {s.note && s.step !== "forward_zone" && <p className="mt-1 text-small text-muted-foreground">{escapeControl(s.note)}</p>}
                {s.result === "unknown" && errors[s.id] !== undefined && <p className="mt-1 text-small text-critical-foreground">{errorMessage(errors[s.id])}</p>}
                {s.matches && s.matches.length > 0 && s.result !== "skipped" && (
                  <ul className="mt-2 space-y-1 text-small" aria-label={`Matching rules in ${s.id}`}>
                    {s.matches.map((m, k) => (
                      <li key={k} className="flex flex-wrap items-baseline gap-x-2">
                        <Link to="/feeds/$feedId" params={{ feedId: m.feed }} className="underline underline-offset-2">
                          <SafeText>{m.feed}</SafeText>
                        </Link>
                        <span className="min-w-0 [overflow-wrap:anywhere]">
                          <SafeText mono>{m.rule}</SafeText>
                        </span>
                        {m.line !== null && m.line !== undefined && <span className="text-muted-foreground">line {m.line}</span>}
                      </li>
                    ))}
                  </ul>
                )}
                {s.built && s.result !== "skipped" && <p className="mt-1 text-small text-muted-foreground">{BUILT[s.built]}</p>}
              </li>
            );
          })}
          {preview.steps.length === 0 && <li className="text-body text-muted-foreground">This profile uses no bundle, forward zone or lookup provider: no list decides any name for it.</li>}
        </ol>
        {Object.keys(errors).length > 0 && (
          <Button size="sm" variant="outline" className="mt-3" onClick={() => void answers.refetch()} disabled={answers.isFetching}>
            Check again
          </Button>
        )}
      </Panel>
      {preview.could_change.length > 0 && (
        <Panel title="What a device's reply can differ by" description="Until core can preview a whole request, this is what the lists say about the name, not the reply a device gets.">
          <ul className="list-disc space-y-1 pl-5 text-body">
            {preview.could_change.map((c, i) => (
              <li key={i}>{escapeControl(c)}</li>
            ))}
          </ul>
          <Explain className="mt-3">
            What happened to a real request is on its page under{" "}
            <Link to="/queries" search={{ name, match: "exact" }} className="underline underline-offset-2">
              Queries for this name
            </Link>
            : the decision the edge made, with the lists it had then. Which profile a device gets, and why, is on its page under{" "}
            <Link to="/devices" className="underline underline-offset-2">
              Devices
            </Link>
            .
          </Explain>
        </Panel>
      )}
    </>
  );
}
