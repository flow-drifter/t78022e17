// The parts of a bundle's overview beside its delivery and its feeds: the build a reader asked
// for, what the bundle holds, whether it holds a name, and trying it on a profile first.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { SearchIcon } from "lucide-react";
import { Field } from "@/components/patterns/field";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, Facts, Figure, Panel } from "@/components/patterns/page";
import { IdSelect } from "@/components/patterns/select";
import { StatusBadge, StatusText, type Tone } from "@/components/patterns/status";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { errorMessage } from "@/api/errors";
import { useEntities, useModifyEntity } from "@/api/queries";
import type { BundleDef, BundleDetail, Explanation } from "@/api/types";
import { formatBytes, formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { BROWSER_LIST_NOTE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "@/features/profiles/copy";
import { profileFollowKey } from "@/features/profiles/data";
import { endFollow, extractEffects, reserveFollow, startFollow } from "@/features/rollout/follow";
import { configBaseline, useEdgeStatuses } from "@/features/rollout/rollout";
import { buildRequestResult, stat, type BuildAsk, type BuildProgress, type useBundleBuild } from "./data";
import { profilesUsing } from "./delivery";

const took = (ms: number | null) => (ms === null ? "" : ` in ${formatSeconds(ms / 1000)}`);

/** True only when the current bundle status still reflects this failed request's own attempt. */
function failureShownInDelivery(ask: BuildAsk, d: BundleDetail | undefined, hasError: boolean): boolean {
  if (hasError || !d || d.building || d.status !== "failed") return false;
  if (!ask.requestId) return true;
  const res = buildRequestResult(ask.requestId, d, ask.answered);
  if (res?.kind !== "failed") return false;
  return d.attempt === undefined || d.attempt === res.attempt;
}

/** In words, what became of the build asked for. */
export function buildWords(p: BuildProgress, showDeliveryFailureHint = true): string {
  switch (p.state) {
    case "queued":
      return "Waiting for its turn";
    case "running":
      return "Building now";
    case "done":
      return `Finished${took(p.ms)}`;
    case "failed": {
      const base = p.ms === null ? "Failed" : `Failed after ${formatSeconds(p.ms / 1000)}`;
      return showDeliveryFailureHint ? `${base}. The reason is under Delivery to edges` : base;
    }
    case "superseded":
      return "Replaced by a newer build before it finished";
    case "replaced":
      return "Bundle was recreated; the earlier build outcome is no longer available";
    case "evicted":
      return "Completed earlier; its outcome is no longer retained";
    case "removed":
      return "Bundle was removed; its build outcome is no longer available";
  }
}

function buildProgressTone(state: BuildProgress["state"]): Tone {
  if (state === "failed") return "critical";
  if (state === "done") return "ok";
  if (state === "replaced" || state === "evicted" || state === "removed") return "neutral";
  return "info";
}

/** The build asked for with Build now, kept on the page until dismissed (DESIGN §6.13): never a toast. */
export function BuildNote({ build }: { build: ReturnType<typeof useBundleBuild> }) {
  if (build.refusal)
    return (
      <div role="alert" className="flex flex-wrap items-center gap-2 rounded-md border border-critical/40 bg-critical-surface p-3 text-body">
        <span className="font-medium text-critical-foreground">The build was not started.</span> <SafeText>{errorMessage(build.refusal)}</SafeText>
        <Button type="button" variant="ghost" size="sm" className="ml-auto" onClick={build.dismiss}>
          Dismiss
        </Button>
      </div>
    );
  if (!build.ask || !build.progress) return null;
  const p = build.progress;
  const showDeliveryFailureHint =
    p.state !== "failed" || failureShownInDelivery(build.ask, build.detail.data, Boolean(build.detail.error));
  const tone = buildProgressTone(p.state);
  return (
    <div role="status" aria-label="Build progress" className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 p-3 text-body">
      <span>
        Build asked for at {formatTime(build.ask.at)}
        {build.already ? " (one was already waiting)" : ""}:
      </span>
      <StatusText tone={tone}>{buildWords(p, showDeliveryFailureHint)}</StatusText>
      {(p.state === "done" ||
        p.state === "failed" ||
        p.state === "superseded" ||
        p.state === "replaced" ||
        p.state === "evicted" ||
        p.state === "removed") && (
        <Button type="button" variant="ghost" size="sm" className="ml-auto" onClick={build.dismiss}>
          Dismiss
        </Button>
      )}
    </div>
  );
}

/** What the built bundle holds, and the address of its browser list. */
export function BundleHolds({ bundle, d }: { bundle: BundleDef; d: BundleDetail }) {
  const s = d.stats;
  const block = (bundle.purpose ?? "block") === "block";
  const built = d.status !== "never" && !!d.built_at;
  return (
    <Panel title="What the built bundle holds" description={built ? `As of the last build, ${formatTime(d.built_at)}.` : "It has not been built yet, so there is nothing to count."}>
      <div className="space-y-3">
        {block && built && (
          <div className="grid gap-3 sm:grid-cols-3">
            <Figure label="Entries in memory" value={formatNumber(stat(s, "hot_keys"))} hint={formatBytes(stat(s, "hot_bytes"))} />
            <Figure label="Entries on disk" value={formatNumber(stat(s, "cold_keys"))} hint={`${formatBytes(stat(s, "cold_page_bytes"))} of pages`} />
            <Figure label="Memory on each edge" value={formatBytes(stat(s, "edge_mem_bytes"))} hint={bundle.hot_max_mib ? `Memory cap ${bundle.hot_max_mib} MiB` : "No memory cap"} />
          </div>
        )}
        <Facts
          items={[
            ["Version", d.head ? <Mono>{d.head.slice(0, 16)}</Mono> : block || bundle.purpose === "allow" ? "None yet" : "Not delivered to edges"],
            ["Open alerts", d.open_alerts > 0 ? <StatusText tone="attention">{d.open_alerts} — see Safety findings</StatusText> : "None"],
            ...(d.browser_list
              ? ([
                  [
                    "Browser list",
                    <span className="space-y-1">
                      <CopyValue value={`${window.location.origin}${d.browser_list}`} label={`Copy the browser-list address of ${bundle.id}`} />
                      <span className="block text-small text-muted-foreground">The bundle's browser rules, for a content blocker. {BROWSER_LIST_NOTE}</span>
                    </span>,
                  ],
                ] as [React.ReactNode, React.ReactNode][])
              : []),
          ]}
        />
      </div>
    </Panel>
  );
}

const OUTCOME_WORDS: Record<string, { text: string; tone: "ok" | "attention" | "neutral" | "info" }> = {
  none: { text: "No rule of this bundle matches it", tone: "neutral" },
  block: { text: "This bundle's rules block it", tone: "attention" },
  exception: { text: "A rule of this bundle exempts it from this bundle's blocks", tone: "info" },
  allow: { text: "This bundle's rules allow it", tone: "ok" },
  in_scope: { text: "It is in this bundle's scope", tone: "info" },
};
const ROLE_WORDS: Record<string, string> = { decisive: "Decides", also_matched: "Also matches", overridden: "Overridden" };

/**
 * Whether the bundle holds a name, and by which rule of which feed. Checking why a query was
 * answered as it was, across a whole profile, is Check a name's job (Investigate); this asks one
 * bundle about one name.
 */
export function FindName({ id }: { id: string }) {
  const [name, setName] = React.useState("");
  const [qtype, setQtype] = React.useState("A");
  const [clientIp, setClientIp] = React.useState("");
  const [asked, setAsked] = React.useState("");
  const m = useMutation({
    mutationFn: (q: { name: string; qtype: string; source_addr: string }) => unwrap(client.GET("/api/ui/v1/bundles/{id}/explain", { params: { path: { id }, query: { name: q.name, qtype: q.qtype || undefined, source_addr: q.source_addr || undefined } } })),
  });
  const result: Explanation | undefined = m.data;
  const outcome = result ? (typeof result.outcome === "string" ? (OUTCOME_WORDS[result.outcome] ?? { text: result.outcome.replace(/_/g, " "), tone: "info" as const }) : { text: "Its rules answer it with a rewrite", tone: "info" as const }) : null;
  return (
    <Panel title="Find a name in this bundle" description="How this bundle's rules decide a name or an address, by the feeds as they stand now. The version edges run may be older: see Delivery to edges.">
      <form
        aria-label="Find a name in this bundle"
        className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1.5fr)_auto] sm:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          if (!name.trim()) return;
          setAsked(name.trim());
          m.mutate({ name: name.trim(), qtype: qtype.trim(), source_addr: clientIp.trim() });
        }}
      >
        <Field label="Name or address">{(c) => <Input {...c} value={name} onChange={(e) => setName(e.target.value)} className="font-mono" placeholder="ads.example.com" autoComplete="off" />}</Field>
        <Field label="Query type">{(c) => <Input {...c} value={qtype} onChange={(e) => setQtype(e.target.value)} className="font-mono" autoComplete="off" />}</Field>
        <Field label="Device address (optional)">{(c) => <Input {...c} value={clientIp} onChange={(e) => setClientIp(e.target.value)} className="font-mono" placeholder="192.168.1.20" autoComplete="off" />}</Field>
        <Button type="submit" disabled={!name.trim() || m.isPending}>
          <SearchIcon /> {m.isPending ? "Finding…" : "Find"}
        </Button>
      </form>
      <p className="mt-1.5 text-small text-muted-foreground">The device address matters only for rules written for one device.</p>
      <div role="status" className="mt-3 space-y-3">
        {m.error ? (
          <p className="text-body text-critical-foreground">
            The name could not be checked. <SafeText>{errorMessage(m.error)}</SafeText>
          </p>
        ) : null}
        {result && outcome && !m.isPending && (
          <>
            <p className="flex flex-wrap items-center gap-2 text-body">
              <Mono>{asked}</Mono>
              <StatusText tone={outcome.tone}>{outcome.text}</StatusText>
              {result.step && <span className="text-small text-muted-foreground">(decided at: {escapeControl(result.step.replace(/_/g, " "))})</span>}
            </p>
            {typeof result.outcome !== "string" && <JsonBlock value={result.outcome} className="max-h-32" />}
            {result.matches.length > 0 && (
              <ul aria-label="Matching rules" className="divide-y rounded-md border text-body">
                {result.matches.map((x, i) => (
                  <li key={i} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2">
                    <StatusBadge tone={x.role === "decisive" ? "info" : "neutral"}>{ROLE_WORDS[String(x.role)] ?? escapeControl(String(x.role).replace(/_/g, " "))}</StatusBadge>
                    <SafeText mono>{x.rule}</SafeText>
                    <span className="text-small text-muted-foreground">
                      in{" "}
                      <Link to="/feeds/$feedId" params={{ feedId: x.feed }} className="font-mono underline underline-offset-2">
                        {escapeControl(x.feed)}
                      </Link>
                      {x.line !== null && x.line !== undefined ? `, line ${x.line}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}

/**
 * Trying a block bundle on a profile first (#129): a trial counts what the bundle would have
 * blocked for that profile's devices and blocks nothing. The profile is written right away, as
 * its own purpose with its own outcome.
 */
export function TryOnProfile({ bundle }: { bundle: BundleDef }) {
  const id = bundle.id ?? "";
  const profiles = useEntities("profiles");
  const edges = useEdgeStatuses();
  const modify = useModifyEntity("profiles");
  const purpose = useOutcome();
  const [picked, setPicked] = React.useState<string | null>(null);
  const [started, setStarted] = React.useState<string | null>(null);
  if ((bundle.purpose ?? "block") !== "block") return null;
  const using = new Set(profiles.data ? profilesUsing(id, profiles.data).map((u) => u.profile.id ?? "") : []);
  const free = (profiles.data ?? []).filter((p) => !using.has(p.id ?? ""));
  return (
    <Panel title="Try it on a profile first" description="A trial counts what this bundle would have blocked for a profile's devices, and blocks nothing. Its results are on the trial's page, where it can be enforced or ended.">
      {profiles.data === undefined ? (
        <Explain>{profiles.error ? "The profiles could not be read, so a trial cannot be started from here." : "Reading the profiles…"}</Explain>
      ) : free.length === 0 ? (
        <Explain>Every profile already blocks with this bundle or has it on trial.</Explain>
      ) : (
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Profile" className="min-w-56">
            {(c) => <IdSelect {...c} value={picked} onChange={setPicked} options={free.map((p) => ({ value: p.id ?? "", label: p.name && p.name !== p.id ? `${p.name} (${p.id})` : (p.id ?? "") }))} nullable noneLabel="Choose a profile" />}
          </Field>
          <Button
            type="button"
            variant="outline"
            disabled={!picked || purpose.busy}
            onClick={() => {
              const profile = picked ?? "";
              const key = profileFollowKey(profile);
              const baseline = configBaseline(edges);
              const since = Date.now();
              const followId = reserveFollow(key);
              void purpose
                .run({ doing: `Starting the trial on ${profile}…`, done: `Trial started on ${profile}. It counts once the profile's edges apply the change.`, failed: `The trial was not started on ${profile}` }, () =>
                  modify.mutateAsync({ id: profile, change: (p) => ((p.trial_bundles ?? []).includes(id) ? null : { ...p, trial_bundles: [...(p.trial_bundles ?? []), id] }) }),
                )
                .then((ok) => {
                  if (!ok) {
                    endFollow(key, followId);
                    if (ok === null) {
                      setStarted(profile);
                      setPicked(null);
                    }
                    return;
                  }
                  const effects = extractEffects(ok);
                  startFollow(key, { what: `Trial of ${id} started`, since, baseline, effects }, followId);
                  setStarted(profile);
                  setPicked(null);
                });
            }}
          >
            Start a trial
          </Button>
        </div>
      )}
      <OutcomeNote outcome={purpose.outcome} onDismiss={purpose.clear} className="mt-3" />
      {started && (
        <p className="mt-2 text-body">
          <Link to="/profiles/$profileId/trials/$bundleId" params={{ profileId: started, bundleId: id }} className="underline underline-offset-2">
            Open the trial's results on {escapeControl(started)}
          </Link>
        </p>
      )}
    </Panel>
  );
}
