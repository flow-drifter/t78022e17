// A lookup provider's overview: who asks it and when, whether its self-test passes, its state on
// core now, and the two actions (Test now, Flush cached verdicts) with their outcomes kept in place.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { EraserIcon, FlaskConicalIcon, RotateCwIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { Field } from "@/components/patterns/field";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { invalidateConfig, useEdges, useEntities } from "@/api/queries";
import type { LookupProviderDef, LookupProviderStatus, SelfTestView } from "@/api/types";
import { formatBytes, formatNumber, formatPercent, formatTime } from "@/lib/format";
import { LOOKUP_TIMING, SELF_TEST_RESULT, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { SELF_TEST_TONE, isReloading, profilesAsking, selfTestOf, useLookupStatus } from "./data";

const TRIGGER: Record<string, string> = { schedule: "its schedule", save: "a save of the provider", manual: "Test now" };
const STATE_WORDS: Record<string, string> = { suspect: "One failed test. A second failure raises an alert.", failing: "The failure was confirmed. A passing self-test clears the alert." };
const PROBLEM_TITLE: Record<string, string> = { wrong: "The last self-test got a wrong verdict", error: "The last self-test failed" };

/** What a self-test found, in a sentence. */
export function selfTestWords(v: Partial<SelfTestView>): string {
  const name = v.name ? ` of ${escapeControl(v.name)}` : "";
  if (v.result === "pass") return `The self-test${name} passed: the provider answered ${v.verdict ?? v.expect ?? "as expected"}.`;
  if (v.result === "wrong") return `The self-test${name} got a wrong verdict: ${v.verdict ?? "none"} where ${v.expect ?? "another"} was expected.`;
  // A wrong verdict earlier, since the last pass, may be cached although this test's call failed (core's `wrong_since_pass`).
  const earlier = v.wrong_since_pass ? " A test since the last pass got a wrong verdict, which may be cached: Flush cached verdicts has every name asked again." : "";
  const failed = v.result === "error";
  let outcome = failed ? "failed" : "got no verdict";
  if (v.why) {
    const why = escapeControl(v.why);
    outcome += failed ? ` (${why})` : `: ${why}`;
  }
  return `The self-test${name} ${outcome}.${earlier}`;
}

function selfTestNext(v: Partial<SelfTestView>): string | undefined {
  if (v.state === "suspect") {
    if (v.next_at) return `The five-minute confirmation is due ${formatTime(v.next_at)}. Use Test now to check sooner.`;
    return "Use Test now to check again.";
  }
  if (v.state === "failing") return v.next_at ? `${STATE_WORDS.failing} The next test is due ${formatTime(v.next_at)}.` : STATE_WORDS.failing;
  if (v.result === "pass") return "A pass clears any self-test alert for this provider.";
  return v.next_at ? "It is tested again on its schedule." : undefined;
}

/** Which profiles ask the provider, and whether the reply can change (terminology: lookup timing). */
export function AskedBy({ provider }: { provider: LookupProviderDef }) {
  const profiles = useEntities("profiles");
  if (profiles.data === undefined) return <Explain>{profiles.error ? "Which profiles ask this provider could not be read." : "Reading which profiles ask this provider…"}</Explain>;
  const uses = profilesAsking(provider.id ?? "", profiles.data);
  if (uses.length === 0)
    return (
      <AttentionCallout
        item={{
          tone: "info",
          title: "No profile asks this provider",
          effect: "It is configured and tests itself, but no query is checked with it until a profile attaches it.",
          action: { label: "Open profiles", link: (c, cls) => <Link to="/profiles" className={cls}>{c}</Link> },
        }}
      />
    );
  return (
    <PairBadges label="Asked by">
      {uses.map(({ profile, timing }) => (
        <PairBadge key={`${profile.id}-${timing}`} k={`${label(LOOKUP_TIMING, timing)} for`} to="/profiles/$profileId" params={{ profileId: profile.id ?? "" }} search={{ tab: "protection", step: "lookups" }} tone={timing === "before_answer" ? "neutral" : "observing"} mono>
          {profile.id}
        </PairBadge>
      ))}
    </PairBadges>
  );
}

function SelfTest({ value, module }: { value: unknown; module: unknown }) {
  const v = selfTestOf(value);
  const m = module && typeof module === "object" && !Array.isArray(module) ? (module as { name?: string; expect?: string; cron?: string }) : null;
  return (
    <Panel title="Self-test" description="Core asks the provider about a name whose verdict is known: on a schedule, when the provider is saved, and with Test now. A test never uses a cached verdict. Edges do not run it.">
      {!v ? (
        <Explain>No self-test has run yet.</Explain>
      ) : (
        <Facts
          items={[
            [
              "Result",
              <span className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={SELF_TEST_TONE[v.result ?? ""] ?? "neutral"}>{label(SELF_TEST_RESULT, v.result)}</StatusBadge>
                <TimeAgo value={v.at} className="text-small text-muted-foreground" />
              </span>,
            ],
            ...(v.state && v.state !== "ok" ? ([["Standing", <StatusText tone={v.state === "failing" ? "critical" : "attention"}>{STATE_WORDS[v.state] ?? escapeControl(v.state)}</StatusText>]] as [string, React.ReactNode][]) : []),
            ["Name tested", <SafeText mono>{v.name}</SafeText>],
            ["Expected verdict", escapeControl(v.expect ?? "Not stated")],
            ["Verdict got", v.verdict ? escapeControl(v.verdict) : "None"],
            ...(v.why ? ([[v.result === "error" ? "Why the call failed" : "Why there was none", <SafeText key="why">{v.why}</SafeText>]] as [string, React.ReactNode][]) : []),
            ...(v.reason ? ([["The provider's reason", <SafeText>{v.reason}</SafeText>]] as [string, React.ReactNode][]) : []),
            ...(v.detail !== undefined && v.detail !== null ? ([["The answer in detail", <JsonBlock value={v.detail} className="max-h-32" />]] as [string, React.ReactNode][]) : []),
            ["Started by", escapeControl(TRIGGER[v.trigger ?? ""] ?? v.trigger ?? "Not stated")],
            ["Next test", v.next_at ? <TimeAgo value={v.next_at} /> : "Not scheduled"],
          ]}
        />
      )}
      {m && (m.name || m.cron) && (
        <p className="mt-2 text-small text-muted-foreground">
          The test these settings give: <SafeText mono>{[m.name, m.expect ? `expects ${m.expect}` : null, m.cron ? `schedule ${m.cron}` : null].filter(Boolean).join(", ")}</SafeText>
        </p>
      )}
    </Panel>
  );
}

function Now({ s }: { s: LookupProviderStatus }) {
  const reasons = Object.entries(s.queue_by_reason);
  return (
    <>
      <Panel title="Now, on core" description="Core's own calls to the provider since core started: lookups after answering, retries and rechecks. What the edges do is under Activity.">
        <Facts
          items={[
            ["Circuit breaker", s.breaker === "closed" ? <StatusText tone="ok">Closed: the provider is asked</StatusText> : <StatusText tone="critical">Open: the provider is not asked for now</StatusText>],
            ["Paused by the provider", s.paused_until ? <StatusText tone="attention">Until <TimeAgo value={s.paused_until} />: it rejected requests</StatusText> : "No"],
            ["Calls", `${formatNumber(s.calls)}, of which ${formatNumber(s.errors)} failed (${formatNumber(s.timeouts)} of those timed out) and ${formatNumber(s.rejected)} were rejected`],
            ["Share that failed", s.error_rate === null || s.error_rate === undefined ? "Not known: no call yet" : formatPercent(s.error_rate)],
            ["Time to answer", s.latency_ms ? `Half within ${formatNumber(s.latency_ms.p50, 0)} ms, 99 % within ${formatNumber(s.latency_ms.p99, 0)} ms` : "Not known: no call yet"],
            ["Waiting on core", `${formatNumber(s.queue)}${reasons.length ? ` (${reasons.map(([k, n]) => `${escapeControl(k)} ${formatNumber(n)}`).join(", ")})` : ""}`],
          ]}
        />
      </Panel>
      <Panel title="Verdicts kept on core" description="Stored verdicts of the current generation. A flush starts a new generation: every edge and core then ask again.">
        <Facts
          items={[
            ["Generation", <Mono>{escapeControl(s.cache_generation)}</Mono>],
            ["Verdicts in use", formatNumber(s.verdicts)],
            ["Expired, kept as markers", formatNumber(s.tombstones)],
            ["Blocks kept for alerts", formatNumber(s.blocks)],
          ]}
        />
      </Panel>
      <Panel title="Verdicts sent to edges" description="For a profile that asks before answering, core publishes the verdicts it knows so an edge need not ask for each: a base and changes since.">
        {s.verdict_set ? (
          <Facts
            items={[
              ["Version", <Mono>{escapeControl(s.verdict_set.head.slice(0, 16))}</Mono>],
              ["Base", <>{formatNumber(s.verdict_set.base_records)} verdicts, <TimeAgo value={s.verdict_set.base_at} /></>],
              ["Changes since the base", formatNumber(s.verdict_set.seq)],
              ["Cost on an edge", `${formatNumber(s.verdict_set.overlay_entries)} entries, ${formatBytes(s.verdict_set.overlay_bytes)}`],
              ["Published", <TimeAgo value={s.verdict_set.published_at} />],
            ]}
          />
        ) : (
          <Explain>None published. That is so when no profile asks this provider before answering, when there are no verdicts yet, or while core's clock is not synchronised; core does not say which.</Explain>
        )}
      </Panel>
    </>
  );
}

/** Test now and Flush cached verdicts. Each says its scope, and its outcome stays here until dismissed. */
export function ProviderActions({ provider }: { provider: LookupProviderDef }) {
  const id = provider.id ?? "";
  const qc = useQueryClient();
  const edges = useEdges();
  const [scope, setScope] = React.useState<string>("__all");
  const [tested, setTested] = React.useState<SelfTestView | null>(null);
  const flushing = useOutcome();
  const test = useMutation({
    // Core runs one self-test with the saved settings and answers with the result (409 while its
    // lookup runtime is still loading them, 422 when the module names no self-test for them).
    mutationFn: () => unwrap(client.POST("/api/ui/v1/lookup-providers/{id}/test", { params: { path: { id } }, body: {} })),
    onMutate: () => setTested(null),
    onSuccess: (r) => {
      setTested(r);
      void qc.invalidateQueries({ queryKey: ["lookup-status", id] });
      invalidateConfig(qc, "lookup-providers");
    },
  });
  const edgeName = (edges.data ?? []).find((e) => e.id === scope);
  const where = scope === "__all" ? "every edge and core" : `the edge ${edgeName?.name || scope}`;
  const flush = () =>
    void flushing.run(
      {
        doing: `Flushing ${provider.name || id}'s cached verdicts on ${where}…`,
        done: (text: string) => text,
        failed: `The cached verdicts on ${where} were not flushed`,
      },
      async () => {
        if (scope === "__all") {
          const r = await unwrap(client.POST("/api/ui/v1/lookup-providers/{id}/flush", { params: { path: { id } }, body: {} }));
          invalidateConfig(qc, "lookup-providers");
          void qc.invalidateQueries({ queryKey: ["lookup-status", id] });
          return `Every edge and core start a new generation of verdicts (${r.cache_generation}): each name is asked about again. An offline edge follows when it reconnects.`;
        }
        await unwrap(client.POST("/api/ui/v1/edges/{id}/flush", { params: { path: { id: scope } }, body: { provider: id } }));
        void qc.invalidateQueries({ queryKey: ["edges"] });
        return `Asked ${where} to drop its in-memory verdicts of this provider. It does so when it next hears from core; the verdicts core published to it stay.`;
      },
    );
  return (
    <Panel title="Actions">
      <div className="space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <Button type="button" variant="outline" onClick={() => test.mutate()} disabled={test.isPending}>
            <FlaskConicalIcon /> {test.isPending ? "Testing…" : "Test now"}
          </Button>
          <span className="text-small text-muted-foreground">Runs the self-test once on core, with the saved settings.</span>
        </div>
        <div role="status" className="space-y-2">
          {tested && <StatusText tone={SELF_TEST_TONE[tested.result] ?? "attention"}>{selfTestWords(tested)} {selfTestNext(tested)}</StatusText>}
          {test.error && !isReloading(test.error) ? (
            <p className="text-body text-critical-foreground">
              The self-test did not run. <SafeText>{errorMessage(test.error)}</SafeText>
            </p>
          ) : null}
        </div>
        {isReloading(test.error) && (
          <div data-testid="test-now-reloading">
            <AttentionCallout
              item={{
                tone: "attention",
                title: "Core is still loading this provider's saved settings",
                effect: `The self-test did not run: core tests the provider as saved, and its lookups have not picked up the last save yet (${errorMessage(test.error)}).`,
                next: "This usually passes within seconds.",
              }}
              actions={
                <Button type="button" size="sm" variant="outline" onClick={() => test.mutate()} disabled={test.isPending}>
                  <RotateCwIcon /> Retry
                </Button>
              }
            />
          </div>
        )}
        <div className="flex flex-wrap items-end gap-3 border-t pt-3">
          <Field className="sm:w-72" label="Flush cached verdicts on" help="A flush makes the provider be asked again about every name. Verdicts are not lost for good; they are fetched again as queries come.">
            {(control) => (
              <IdSelect
                {...control}
                value={scope}
                onChange={(v) => setScope(v ?? "__all")}
                options={[{ value: "__all", label: "Every edge and core" }, ...(edges.data ?? []).map((e) => ({ value: e.id ?? "", label: `Only the edge ${e.name || e.id}` }))]}
                className="w-full sm:w-72"
              />
            )}
          </Field>
          <Button type="button" variant="outline" onClick={flush} disabled={flushing.busy}>
            <EraserIcon /> Flush on {scope === "__all" ? "every edge and core" : "this edge"}
          </Button>
        </div>
        <OutcomeNote outcome={flushing.outcome} onDismiss={flushing.clear} />
      </div>
    </Panel>
  );
}

export function LookupOverview({ provider, warnings }: { provider: LookupProviderDef; warnings: string[] }) {
  const id = provider.id ?? "";
  const st = useLookupStatus(id);
  const last = selfTestOf(st.data?.last_self_test ?? provider.last_self_test);
  return (
    <div className="space-y-4">
      {warnings.map((w) => (
        <AttentionCallout key={w} item={{ tone: "attention", title: "Lookups to this provider are not encrypted", effect: `${w} Anyone on the path between Picket and the provider can read which names are asked about.` }} />
      ))}
      {last && last.result !== "pass" && (
        <AttentionCallout
          item={{
            tone: last.state === "failing" || SELF_TEST_TONE[last.result ?? ""] === "critical" ? "critical" : "attention",
            title: PROBLEM_TITLE[last.result ?? ""] ?? "The last self-test got no verdict",
            effect: `${selfTestWords(last)} Profiles keep asking the provider; what happens to a query when it cannot answer is the provider's setting “When it cannot answer in time”.`,
            next: selfTestNext(last),
            since: last.at,
          }}
        />
      )}
      <Panel title="Who asks this provider">
        <AskedBy provider={provider} />
      </Panel>
      <ProviderActions provider={provider} />
      <QueryView query={st} what="This provider's status on core" rows={4}>
        {(s) => (
          <>
            <SelfTest value={s.last_self_test ?? provider.last_self_test} module={s.self_test} />
            <Now s={s} />
          </>
        )}
      </QueryView>
    </div>
  );
}
