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
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { client, unwrap } from "@/api/http";
import { errorMessage } from "@/api/errors";
import { useIdentity, useEntities, useModifyEntity } from "@/api/queries";
import type { BundleDef, BundleDetail, Explanation } from "@/api/types";
import { formatBytes, formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { BROWSER_LIST_NOTE } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "@/features/profiles/copy";
import { profileFollowKey } from "@/features/profiles/data";
import { endFollow, followEffects } from "@/features/rollout/follow";
import { followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { stat, type BuildProgress, type useBundleBuild } from "./data";
import { profilesUsing } from "./delivery";

const took = (ms: number | null) => (ms === null ? "" : ` in ${formatSeconds(ms / 1000)}`);

/** In words, what became of the build asked for. */
export function buildWords(p: BuildProgress): string {
  switch (p.state) {
    case "queued":
      return "Waiting for its turn";
    case "running":
      return "Building now";
    case "done":
      return `Finished${took(p.ms)}`;
    case "failed":
      return "Failed. The reason is under Delivery to edges";
  }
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
  const tone = p.state === "failed" ? "critical" : p.state === "done" ? "ok" : "info";
  return (
    <div role="status" aria-label="Build progress" className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 p-3 text-body">
      <span>
        Build asked for at {formatTime(build.ask.at)}
        {build.already ? " (one was already waiting)" : ""}:
      </span>
      <StatusText tone={tone}>{buildWords(p)}</StatusText>
      {(p.state === "done" || p.state === "failed") && (
        <Button type="button" variant="ghost" size="sm" className="ml-auto" onClick={build.dismiss}>
          Dismiss
        </Button>
      )}
    </div>
  );
}

function downloadLink(downloads: string | null | undefined, path: string, label: string) {
  return downloads ? <CopyValue value={`${downloads}${path}`} label={label} /> : "Download address unavailable";
}

function formatSuricataStats(st: NonNullable<BundleDetail["suricata_rules_stats"]>): string {
  const omitted = st.omitted_rich + st.omitted_rich_ips + st.omitted_patterns + st.omitted_by_pattern + st.omitted_ip_runs + st.omitted_ip_cidrs;
  const notes: string[] = [];
  if (st.narrowed_subtrees > 0) notes.push(`${formatNumber(st.narrowed_subtrees)} narrowed subtrees`);
  if (omitted > 0) notes.push(`${formatNumber(omitted)} omitted entries`);
  const noteSuffix = notes.length > 0 ? `; ${notes.join(", ")}` : "";
  return ` ${formatNumber(st.rules)} rules (${formatNumber(st.exact_domains + st.subs_domains + st.subs_only_domains)} domains, ${formatNumber(st.ipv4_cidrs + st.ipv6_cidrs)} IP CIDRs; SIDs ${st.base_sid}–${st.end_sid}${noteSuffix}).`;
}

function GeneratedSuricataFact({
  bundle,
  file,
  stats,
  downloads,
}: Readonly<{
  bundle: BundleDef;
  file: string;
  stats: BundleDetail["suricata_rules_stats"];
  downloads: string | null | undefined;
}>) {
  const summary =
    bundle.purpose === "allow"
      ? "Suricata 8.0.7+ dataset archive setting flow-scoped Picket allow flowbits (noalert) to suppress Picket block alerts without affecting other IDS rules."
      : "Suricata 8.0.7+ alert dataset archive covering DNS, TLS SNI, QUIC SNI, HTTP host, and IP indicators.";
  const statsText = stats ? formatSuricataStats(stats) : " Waiting for its first build.";
  return (
    <span className="space-y-1">
      {downloadLink(downloads, file, `Copy the generated Suricata ruleset address of ${bundle.id}`)}
      <span className="block text-small text-muted-foreground">
        {summary}
        {statsText}
      </span>
    </span>
  );
}

/** What the built bundle holds, and the address of its browser list. */
export function BundleHolds({ bundle, d }: { bundle: BundleDef; d: BundleDetail }) {
  const downloads = useIdentity().data?.services.downloads;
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
                      {downloadLink(downloads, d.browser_list, `Copy the browser-list address of ${bundle.id}`)}
                      <span className="block text-small text-muted-foreground">The bundle's browser rules, for a content blocker. {BROWSER_LIST_NOTE}</span>
                    </span>,
                  ],
                ] as [React.ReactNode, React.ReactNode][])
              : []),
            ...(d.rules_file
              ? ([
                  [
                    "Suricata rules",
                    <span key="rules-file" className="space-y-1">
                      {downloadLink(downloads, d.rules_file, `Copy the Suricata rules address of ${bundle.id}`)}
                      <span className="block text-small text-muted-foreground">The rules of the bundle's Suricata feeds as written, for an IDS. Some rules only fire after a rule in another bundle's file, so the IDS may need both.</span>
                    </span>,
                  ],
                ] as [React.ReactNode, React.ReactNode][])
              : []),
            ...(d.suricata_rules_file
              ? ([
                  [
                    "Generated Suricata ruleset",
                    <GeneratedSuricataFact key="suricata-rules-file" bundle={bundle} file={d.suricata_rules_file} stats={d.suricata_rules_stats} downloads={downloads} />,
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
              const follow = followConfigChange(key, `Trial of ${id} started`, edges);
              void purpose
                .run({ doing: `Starting the trial on ${profile}…`, done: `Trial started on ${profile}. It counts once the profile's edges apply the change.`, failed: `The trial was not started on ${profile}` }, () =>
                  modify.mutateAsync({ id: profile, change: (p) => ((p.trial_bundles ?? []).includes(id) ? null : { ...p, trial_bundles: [...(p.trial_bundles ?? []), id] }) }),
                )
                .then((ok) => {
                  if (ok === undefined) {
                    endFollow(key, follow);
                    return;
                  }
                  followEffects(key, ok?.effects, follow);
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
