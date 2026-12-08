// Safety findings (terminology record §3): block-list entries that are also on a reference list,
// or that an allow bundle overrides. The two differ in effect, so each row says which it is.
import { Link } from "@tanstack/react-router";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Explain, Panel } from "@/components/patterns/page";
import { PagedListError, QueryView } from "@/components/patterns/states";
import { StatusBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import * as React from "react";
import { Button } from "@/components/ui/button";
import type { BundleDef, SafetyCheck, SafetyFindingCounts, SafetyFindingKind, SafetyFinding } from "@/api/types";
import { SAFETY_CHECK_OVER, SAFETY_CHECK_PENDING, SAFETY_CHECK_STATE, SAFETY_FINDING, SEVERITY, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { profilesUsing } from "./delivery";
import { useBundleDetail, useBundleFindings } from "./data";
import { useEntities } from "@/api/queries";

function Where({ feed, bundle }: { feed?: string | null; bundle?: string | null }) {
  if (!feed && !bundle) return <span className="text-muted-foreground">Not stated</span>;
  return (
    <span className="flex flex-wrap items-baseline gap-x-1 text-small">
      {feed && (
        <Link to="/feeds/$feedId" params={{ feedId: feed }} className="font-mono underline underline-offset-2">
          {escapeControl(feed)}
        </Link>
      )}
      {feed && bundle && <span className="text-muted-foreground">in</span>}
      {bundle && (
        <Link to="/bundles/$bundleId" params={{ bundleId: bundle }} className="font-mono underline underline-offset-2">
          {escapeControl(bundle)}
        </Link>
      )}
    </span>
  );
}

const COLUMNS: Column<SafetyFinding>[] = [
  {
    id: "entry",
    header: "Name",
    priority: "primary",
    sort: (a, b) => a.value.localeCompare(b.value),
    cell: (x) => <SafeText mono>{x.value}</SafeText>,
  },
  {
    id: "kind",
    header: "Finding",
    priority: "status",
    sort: (a, b) => a.kind.localeCompare(b.kind),
    cell: (x) =>
      x.kind === "allow" ? (
        <StatusText tone="attention">{label(SAFETY_FINDING, x.kind)}: does not block where both are used</StatusText>
      ) : (
        <StatusText tone="observing">{label(SAFETY_FINDING, x.kind)}: still blocks</StatusText>
      ),
  },
  { id: "raw", header: "Block entry", priority: "detail", from: "xl", cell: (x) => (x.raw ? <SafeText mono>{x.raw}</SafeText> : <span className="text-muted-foreground">Not stated</span>) },
  { id: "in", header: "Blocked by", priority: "detail", from: "md", cell: (x) => <Where feed={x.feed} bundle={x.bundle} /> },
  { id: "by", header: "Matched by", priority: "detail", from: "md", cell: (x) => <Where feed={x.by_feed} bundle={x.by_bundle} /> },
  { id: "since", header: "First found", priority: "detail", from: "xl", sort: (a, b) => a.first_seen.localeCompare(b.first_seen), cell: (x) => <TimeAgo value={x.first_seen} /> },
];

/** The findings loaded so far, with Load more while core has more. A finding leaves the list by itself once its cause is gone. */
export function FindingsList({ q, label: name, none }: { q: ReturnType<typeof useBundleFindings>; label: string; none: React.ReactNode }) {
  const items = q.data?.pages.flatMap((p) => p.findings.items) ?? [];
  return (
    <>
      <CollectionTable
        label={name}
        columns={COLUMNS}
        rows={items}
        rowKey={(x) => String(x.id)}
        rowLabel={(x) => x.value}
        empty={<div className="text-body text-muted-foreground">{none}</div>}
        more={{ hasMore: q.hasNextPage, loading: q.isFetching, onMore: () => void q.fetchNextPage(), label: "Load more findings" }}
      />
      <PagedListError query={q} placement="bottom" what="More findings" />
    </>
  );
}

/** How one safety check ended, in words (`SafetyCheck`, A-42). */
export function checkText(c: SafetyCheck): string {
  const n = (x: number) => x.toLocaleString("en-US");
  const skipped = `the ${c.kind === "allow" ? "allow" : "reference"} bundle held more than ${n(c.limit)} ${label(SAFETY_CHECK_OVER, c.over)}${c.over === "names" && c.names != null ? ` (${n(c.names)} read when it passed the limit)` : ""}, so it was not loaded`;
  if (c.state === "skipped") return `Skipped: ${skipped}. No finding is recorded for this pair.`;
  if (c.state === "pending") {
    const why = label(SAFETY_CHECK_PENDING, c.pending);
    const before = c.reason === "reference_too_large" ? ` The check before it was skipped: ${skipped}.` : c.checked_at ? " The findings shown are from the check before it." : "";
    return `${why}; nothing from this check is recorded yet.${before}`;
  }
  return c.names != null ? `Compared with the ${n(c.names)} names the ${c.kind === "allow" ? "allow" : "reference"} bundle held.` : "Compared in full.";
}

/**
 * Whether each safety check ran (core's `BundleDetail.safety_checks`), so "no findings" reads
 * beside "checked". `side`: whose page this is (a block bundle names the bundle it is checked
 * against; a reference or allow bundle names the block bundle).
 */
export function SafetyCheckList({ checks, side }: { checks: SafetyCheck[]; side: "block" | "reference" }) {
  if (checks.length === 0)
    return <p className="text-body text-muted-foreground">{side === "block" ? "No reference or allow bundle concerns this bundle's feeds, so no check compares them." : "No block bundle is compared with this bundle."}</p>;
  return (
    <ul className="space-y-2" data-slot="safety-checks">
      {checks.map((c) => (
        <li key={`${c.bundle} ${c.reference}`} className="space-y-0.5 text-body">
          <span className="flex flex-wrap items-baseline gap-x-2">
            <StatusText tone={c.state === "checked" ? "ok" : c.state === "skipped" ? "attention" : "neutral"}>{label(SAFETY_CHECK_STATE, c.state)}</StatusText>
            <Where bundle={side === "block" ? c.reference : c.bundle} />
            <span className="text-small text-muted-foreground">{c.kind === "allow" ? "overrides" : "reference names"}</span>
            {c.checked_at && (
              <span className="text-small text-muted-foreground">
                <TimeAgo value={c.checked_at} />
              </span>
            )}
          </span>
          <span className="block text-small text-muted-foreground">{checkText(c)}</span>
        </li>
      ))}
    </ul>
  );
}

/** The checks of bundle `id`, read from its status. */
export function BundleSafetyChecks({ id, side }: { id: string; side: "block" | "reference" }) {
  const q = useBundleDetail(id);
  return (
    <QueryView query={q} what="Whether its safety checks ran" rows={2}>
      {(d) => <SafetyCheckList checks={d.safety_checks} side={side} />}
    </QueryView>
  );
}

/** The kind filter of a block bundle's findings, with core's counts. */
function KindFilter({ counts, kind, onKind }: { counts: SafetyFindingCounts | undefined; kind: SafetyFindingKind | undefined; onKind: (k: SafetyFindingKind | undefined) => void }) {
  const n = (x: number | undefined) => (x === undefined ? "" : ` (${x.toLocaleString("en-US")})`);
  const choices: [SafetyFindingKind | undefined, string][] = [
    [undefined, `All${n(counts ? counts.warn + counts.allow : undefined)}`],
    ["warn", `${label(SAFETY_FINDING, "warn")}${n(counts?.warn)}`],
    ["allow", `${label(SAFETY_FINDING, "allow")}${n(counts?.allow)}`],
  ];
  return (
    <div className="flex flex-wrap gap-1.5 border-b p-2" role="group" aria-label="Which findings">
      {choices.map(([k, text]) => (
        <Button key={k ?? "all"} type="button" size="sm" variant={kind === k ? "secondary" : "ghost"} aria-pressed={kind === k} onClick={() => onKind(k)} className="font-normal">
          {text}
        </Button>
      ))}
    </div>
  );
}

/** What a bundle's findings are, by its purpose, and what "none" means for it. */
function wording(bundle: BundleDef, used: number | null): { title: string; description: string; none: string } {
  const purpose = bundle.purpose ?? "block";
  if (purpose === "allow")
    return {
      title: "Block entries this bundle overrides",
      description:
        "Where a profile uses this allow bundle together with a block bundle, a name on both is answered: the block entry does not block for that profile. Only this bundle's feeds that come from a feed provider are compared; rules typed into a manual feed are taken as meant and raise no finding.",
      none: used === 0 ? "No findings recorded. No profile uses this bundle, so it is compared with no block bundle." : "No findings recorded: no block entry of a profile that uses this bundle is overridden by its provider feeds.",
    };
  if (purpose === "reference")
    return {
      title: "Blocking entries that are also on this reference list",
      description: "Each is an entry of a block list whose feed is checked against this bundle. The entry still blocks; the finding asks whether it should.",
      none: "No findings recorded.",
    };
  if (purpose === "lookup_scope") return { title: "Safety findings", description: "A lookup-scope bundle is not part of list safety checks.", none: "None: a lookup-scope bundle is not compared with anything." };
  if (purpose === "ids") return { title: "Safety findings", description: "An IDS bundle blocks nothing, so it is not part of list safety checks.", none: "None: an IDS bundle is not compared with anything." };
  return {
    title: "Entries of this bundle with a safety finding",
    description: "Entries of this bundle's feeds that are also on a reference list (they still block), or that an allow bundle used beside it overrides (they do not block for those profiles).",
    none: "No findings recorded for this bundle's entries.",
  };
}

/** A bundle's Safety findings tab: its open alerts, then its findings in the words its purpose needs. */
export function BundleFindings({ bundle }: { bundle: BundleDef }) {
  const id = bundle.id ?? "";
  const purpose = bundle.purpose ?? "block";
  const [kind, setKind] = React.useState<SafetyFindingKind | undefined>(undefined);
  const q = useBundleFindings(id, true, purpose === "block" ? kind : undefined);
  const profiles = useEntities("profiles");
  const used = profiles.data ? profilesUsing(id, profiles.data).length : null;
  const w = wording(bundle, used);
  return (
    <QueryView query={q} what="This bundle's safety findings" rows={5}>
      {(data) => {
        const alerts = data.pages[0]?.alerts ?? [];
        return (
          <div className="space-y-4">
            <Panel title="Open alerts about this bundle" description="Guardrail and build alerts: an entry that would block a well-known name, a build that failed.">
              {alerts.length === 0 ? (
                <Empty title="No open alerts about this bundle." />
              ) : (
                <ul className="space-y-1.5">
                  {alerts.map((a) => (
                    <li key={a.id} className="flex flex-wrap items-center gap-2 text-body">
                      <StatusBadge tone={a.severity === "critical" ? "critical" : a.severity === "warning" ? "attention" : "info"}>{term(SEVERITY, a.severity).label}</StatusBadge>
                      <Link to="/alerts/$alertId" params={{ alertId: String(a.id) }} className="underline underline-offset-2">
                        <SafeText>{a.title}</SafeText>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title={w.title} description={w.description}>
              {purpose === "block" && <KindFilter counts={data.pages[0]?.counts} kind={kind} onKind={setKind} />}
              <FindingsList q={q} label={w.title} none={w.none} />
            </Panel>
            {purpose !== "lookup_scope" && purpose !== "ids" && (
              <Panel title="Whether the checks ran" description="Read beside the findings: a pair that was skipped or still waits has recorded nothing, so no findings there is not a clean result.">
                <BundleSafetyChecks id={id} side={purpose === "block" ? "block" : "reference"} />
              </Panel>
            )}
            <Explain>
              A finding is recorded when the block bundle is built or the other bundle is checked again, and leaves this list by itself once its cause is gone.{" "}
              <Link to="/safety-checks" className="underline underline-offset-2">
                All safety checks
              </Link>
            </Explain>
          </div>
        );
      }}
    </QueryView>
  );
}
