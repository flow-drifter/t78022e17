// Safety checks (terminology record §3; DESIGN §2): block-list entries that are also on a
// reference list of well-known names. A finding is for review: the entry still blocks.
import { Link, useSearch } from "@tanstack/react-router";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { ModeBadge, StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { useEntities, useSafetyFindingsByReference } from "@/api/queries";
import type { BundleDef, FeedDef, ReferenceSafetyFindings } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { useBundleFindings } from "@/features/bundles/data";
import { BundleSafetyChecks, FindingsList } from "@/features/bundles/findings";
import type { SafetyChecksSearch } from "@/features/lists/search";

/** Reference bundles in the order the page shows them: Picket's own first, then by id. */
export const inOrder = (list: ReferenceSafetyFindings[]) => [...list].sort((a, b) => (a.bundle === "warn-common" ? -1 : b.bundle === "warn-common" ? 1 : a.bundle.localeCompare(b.bundle)));

/**
 * Which checks happen, from the configuration: a feed is compared with a reference bundle only
 * where it blocks, so a feed checked against one but in no block bundle gets no check, and a
 * feed of a block bundle that names no reference bundle is never compared.
 */
export function coverage(list: ReferenceSafetyFindings[], feeds: FeedDef[], bundles: BundleDef[]): { idle: string[]; unchecked: string[] } {
  const blocking = new Set(bundles.filter((b) => (b.purpose ?? "block") === "block").flatMap((b) => (b.feeds ?? []).map((f) => f.feed ?? "")));
  const checked = new Set(list.flatMap((w) => w.checked_feeds));
  return {
    idle: [...checked].filter((f) => !blocking.has(f)).sort(),
    unchecked: feeds
      .map((f) => f.id ?? "")
      .filter((f) => blocking.has(f) && !checked.has(f))
      .sort(),
  };
}

function FeedLinks({ ids, k }: { ids: string[]; k: string }) {
  return (
    <PairBadges>
      {ids.map((f) => (
        <PairBadge key={f} k={k} to="/feeds/$feedId" params={{ feedId: f }} mono>
          {f}
        </PairBadge>
      ))}
    </PairBadges>
  );
}

function Findings({ bundle }: { bundle: string }) {
  const q = useBundleFindings(bundle);
  return (
    <QueryView query={q} what="The findings" rows={3}>
      {() => <FindingsList q={q} label={`Findings against ${bundle}`} none="No findings recorded against this reference bundle." />}
    </QueryView>
  );
}

function Reference({ w, open }: { w: ReferenceSafetyFindings; open: boolean }) {
  return (
    <Panel
      id={`reference-${w.bundle}`}
      title={
        <span className="flex flex-wrap items-center gap-2">
          <Link to="/bundles/$bundleId" params={{ bundleId: w.bundle }} className="underline underline-offset-2">
            <SafeText>{w.name || w.bundle}</SafeText>
          </Link>
          {w.name && w.name !== w.bundle && <span className="font-mono text-small font-normal text-muted-foreground">{escapeControl(w.bundle)}</span>}
          {w.open_findings > 0 ? (
            <StatusText tone="observing">
              {w.open_findings} {w.open_findings === 1 ? "finding" : "findings"}
            </StatusText>
          ) : (
            <span className="text-small font-normal text-muted-foreground">No findings recorded</span>
          )}
        </span>
      }
    >
      <div className="space-y-3">
        <div className="space-y-1">
          <h3 className="text-small font-medium">The reference lists in it</h3>
          {w.feeds.length === 0 ? <p className="text-body text-muted-foreground">It has no feeds, so there is nothing to compare with.</p> : <FeedLinks ids={w.feeds} k="Reference list" />}
        </div>
        <div className="space-y-1">
          <h3 className="text-small font-medium">Feeds compared with it</h3>
          {w.checked_feeds.length === 0 ? (
            <p className="text-body text-muted-foreground">No feed names it for its safety check, so it finds nothing. A feed names its reference bundles in its settings.</p>
          ) : (
            <FeedLinks ids={w.checked_feeds} k="Checked feed" />
          )}
        </div>
        <div className="space-y-1">
          <h3 className="text-small font-medium">Whether each check ran</h3>
          <BundleSafetyChecks id={w.bundle} side="reference" />
        </div>
        <div className="space-y-1">
          <h3 className="text-small font-medium">Findings</h3>
          {open ? (
            <div className="overflow-hidden rounded-md border">
              <Findings bundle={w.bundle} />
            </div>
          ) : (
            <Link to="/safety-checks" search={{ bundle: w.bundle }} className="text-body underline underline-offset-2">
              {w.open_findings > 0 ? `Show its ${w.open_findings} ${w.open_findings === 1 ? "finding" : "findings"}` : "Show its findings"}
            </Link>
          )}
        </div>
      </div>
    </Panel>
  );
}

/** What the configuration leaves unchecked, said outright (#129). */
function Coverage({ list }: { list: ReferenceSafetyFindings[] }) {
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  if (!feeds.data || !bundles.data) return <Explain>{feeds.error || bundles.error ? "Which feeds are left unchecked could not be worked out: the feeds or the bundles did not load." : "Working out which feeds are left unchecked…"}</Explain>;
  const c = coverage(list, feeds.data, bundles.data);
  const allow = bundles.data.filter((b) => b.purpose === "allow");
  return (
    <Panel title="What is and is not checked" description="A feed is compared with a reference bundle only where it blocks, when the block bundle is built.">
      <div className="space-y-3 text-body">
        <div className="space-y-1">
          <p>{c.unchecked.length === 0 ? "Every feed of a block bundle is compared with at least one reference bundle." : "These feeds block, and are compared with no reference bundle:"}</p>
          {c.unchecked.length > 0 && <FeedLinks ids={c.unchecked} k="Not checked" />}
        </div>
        {c.idle.length > 0 && (
          <div className="space-y-1">
            <p>These feeds name a reference bundle but are in no block bundle, so no check happens for them:</p>
            <FeedLinks ids={c.idle} k="In no block bundle" />
          </div>
        )}
        <div className="space-y-1">
          <p>Entries that an allow bundle overrides are a different finding: they do not block for the profiles that use both bundles. They are listed with each allow bundle; one that no profile uses is compared with nothing.</p>
          {allow.length > 0 && (
            <PairBadges>
              {allow.map((b) => (
                <PairBadge key={b.id} k="Overrides of" to="/bundles/$bundleId" params={{ bundleId: b.id ?? "" }} search={{ tab: "findings" }} mono>
                  {b.id}
                </PairBadge>
              ))}
            </PairBadges>
          )}
        </div>
        <p className="text-small text-muted-foreground">Each reference bundle above says whether its check of each block bundle ran: one that was skipped as too large, or still waits, has recorded nothing, so no findings there is not a clean result.</p>
      </div>
    </Panel>
  );
}

export function SafetyChecksPage() {
  const q = useSafetyFindingsByReference();
  const search: SafetyChecksSearch = useSearch({ strict: false });
  return (
    <div className="mx-auto max-w-5xl space-y-4">
      <PageHeader
        title="Safety checks"
        badges={<ModeBadge mode="observing" />}
        description="List safety checks compare the entries of block lists with reference bundles of well-known names. A blocking entry that is also on a reference list is recorded as a safety finding for review. A reference bundle never allows or blocks, and never changes a reply."
      />
      <QueryView
        query={q}
        what="Safety checks"
        rows={5}
        isEmpty={(d) => d.length === 0}
        empty={
          <Empty
            title="No reference bundles."
            action={
              <Link to="/new/bundle" search={{ purpose: "reference" }} className="underline underline-offset-2">
                Create a reference bundle
              </Link>
            }
          >
            Without one, no block list is compared with anything.
          </Empty>
        }
      >
        {(list) => {
          const ordered = inOrder(list);
          const open = ordered.find((w) => w.bundle === search.bundle)?.bundle ?? ordered.find((w) => w.open_findings > 0)?.bundle ?? ordered[0]?.bundle;
          return (
            <div className="space-y-4">
              {ordered.map((w) => (
                <Reference key={w.bundle} w={w} open={w.bundle === open} />
              ))}
              <Coverage list={list} />
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}
