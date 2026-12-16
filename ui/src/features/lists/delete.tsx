// Deleting an object of the Lists area, or why it cannot be deleted (DESIGN §6.9): core checks
// the whole configuration after a delete and refuses one that leaves another object naming
// something that is gone. So what still names the object is listed, with where to change it,
// in place of a Delete button that could only fail.
import * as React from "react";
import { Link, useNavigate, type LinkProps } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Explain, Panel } from "@/components/patterns/page";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { useEntities } from "@/api/queries";
import type { BundleDef, FeedDef, FeedProviderDef, LookupProviderDef, ProfileDef } from "@/api/types";

/** Something that names the object: what it is, which one, where it can be changed, and how it names it. */
export interface Use {
  kind: string;
  label: string;
  to: LinkProps["to"];
  params: Record<string, string>;
  search?: Record<string, unknown>;
  how: string;
}

/** What names an object: known, still being read, or not readable. */
export type Uses = { state: "known"; items: Use[] } | { state: "loading" } | { state: "unknown"; why: string };

/** The `safety_check_against` of a `files` entry's feed settings (an open object in the API). */
function warnOn(feed: unknown): string[] {
  const w = feed && typeof feed === "object" ? (feed as { safety_check_against?: unknown }).safety_check_against : null;
  return Array.isArray(w) ? w.filter((x): x is string => typeof x === "string") : [];
}

const profile = (p: ProfileDef, how: string, step: "block" | "allow" | "trial" | "lookups" | "alerts"): Use => ({
  kind: "Profile",
  label: p.name || p.id || "",
  to: "/profiles/$profileId",
  params: { profileId: p.id ?? "" },
  search: { tab: step === "alerts" ? "settings" : "protection", step },
  how,
});

/**
 * Everything that names a bundle: profiles (block, allow, trial, a lookup's scope), lookup
 * providers' scope, feeds' safety check, and the safety check a feed provider gives the feeds it
 * adds (a `files` entry's feed settings).
 */
export function bundleUses(id: string, profiles: ProfileDef[], lookups: LookupProviderDef[], feeds: FeedDef[], providers: FeedProviderDef[] = []): Use[] {
  const out: Use[] = [];
  for (const p of profiles) {
    if ((p.block ?? []).includes(id)) out.push(profile(p, "blocks with it", "block"));
    if ((p.allow ?? []).includes(id)) out.push(profile(p, "allows with it", "allow"));
    if ((p.trial_bundles ?? []).includes(id)) out.push(profile(p, "has it on trial", "trial"));
    if ((p.lookup_providers ?? []).some((a) => (a.include_bundles ?? []).includes(id) || (a.exclude_bundles ?? []).includes(id))) out.push(profile(p, "uses it to limit a lookup", "lookups"));
  }
  for (const l of lookups)
    if ((l.scope?.include_bundles ?? []).includes(id) || (l.scope?.exclude_bundles ?? []).includes(id))
      out.push({
        kind: "Lookup provider",
        label: l.name || l.id || "",
        to: "/lookup-providers/$providerId",
        params: { providerId: l.id ?? "" },
        search: { tab: "settings", step: "names" },
        how: "names it in its scope",
      });
  for (const f of feeds)
    if ((f.safety_check_against ?? []).includes(id))
      out.push({
        kind: "Feed",
        label: f.name || f.id || "",
        to: "/feeds/$feedId",
        params: { feedId: f.id ?? "" },
        search: { tab: "settings", step: "safety" },
        how: "is checked against it",
      });
  for (const p of providers)
    if ((p.files ?? []).some((f) => warnOn(f.feed).includes(id)))
      out.push({
        kind: "Feed provider",
        label: p.name || p.id || "",
        to: "/feed-providers/$providerId",
        params: { providerId: p.id ?? "" },
        search: { tab: "settings", step: "files" },
        how: "checks the feeds it adds against it",
      });
  return out;
}

/** The profiles that attach a lookup provider or alert on its verdicts. */
export function lookupProviderUses(id: string, profiles: ProfileDef[]): Use[] {
  const out: Use[] = [];
  for (const p of profiles) {
    for (const a of p.lookup_providers ?? []) if (a.provider === id) out.push(profile(p, a.timing === "after_answer" ? "asks it after answering" : "asks it before answering", "lookups"));
    if ((p.traffic_alerts?.lookup_providers ?? []).includes(id)) out.push(profile(p, "alerts on its verdicts", "alerts"));
  }
  return out;
}

/** The bundles a feed is a member of. */
export function feedUses(id: string, bundles: BundleDef[]): Use[] {
  return bundles
    .filter((b) => (b.feeds ?? []).some((f) => f.feed === id))
    .map((b) => ({
      kind: "Bundle",
      label: b.name || b.id || "",
      to: "/bundles/$bundleId" as const,
      params: { bundleId: b.id ?? "" },
      how: "is built from it",
    }));
}

/** Reads what the uses are worked out from, and says so while it is not known. */
export function useUses(kind: "bundle" | "lookup-provider" | "feed", id: string): Uses {
  const profiles = useEntities("profiles", { enabled: kind !== "feed" });
  const lookups = useEntities("lookup-providers", {
    enabled: kind === "bundle",
  });
  const feeds = useEntities("feeds", { enabled: kind === "bundle" });
  const providers = useEntities("feed-providers", { enabled: kind === "bundle" });
  const bundles = useEntities("bundles", { enabled: kind === "feed" });
  const needed = kind === "bundle" ? [profiles, lookups, feeds, providers] : kind === "lookup-provider" ? [profiles] : [bundles];
  if (needed.some((q) => q.data === undefined)) return needed.some((q) => q.error) ? { state: "unknown", why: "what may still name it could not be read" } : { state: "loading" };
  if (kind === "bundle")
    return {
      state: "known",
      items: bundleUses(id, profiles.data ?? [], lookups.data ?? [], feeds.data ?? [], providers.data ?? []),
    };
  if (kind === "lookup-provider")
    return {
      state: "known",
      items: lookupProviderUses(id, profiles.data ?? []),
    };
  return { state: "known", items: feedUses(id, bundles.data ?? []) };
}

/** What still names an object, each with the link to where it is changed. */
export function UsesList({ uses }: { uses: Use[] }) {
  return (
    <ul className="list-disc space-y-0.5 pl-5 text-body">
      {uses.map((u, i) => (
        <li key={i}>
          {u.kind}{" "}
          <Link to={u.to as never} params={u.params as never} search={(u.search ?? {}) as never} className="underline underline-offset-2">
            <SafeText>{u.label}</SafeText>
          </Link>{" "}
          {u.how}.
        </li>
      ))}
    </ul>
  );
}

/**
 * The Delete panel of an object's Settings. `what` is the object in words ("bundle"); `gone` is
 * what the confirmation says the delete does; `remove` deletes it.
 */
export function DeleteObject({
  what,
  name,
  system,
  uses,
  gone,
  remove,
  back,
  guard,
  note,
  taken,
}: {
  what: string;
  name: string;
  system?: boolean;
  uses: Uses;
  gone: string;
  remove: () => Promise<unknown>;
  /** The collection the page goes to afterwards. */
  back: LinkProps["to"];
  guard: ReturnType<typeof usePageDraftGuard>;
  /** Something more to know before deleting, said above the button. */
  note?: React.ReactNode;
  /**
   * Core removes the object from what names it instead of refusing (a feed leaves its bundles):
   * what happens to each one, said in the confirmation.
   */
  taken?: string;
}) {
  const navigate = useNavigate();
  const removal = useOutcome();
  const [confirming, setConfirming] = React.useState(false);
  const button = (
    <Button type="button" variant="outline" className="text-critical-foreground" onClick={() => setConfirming(true)} disabled={removal.busy}>
      <Trash2Icon /> Delete {what}
    </Button>
  );
  let body: React.ReactNode;
  if (system)
    body = (
      <Explain>
        Picket made this {what} and needs it: a system {what} cannot be deleted.
      </Explain>
    );
  else if (uses.state === "loading") body = <Explain>Checking what still names this {what}…</Explain>;
  else if (uses.state === "known" && uses.items.length > 0 && taken === undefined)
    body = (
      <div className="space-y-1.5 text-body">
        <p>Core refuses to delete a {what} that something still names. Change these first:</p>
        <UsesList uses={uses.items} />
      </div>
    );
  else
    body = (
      <div className="space-y-2">
        <Explain>
          {taken !== undefined
            ? uses.state === "unknown"
              ? `What uses this ${what} is not known: ${uses.why}. Deleting it takes it out of whatever does.`
              : uses.items.length === 0
                ? `Nothing uses this ${what}.`
                : `Deleting this ${what} also takes it out of what uses it:`
            : uses.state === "unknown"
              ? `Whether anything still names this ${what} is not known: ${uses.why}. Core refuses the delete if something does.`
              : `Nothing names this ${what}, so core accepts deleting it.`}
        </Explain>
        {taken !== undefined && uses.state === "known" && uses.items.length > 0 && <UsesList uses={uses.items} />}
        {note}
        {button}
      </div>
    );
  return (
    <Panel title={`Delete this ${what}`}>
      {body}
      <OutcomeNote outcome={removal.outcome} onDismiss={removal.clear} className="mt-3" />
      <ConfirmImpact
        open={confirming}
        onOpenChange={setConfirming}
        title={`Delete the ${what} ${name}?`}
        effect={gone}
        consumers={
          uses.state === "unknown"
            ? { state: "unknown", why: uses.why }
            : { state: "known", items: taken !== undefined && uses.state === "known" ? uses.items.map((u) => ({ kind: u.kind, label: u.label, to: u.to as never, params: u.params as never, effect: taken })) : [] }
        }
        none={taken !== undefined ? `Nothing uses this ${what}.` : `Nothing names this ${what}.`}
        confirmLabel={`Delete ${what}`}
        destructive
        onConfirm={() =>
          void removal
            .run(
              {
                doing: `Deleting the ${what}…`,
                done: `The ${what} was deleted`,
                failed: `The ${what} was not deleted`,
              },
              remove,
            )
            .then((ok) => {
              if (ok === undefined) return;
              guard.allowNext();
              void navigate({ to: back as never });
            })
        }
      />
    </Panel>
  );
}
