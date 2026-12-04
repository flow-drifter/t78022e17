// "Allow this name permanently" and "Block this name" (journey 1; DESIGN §6.9): one rule added
// to a manual list, with the profiles it changes named before it is added. Used from a query
// record and from an alert about a name.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ShieldCheckIcon, ShieldXIcon } from "lucide-react";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { IdSelect } from "@/components/patterns/select";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { qk, useEntities } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { BundleDef, ProfileDef } from "@/api/types";
import { ruleFor, ruleSafe } from "@/features/bundles/append-rule";
import { escapeControl } from "@/lib/text";

type Action = "allow" | "block";

export interface RuleReach {
  /** Bundles of the rule's kind that contain the list. */
  bundles: BundleDef[];
  /** Profiles that use one of them as an allow (or block) list, with the bundle they use it through. */
  profiles: { profile: ProfileDef; bundle: string }[];
  /** Bundles of another kind that hold the list too, with what the rule does there. */
  elsewhere: { bundle: BundleDef; what: string; profiles: ProfileDef[] }[];
}

/**
 * Whom a rule added to `feed` reaches: the bundles holding the feed whose action is the rule's,
 * and the profiles that list one of them; and every other bundle that holds the feed, where the
 * same line does something else: an allow line (`@@`) in a block bundle is an exception that
 * passes over that bundle only, and in a scope or reference bundle it changes a lookup's scope or
 * the bundle's findings, not what is blocked.
 */
export function ruleReach(action: Action, feed: string, bundles: BundleDef[], profiles: ProfileDef[]): RuleReach {
  const holding = bundles.filter((b) => (b.purpose ?? "block") === action && (b.feeds ?? []).some((f) => f.feed === feed));
  const ids = new Set(holding.map((b) => b.id));
  const used: RuleReach["profiles"] = [];
  for (const p of profiles) {
    const via = ((action === "allow" ? p.allow : p.block) ?? []).find((b) => ids.has(b));
    if (via) used.push({ profile: p, bundle: via });
  }
  const elsewhere = bundles
    .filter((b) => (b.purpose ?? "block") !== action && (b.feeds ?? []).some((f) => f.feed === feed))
    .map((b) => {
      const kind = b.purpose ?? "block";
      const what =
        action === "allow" && kind === "block"
          ? "the line is an exception there: it passes the name over this block bundle only"
          : action === "block" && kind === "allow"
            ? "a block line does nothing in an allow bundle"
            : "the line changes what this bundle covers (a lookup's scope, or its findings), not what is blocked";
      return { bundle: b, what, profiles: kind === "block" ? profiles.filter((p) => (p.block ?? []).includes(b.id ?? "")) : kind === "allow" ? profiles.filter((p) => (p.allow ?? []).includes(b.id ?? "")) : [] };
    });
  return { bundles: holding, profiles: used, elsewhere };
}

/** The button and its dialog. `onDone` gets a sentence for the page's outcome note. */
export function NameRuleButton({ action, name, label, onDone, size = "sm" }: { action: Action; name: string; label?: string; onDone?: (text: string) => void; size?: "sm" | "default" }) {
  const [open, setOpen] = React.useState(false);
  const clean = name.replace(/\.$/, "");
  const safe = ruleSafe(clean);
  const Icon = action === "allow" ? ShieldCheckIcon : ShieldXIcon;
  return (
    <>
      <Button
        size={size}
        variant="outline"
        disabled={!safe}
        title={safe ? undefined : "This name has characters a rule can't hold; add it in the list's editor."}
        onClick={(e) => {
          e.stopPropagation();
          setOpen(true);
        }}
      >
        <Icon /> {label ?? (action === "allow" ? "Allow permanently" : "Block this name")}
      </Button>
      {open && (
        <NameRuleDialog
          action={action}
          name={clean}
          onClose={() => setOpen(false)}
          onDone={(text) => {
            setOpen(false);
            onDone?.(text);
          }}
        />
      )}
    </>
  );
}

function NameRuleDialog({ action, name, onClose, onDone }: { action: Action; name: string; onClose: () => void; onDone: (text: string) => void }) {
  const feeds = useEntities("feeds");
  const bundles = useEntities("bundles");
  const profiles = useEntities("profiles");
  const qc = useQueryClient();
  const { outcome, run, busy } = useOutcome();
  const manual = (feeds.data ?? []).filter((f) => !f.provider && (f.format ?? "adblock") === "adblock");
  const fallback = action === "allow" ? "manual-allow" : "manual-block";
  const [chosen, setChosen] = React.useState<string | null>(null);
  const target = chosen ?? (manual.some((f) => f.id === fallback) ? fallback : (manual[0]?.id ?? fallback));
  const line = ruleFor(action, name);
  const reach = bundles.data && profiles.data ? ruleReach(action, target, bundles.data, profiles.data) : null;
  const unread = bundles.error || profiles.error;
  const add = () =>
    void run({ doing: `Adding the rule to ${target}…`, done: "Added", failed: "The rule was not added" }, async () => {
      await unwrap(client.POST("/api/ui/v1/feeds/{id}/file/lines", { params: { path: { id: target } }, body: { lines: [line] } }));
      void qc.invalidateQueries({ queryKey: ["feeds"] });
      // Its file changed: an editor opened later reads it again (an open one sees the run).
      void qc.invalidateQueries({ queryKey: qk.manualFile(target), refetchType: "none" });
      const who = reach?.profiles.length ? ` It reaches ${reach.profiles.length === 1 ? "the profile" : "the profiles"} ${reach.profiles.map((p) => p.profile.name || p.profile.id).join(", ")}` : "";
      onDone(`Added ${line} to the list ${target}.${who}${who ? " once the bundle is built and each edge has applied it." : ""}`);
    });
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent onClick={(e) => e.stopPropagation()} data-slot="name-rule">
        <DialogHeader>
          <DialogTitle>{action === "allow" ? `Allow ${escapeControl(name)} permanently?` : `Block ${escapeControl(name)}?`}</DialogTitle>
          <DialogDescription>
            {action === "allow"
              ? "Adds one allow rule to a manual list. In a profile that uses the list, the name and every name under it are allowed whatever the profile's block lists say."
              : "Adds one block rule to a manual list. In a profile that uses the list, the name and every name under it are blocked."}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label>The rule</Label>
            <pre className="rounded-md bg-muted p-2 font-mono text-body break-all whitespace-pre-wrap">{escapeControl(line)}</pre>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="name-rule-target">Manual list to add it to</Label>
            <IdSelect id="name-rule-target" value={target} onChange={(v) => setChosen(v)} options={manual.map((f) => ({ value: f.id ?? "", label: f.name ? `${f.name} (${f.id})` : f.id }))} />
          </div>
          <div className="space-y-1.5" role="group" aria-label="Who this changes">
            <div className="text-body font-medium">Who this changes</div>
            {unread ? (
              <StatusText tone="attention">The profiles and bundles could not be read, so it is not known who this changes.</StatusText>
            ) : !reach ? (
              <p className="text-small text-muted-foreground">Checking which profiles use this list…</p>
            ) : reach.bundles.length === 0 ? (
              <StatusText tone="attention">
                No {action} bundle contains the list {escapeControl(target)}: the rule changes nothing until one does.
              </StatusText>
            ) : reach.profiles.length === 0 ? (
              <StatusText tone="attention">
                No profile uses {reach.bundles.map((b) => b.name || b.id).join(", ")} as {action === "allow" ? "an allow" : "a block"} list: the rule changes nothing for any device yet.
              </StatusText>
            ) : (
              <>
                <p className="text-small text-muted-foreground">
                  Every device of {reach.profiles.length === 1 ? "this profile" : `these ${reach.profiles.length} profiles`}, on every edge. Other profiles do not change.
                </p>
                <ul className="space-y-1 text-body" aria-label="Affected profiles">
                  {reach.profiles.map(({ profile: p, bundle }) => (
                    <li key={p.id} className="flex flex-wrap items-baseline gap-x-2">
                      <Link to="/profiles/$profileId" params={{ profileId: p.id ?? "" }} className="font-medium underline underline-offset-2">
                        <SafeText>{p.name || p.id}</SafeText>
                      </Link>
                      <span className="text-small text-muted-foreground">
                        through the bundle <SafeText mono>{bundle}</SafeText>
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {reach && reach.elsewhere.length > 0 && (
              <ul className="space-y-1 text-small text-muted-foreground" aria-label="Other bundles with this list">
                {reach.elsewhere.map((e) => (
                  <li key={e.bundle.id}>
                    Also in <SafeText mono>{e.bundle.id}</SafeText>: {e.what}
                    {e.profiles.length > 0 ? ` (used by ${e.profiles.map((p) => p.name || p.id).join(", ")})` : ""}.
                  </li>
                ))}
              </ul>
            )}
            <p className="text-small text-muted-foreground">It takes effect when the bundle has been built and each edge has applied the new version; the bundle&apos;s page shows that. A request that is being blocked now stays blocked until then.</p>
          </div>
          <OutcomeNote outcome={outcome?.state === "done" ? null : outcome} />
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button disabled={busy} onClick={add}>
            {action === "allow" ? "Add the allow rule" : "Add the block rule"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
