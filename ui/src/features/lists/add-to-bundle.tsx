// Adding feeds to a bundle from where the feeds are (a feed's page, a provider's files): one
// bundle is saved once, whether one feed or forty are added, and what happened is told back to
// the page that asked (DESIGN §6.9: one change, one outcome).
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { ImpactNote } from "@/components/patterns/impact";
import { IdSelect } from "@/components/patterns/select";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { errorMessage } from "@/api/errors";
import { useEntities, useModifyEntity } from "@/api/queries";
import type { BundleDef } from "@/api/types";
import { BUNDLE_PURPOSE, label, term } from "@/lib/terms";
import { useReturnFocus } from "./ask";

/** The bundle with the feeds it does not have yet added, taking every rule type each stores; null when it has them all. */
export function withFeeds(b: BundleDef, feeds: string[]): BundleDef | null {
  const have = new Set((b.feeds ?? []).map((f) => f.feed));
  const add = feeds.filter((f) => !have.has(f));
  return add.length === 0 ? null : { ...b, feeds: [...(b.feeds ?? []), ...add.map((feed) => ({ feed, rule_types: null }))] };
}

const many = (n: number) => (n === 1 ? "1 feed" : `${n} feeds`);

export function AddToBundleDialog({ feeds, onClose, onDone }: { feeds: string[]; onClose: () => void; /** Told what happened once the bundle is saved. */ onDone: (said: string, bundle: string) => void }) {
  const bundles = useEntities("bundles");
  const save = useModifyEntity("bundles");
  const [bundle, setBundle] = React.useState<string | null>(null);
  const [failed, setFailed] = React.useState<string | null>(null);
  const returnFocus = useReturnFocus();
  const all = bundles.data ?? [];
  // A bundle that already has every one of them has nothing to gain.
  const candidates = all.filter((b) => withFeeds(b, feeds) !== null);
  const chosen = all.find((b) => b.id === bundle);
  const adds = chosen ? ((withFeeds(chosen, feeds)?.feeds ?? []).length - (chosen.feeds ?? []).length) : 0;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent onCloseAutoFocus={returnFocus}>
        <DialogHeader>
          <DialogTitle>{feeds.length === 1 ? "Add to a bundle" : `Add ${many(feeds.length)} to a bundle`}</DialogTitle>
          <DialogDescription>
            A feed does nothing until a bundle takes it. The bundle's purpose decides what the feed's entries do; which devices they reach is decided by the profiles that use the bundle.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="add-to-bundle">Bundle</Label>
            <IdSelect
              id="add-to-bundle"
              value={bundle}
              onChange={(v) => {
                setBundle(v);
                setFailed(null);
              }}
              options={candidates.map((b) => ({ value: b.id ?? "", label: `${b.name || b.id} (${label(BUNDLE_PURPOSE, b.purpose ?? "block")})` }))}
            />
            {bundles.data !== undefined && candidates.length === 0 && (
              <p className="text-small text-muted-foreground">
                Every bundle already has {feeds.length === 1 ? "this feed" : "these feeds"}.{" "}
                <Link to="/new/bundle" className="underline underline-offset-2">
                  Create a bundle
                </Link>
              </p>
            )}
          </div>
          {chosen && (
            <ImpactNote
              title="What adding changes"
              lines={[
                `${chosen.name || chosen.id} gains ${many(adds)}${adds < feeds.length ? ` (it already has the other ${feeds.length - adds})` : ""}, taking every rule type each stores. This is one change to the bundle.`,
                term(BUNDLE_PURPOSE, chosen.purpose ?? "block").help,
                "The bundle is built again, and edges get the build when they apply it. Rule types and where entries live on an edge are chosen in the bundle's settings.",
              ]}
            />
          )}
          {failed && (
            <p role="alert" className="rounded-md border border-critical/40 bg-critical-surface p-2 text-body text-critical-foreground">
              Not added: <SafeText>{failed}</SafeText>
            </p>
          )}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={!bundle || save.isPending}
            onClick={() => {
              if (!bundle) return;
              setFailed(null);
              save.mutate(
                { id: bundle, change: (b) => withFeeds(b, feeds) },
                {
                  onSuccess: (o) => {
                    onDone(o ? `Added ${many(adds)} to the bundle ${chosen?.name || bundle}. The bundle is being built again.` : `The bundle ${chosen?.name || bundle} already had ${feeds.length === 1 ? "this feed" : "these feeds"}. Nothing changed.`, bundle);
                    onClose();
                  },
                  onError: (e) => setFailed(errorMessage(e)),
                },
              );
            }}
          >
            {save.isPending ? "Adding…" : feeds.length === 1 ? "Add to the bundle" : `Add ${many(feeds.length)}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
