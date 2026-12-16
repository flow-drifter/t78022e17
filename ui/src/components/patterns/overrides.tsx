// Everything an object overrides, in one place (DESIGN §6.3 "Live defaults"): each value beside the
// one it would inherit, with Inherit for one or all of them; and what a save does to them, in words.
import * as React from "react";
import { ListChecksIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { deepEqual } from "@/lib/merge";
import type { Provenance } from "./setting-field";

/** One overridden setting. */
export interface Overridden {
  key: string;
  label: string;
  /** Its value, in words. */
  now: string;
  provenance: Extract<Provenance, { source: "override" }>;
}

/** The overridden settings of a form: those of `settings` whose provenance says so. */
export function overriddenOf(settings: { key: string; label: string; now: string; provenance: Provenance | undefined }[]): Overridden[] {
  return settings.flatMap((s) => (s.provenance?.source === "override" ? [{ ...s, provenance: s.provenance }] : []));
}

/**
 * "Compare overrides": a dialog with each override beside what it would inherit. Inherit changes the
 * draft, as it does beside the setting: nothing is saved until the form is.
 */
export function CompareOverrides({ what, items, onInherit }: { /** The object in a sentence: "provider". */ what: string; items: Overridden[]; /** Takes these overrides out of the draft, in one change. */ onInherit: (keys: string[]) => void }) {
  const [open, setOpen] = React.useState(false);
  return (
    <>
      <Button type="button" variant="outline" size="sm" disabled={items.length === 0} onClick={() => setOpen(true)}>
        <ListChecksIcon /> Compare overrides ({items.length})
      </Button>
      {/* The last override taken out leaves nothing to compare. */}
      <Dialog open={open && items.length > 0} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-3xl" data-slot="compare-overrides">
          <DialogHeader>
            <DialogTitle>What this {what} overrides</DialogTitle>
            <DialogDescription>Each value set here, and the one it would inherit. Nothing is saved until you save.</DialogDescription>
          </DialogHeader>
          <div className="overflow-x-auto">
            <table className="w-full text-body">
              <thead className="text-left text-small text-muted-foreground">
                <tr>
                  <th className="py-1.5 pr-4 font-medium">Setting</th>
                  <th className="py-1.5 pr-4 font-medium">Set here</th>
                  <th className="py-1.5 pr-4 font-medium">Would inherit</th>
                  <th>
                    <span className="sr-only">Inherit</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y border-y">
                {items.map((i) => (
                  <tr key={i.key} className="align-top">
                    <th scope="row" className="py-2 pr-4 text-left font-normal">
                      {i.label}
                    </th>
                    <td className="py-2 pr-4 font-medium wrap-anywhere">{i.now}</td>
                    <td className="py-2 pr-4 wrap-anywhere">
                      {i.provenance.inherited ?? "the module's own default"}
                      <span className="block text-caption text-muted-foreground">{i.provenance.preset ? `From preset ${i.provenance.preset}` : "Picket default"}</span>
                    </td>
                    <td className="py-2 text-right">
                      <Button type="button" variant="outline" size="sm" onClick={() => onInherit([i.key])} aria-label={`Inherit ${i.label}`}>
                        Inherit
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <DialogFooter>
            {items.length > 1 && (
              <Button type="button" variant="outline" onClick={() => onInherit(items.map((i) => i.key))}>
                Inherit all {items.length}
              </Button>
            )}
            <Button type="button" onClick={() => setOpen(false)}>
              Done
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

/** What a save does to the overrides, for the save bar: "1 new override · 2 back to inherited"; empty when it leaves them as they are. */
export function overrideChanges(before: ReadonlyMap<string, unknown>, after: ReadonlyMap<string, unknown>): string {
  const added = [...after.keys()].filter((k) => !before.has(k)).length;
  const changed = [...after].filter(([k, v]) => before.has(k) && !deepEqual(before.get(k), v)).length;
  const gone = [...before.keys()].filter((k) => !after.has(k)).length;
  const n = (x: number, one: string, many: string) => x > 0 && `${x} ${x === 1 ? one : many}`;
  return [n(added, "new override", "new overrides"), n(changed, "override changed", "overrides changed"), gone > 0 && `${gone} back to inherited`].filter(Boolean).join(" · ");
}
