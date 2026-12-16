// How many settings an object of a list overrides (core's count, `GET override-counts`), so a list
// says which objects differ from what they inherit. Nothing for one that overrides none, or while
// the counts are not known: a list is no less right without them.
import { useOverrideCounts } from "@/api/queries";
import type { OverrideCounts } from "@/api/types";

export function OverrideCount({ kind, id }: Readonly<{ kind: keyof OverrideCounts; id: string | undefined }>) {
  const n = useOverrideCounts().data?.[kind][id ?? ""];
  if (!n) return null;
  return (
    <span className="inline-flex items-center gap-1.5 text-caption" data-slot="override-count">
      <span className="size-1.5 rounded-full bg-primary" aria-hidden />
      {n} overridden
    </span>
  );
}
