// What a query meets on an edge, as the cards its Settings tab opens with (`patterns/steps.tsx`).
// The order is the edge's (`apps/picket-edge/src/dns/pipeline.rs`): a device's limits, the answer cache,
// the firewall, and the log once the reply is sent.
import { BrickWallShieldIcon, DatabaseZapIcon, GaugeIcon, KeyRoundIcon, MemoryStickIcon, ScrollTextIcon, ServerIcon } from "lucide-react";
import { Steps, partOf, type Part, type StepCard } from "@/components/patterns/steps";
import { formatNumber, formatSeconds } from "@/lib/format";
import { deepEqual } from "@/lib/merge";
import type { EdgeValues } from "./settings";

export const EDGE_PARTS = {
  edge: { title: "The edge", icon: ServerIcon, paths: ["name", "networks", "auto_update"] },
  memory: { title: "Memory", icon: MemoryStickIcon, paths: ["bundle_budget_mib", "overlay_budget_mib", "verdict_budget_mib"] },
  cache: { title: "Answer cache", icon: DatabaseZapIcon, paths: ["cache"] },
  limits: { title: "Limits per device", icon: GaugeIcon, paths: ["limits"] },
  firewall: { title: "Destination firewall", icon: BrickWallShieldIcon, paths: ["firewall"] },
  logging: { title: "Query log delivery", icon: ScrollTextIcon, paths: ["logging"] },
  key: { title: "Replace the key", icon: KeyRoundIcon, paths: ["key"] },
} satisfies Record<string, Part>;

/** A number as it is typed now, in words; a box that holds none says so. */
const said = (text: string, words: (n: number) => string) => (text.trim() === "" || Number.isNaN(Number(text)) ? "—" : words(Number(text)));
const count = (text: string) => said(text, formatNumber);

function memorySays(v: EdgeValues): string {
  const parts = [v.bundle_budget_mib, v.overlay_budget_mib, v.verdict_budget_mib].map(Number);
  return `Plans ${said(String(parts.reduce((a, b) => a + b, 0)), formatNumber)} MiB, ${count(v.bundle_budget_mib)} of it for bundles`;
}

export function EdgeSteps({ values: v, saved, errors, warned, children }: Readonly<{ values: EdgeValues; /** What the draft is measured from. */ saved: EdgeValues; errors: Record<string, string>; /** The verdict caches may take more memory than is planned. */ warned: boolean; children: React.ReactNode }>) {
  const card = (id: keyof typeof EDGE_PARTS, says: string): StepCard => {
    const mine = (path: string) => partOf(EDGE_PARTS, path) === id;
    const fields = (Object.keys(v) as (keyof EdgeValues)[]).filter(mine);
    return {
      id,
      ...EDGE_PARTS[id],
      says,
      warned: id === "memory" && warned,
      errors: Object.keys(errors).filter(mine).length,
      dirty: fields.some((f) => !deepEqual(v[f], saved[f]) || v.$overrides.includes(f) !== saved.$overrides.includes(f)),
      overridden: v.$overrides.filter(mine).length,
    };
  };
  return (
    <Steps
      label="What this edge does"
      lanes={[
        { cards: [card("edge", v.auto_update ? "Installs new releases by itself" : "Waits for you to install a release")] },
        {
          title: "What a query meets, in order",
          order: true,
          cards: [
            card("limits", `${count(v["limits.client_qps"])} queries a second, ${count(v["limits.client_inflight"])} at a time`),
            card("cache", `${count(v["cache.size_mib"])} MiB of answers, kept ${said(v["cache.stale_max_s"], formatSeconds)} after they expire`),
            card("firewall", `An answer waits up to ${count(v["firewall.ack_wait_ms"])} ms for it`),
            card("logging", `${count(v["logging.batch_max"])} records at a time; to disk when core takes none for ${said(v["logging.spool_after_s"], formatSeconds)}`),
          ],
        },
        {
          title: "Around it",
          cards: [
            card("memory", memorySays(v)),
            card("key", "For a reinstalled machine that has a new key"),
          ],
        },
      ]}
    >
      {children}
    </Steps>
  );
}
