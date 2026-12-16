// What happens before and after a lookup provider is asked about a name, as the cards its Settings
// tab opens with (`patterns/steps.tsx`). The order is the client's (`crates/picket-lookup/src/client/mod.rs`):
// the scope, then a verdict it still holds, then the breaker and the limits, then the call.
import { DatabaseZapIcon, GaugeIcon, ListFilterIcon, PlugIcon, RotateCcwIcon, SlidersHorizontalIcon, UnplugIcon } from "lucide-react";
import { Steps, type Part, type StepCard } from "@/components/patterns/steps";
import type { Overridden } from "@/components/patterns/overrides";
import type { LookupProviderDef } from "@/api/types";
import { marksIn } from "@/features/lists/settings";
import { isPlain } from "@/features/lists/inherit";
import { formatNumber, formatSeconds } from "@/lib/format";
import { CATEGORY, LOOKUP_FAIL_MODE, label } from "@/lib/terms";
import { escapeControl, hostOf } from "@/lib/text";
import { isGroupRef, type LookupForm } from "./settings";

export const LOOKUP_PARTS = {
  basics: { title: "Basics", icon: SlidersHorizontalIcon, paths: ["name", "category"] },
  names: { title: "Which names it is asked about", icon: ListFilterIcon, paths: ["scope"] },
  verdicts: { title: "Verdict lifetimes and memory", icon: DatabaseZapIcon, paths: ["cache"] },
  limits: { title: "Limits and circuit breaker", icon: GaugeIcon, paths: ["limits", "breaker"] },
  connection: { title: "Connection", icon: PlugIcon, paths: ["config", "trust_store", "proxy", "dns_group"] },
  failure: { title: "When it cannot answer", icon: UnplugIcon, paths: ["fail_mode", "before_answer_timeout_ms", "after_answer_timeout_ms", "retries", "after_answer_max_attempts"] },
  rechecks: { title: "Rechecks", icon: RotateCcwIcon, paths: ["recheck"] },
} satisfies Record<string, Part>;

function scopeSays(v: LookupProviderDef): string {
  const s = v.scope ?? {};
  const only = s.include_bundles ?? [];
  const never = s.exclude_bundles ?? [];
  return [`${(s.qtypes ?? []).map(escapeControl).join(", ") || "No"} queries`, only.length > 0 && `only names in ${only.map(escapeControl).join(", ")}`, never.length > 0 && `never names in ${never.map(escapeControl).join(", ")}`].filter(Boolean).join("; ");
}

function connectionSays(v: LookupProviderDef): string {
  const c = isPlain(v.config) ? v.config : {};
  if (isGroupRef(c.servers)) return `Asks the upstream group ${escapeControl(c.servers.group)}`;
  if (typeof c.url !== "string" || c.url === "") return `Asks with the ${escapeControl(v.module ?? "")} module`;
  return `Asks ${escapeControl(hostOf(c.url))}`;
}

export function LookupSteps({ api, overridden, children }: Readonly<{ api: LookupForm; overridden: Overridden[]; children: React.ReactNode }>) {
  const v = api.v;
  const card = (id: keyof typeof LOOKUP_PARTS, says: string): StepCard => ({ id, ...LOOKUP_PARTS[id], says, ...marksIn(api, LOOKUP_PARTS[id].paths, overridden) });
  return (
    <Steps
      label="What this provider does"
      lanes={[
        { cards: [card("basics", `Its verdicts are about: ${label(CATEGORY, v.category ?? "security")}`)] },
        {
          title: "When a name is checked, in order",
          ends: "A verdict: Block, Clean or Unknown",
          order: true,
          cards: [
            card("names", scopeSays(v)),
            card("verdicts", `A Block verdict is reused for ${formatSeconds(v.cache?.block_ttl_s)}, a Clean one for ${formatSeconds(v.cache?.clean_ttl_s)}`),
            card("limits", `Up to ${formatNumber(v.limits?.rps ?? 0)} requests a second; stops for ${formatSeconds(v.breaker?.open_s)} after ${formatNumber(v.breaker?.failures ?? 0)} failures in a row`),
            card("connection", connectionSays(v)),
            card("failure", `An edge waits ${formatNumber(v.before_answer_timeout_ms ?? 0)} ms, then: ${label(LOOKUP_FAIL_MODE, v.fail_mode ?? "open")}`),
          ],
        },
        {
          title: "Afterwards",
          cards: [
            card("rechecks", v.recheck?.enabled ? `Core asks again after ${(v.recheck.after ?? []).join(", ")}` : "Core does not ask again later"),
          ],
        },
      ]}
    >
      {children}
    </Steps>
  );
}
