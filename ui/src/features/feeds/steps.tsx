// What happens to an update of a feed, as the cards its Settings tab opens with
// (`patterns/steps.tsx`): read into rules, judged by the gates, then compared with the reference
// bundles, which reports findings and stops nothing.
import { ListFilterIcon, ScaleIcon, SearchCheckIcon, SlidersHorizontalIcon } from "lucide-react";
import { Steps, type Part, type StepCard } from "@/components/patterns/steps";
import type { Overridden } from "@/components/patterns/overrides";
import type { FeedDef } from "@/api/types";
import { marksIn } from "@/features/lists/settings";
import { formatPercent } from "@/lib/format";
import { CATEGORY, FEED_FORMAT, RULE_TYPE, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { checkedAgainst } from "./data";
import type { FeedForm } from "./rule-handling";

export const FEED_PARTS = {
  basics: { title: "Basics", icon: SlidersHorizontalIcon, paths: ["name", "enabled", "category", "format", "format_options"] },
  rules: { title: "Which rules it keeps", icon: ListFilterIcon, paths: ["modes", "rule_policy"] },
  gates: { title: "Update gates", icon: ScaleIcon, paths: ["update_gates"] },
  safety: { title: "Safety check", icon: SearchCheckIcon, paths: ["safety_check_against"] },
} satisfies Record<string, Part>;

function rulesSay(v: FeedDef): string {
  const kept = (["dns", "ip", "browser"] as const).filter((t) => (v.modes?.[t]?.mode ?? (t === "browser" ? "drop" : "replace")) !== "drop");
  return kept.length > 0 ? `Keeps ${kept.map((t) => label(RULE_TYPE, t)).join(", ")} rules` : "Keeps no rule";
}

function gatesSay(v: FeedDef): string {
  const g = v.update_gates ?? {};
  const unread = `Rejected when over ${formatPercent(g.max_parse_error_ratio ?? 0, 2)} of its lines cannot be read`;
  return v.provider ? `Held when over ${formatPercent(g.max_change_ratio ?? 0, 2)} changes. ${unread}` : unread;
}

export function FeedSteps({ api, overridden, children }: Readonly<{ api: FeedForm; overridden: Overridden[]; children: React.ReactNode }>) {
  const v = api.v;
  const against = checkedAgainst(v);
  const card = (id: keyof typeof FEED_PARTS, says: string): StepCard => ({ id, ...FEED_PARTS[id], says, ...marksIn(api, FEED_PARTS[id].paths, overridden) });
  return (
    <Steps
      label="What this feed does"
      lanes={[
        { cards: [card("basics", `${label(FEED_FORMAT, v.format ?? "adblock")}, ${label(CATEGORY, v.category ?? "mixed")}${v.enabled === false ? ". Off: not updated" : ""}`)] },
        {
          title: "What happens to an update, in order",
          ends: "The bundles it is in",
          order: true,
          cards: [
            card("rules", rulesSay(v)),
            card("gates", gatesSay(v)),
            card("safety", against.length > 0 ? `Compared with ${against.map(escapeControl).join(", ")}: findings to review` : "Not checked"),
          ],
        },
      ]}
    >
      {children}
    </Steps>
  );
}
