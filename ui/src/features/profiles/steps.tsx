// What a profile does to a query, as the cards its two editing tabs open with
// (`patterns/steps.tsx`). The order is the edge's (`apps/picket-edge/src/dns/pipeline.rs`): a temporary
// allow and the allow bundles are read before the block bundles, and the lookups asked before
// answering run while the name is resolved. A card's id is its fields' `section` (model.ts).
import { BellIcon, BugPlayIcon, GlobeIcon, HourglassIcon, MessageSquareXIcon, ScanSearchIcon, ShieldBanIcon, ShieldCheckIcon, BrickWallShieldIcon, SlidersHorizontalIcon, TimerIcon, type LucideIcon } from "lucide-react";
import { Steps, type StepCard, type StepLane } from "@/components/patterns/steps";
import { formatNumber } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { profileWarnings, valueWords, type ProfileTab, type ProfileValues } from "./model";
import type { ProfileFormApi } from "./profile-form";

/** The parts by id, which is the `section` of their fields, with the tab each is on. */
export const PROFILE_PARTS = {
  basics: { tab: "settings", title: "Basics", icon: SlidersHorizontalIcon },
  allows: { tab: "settings", title: "Temporary allows", icon: HourglassIcon },
  allow: { tab: "protection", title: "Allow bundles", icon: ShieldCheckIcon },
  block: { tab: "protection", title: "Block bundles", icon: ShieldBanIcon },
  lookups: { tab: "protection", title: "Lookup providers", icon: ScanSearchIcon },
  answers: { tab: "settings", title: "Answers and resolution", icon: TimerIcon },
  firewall: { tab: "settings", title: "Edge firewall", icon: BrickWallShieldIcon },
  blocked: { tab: "protection", title: "Blocked replies", icon: MessageSquareXIcon },
  trial: { tab: "protection", title: "Bundles on trial", icon: BugPlayIcon },
  alerts: { tab: "settings", title: "Traffic alert rules", icon: BellIcon },
  browser: { tab: "settings", title: "Browser lists", icon: GlobeIcon },
} satisfies Record<string, { tab: ProfileTab; title: string; icon: LucideIcon }>;

const few = (ids: string[]) => (ids.length <= 2 ? ids.map(escapeControl).join(", then ") : `${escapeControl(ids[0] ?? "")} and ${formatNumber(ids.length - 1)} more`);

function lookupsSay(v: ProfileValues): string {
  if (v.lookup_providers.length === 0) return "No lookup provider is asked";
  const before = v.lookup_providers.filter((a) => a.timing === "before_answer").map((a) => a.provider);
  const after = v.lookup_providers.length - before.length;
  const says = [];
  if (before.length > 0) says.push(`Asks ${few(before)} before answering, for ${valueWords("before_answer_budget_ms", v)} at most`);
  if (after > 0) says.push(`${before.length > 0 ? "" : "Asks "}${formatNumber(after)} afterwards, for alerts`);
  return says.join("; ");
}

const SAYS: Record<keyof typeof PROFILE_PARTS, (v: ProfileValues) => string> = {
  allows: (v) => (v.temporary_allows.self_service ? `A device may allow a name for itself, for up to ${valueWords("temporary_allows.max_duration", v)}` : "A device cannot allow a name for itself"),
  allow: (v) => (v.allow.length ? `A match in ${few(v.allow)} is answered` : "No allow bundle"),
  block: (v) => (v.block.length ? `A match in ${few(v.block)} is blocked` : "No block bundle"),
  lookups: lookupsSay,
  answers: (v) => `Resolved, then kept for ${v.ttl.min ? valueWords("ttl.min", v) + " to" : "up to"} ${valueWords("ttl.max", v)}`,
  firewall: (v) => (v.firewall.add_entries ? "Opens the edge's firewall for the addresses in the answer" : "Answers open nothing in the edge's firewall"),
  blocked: (v) => `${valueWords("block_response.type", v)}, kept ${valueWords("block_response.ttl", v)}`,
  trial: (v) => (v.trial_bundles.length ? `${few(v.trial_bundles)}: counted, nothing blocked` : "No bundle is on trial"),
  basics: (v) => `Asks ${escapeControl(v.upstream_group || "no upstream group")}. Query log: ${valueWords("query_log", v)}`,
  alerts: (v) => (v.traffic_alerts.feed_categories.length ? `A block by a feed raises an alert for: ${valueWords("traffic_alerts.feed_categories", v)}` : "Blocks by a feed raise no alert"),
  browser: (v) => (v.browser_list.enabled ? "Published for a browser's content blocker" : "Not published"),
};

export function ProfileSteps({ api, tab, children }: Readonly<{ api: ProfileFormApi; tab: ProfileTab; children: React.ReactNode }>) {
  const warn = profileWarnings(api.v);
  const card = (id: keyof typeof PROFILE_PARTS): StepCard => ({ id, ...PROFILE_PARTS[id], says: SAYS[id](api.v), warned: warn[id] !== undefined, ...api.marksIn(id) });
  const lanes: StepLane[] = [
    { cards: [card("basics")] },
    {
      title: "What happens to a query, in order",
      ends: "Reply to the device",
      order: true,
      cards: [
        card("allows"),
        card("allow"),
        card("block"),
        [card("lookups"), card("answers")],
        card("firewall"),
      ],
    },
    {
      title: "Around it",
      cards: [
        card("blocked"),
        card("trial"),
        card("alerts"),
        card("browser"),
      ],
    },
  ];
  return (
    <Steps label="What this profile does" lanes={lanes} tab={tab} start={tab === "settings" ? "basics" : "block"}>
      {children}
    </Steps>
  );
}
