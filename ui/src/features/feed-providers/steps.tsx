// What a check of a feed provider does, as the cards its Settings tab opens with
// (`patterns/steps.tsx`).
import { ClockIcon, DownloadIcon, FilesIcon, SlidersHorizontalIcon } from "lucide-react";
import { Steps, type Part, type StepCard } from "@/components/patterns/steps";
import type { Overridden } from "@/components/patterns/overrides";
import type { FeedProviderDef } from "@/api/types";
import { marksIn } from "@/features/lists/settings";
import { isPlain } from "@/features/lists/inherit";
import { formatSeconds, parseDuration } from "@/lib/format";
import { escapeControl, hostOf } from "@/lib/text";
import type { ProviderForm } from "./settings";

export const PROVIDER_PARTS = {
  basics: { title: "Basics", icon: SlidersHorizontalIcon, paths: ["name", "proxy", "trust_store", "enabled"] },
  trigger: { title: "When it is checked", icon: ClockIcon, paths: ["trigger"] },
  source: { title: "Where its files come from", icon: DownloadIcon, paths: ["module", "config"] },
  files: { title: "Which files become feeds", icon: FilesIcon, paths: ["files", "exclude"] },
} satisfies Record<string, Part>;

function triggerSays(t: FeedProviderDef["trigger"]): string {
  const least = typeof t?.min_interval === "string" ? `, at most every ${formatSeconds(parseDuration(t.min_interval))}` : "";
  if (t?.kind === "cron") return `At fixed times: ${escapeControl(t.cron)} UTC${least}`;
  if (t?.kind === "sqs") return `When a queue message matches${least}`;
  return `When a change is likely${least}`;
}

function sourceSays(v: FeedProviderDef): string {
  const c = isPlain(v.config) ? v.config : {};
  const text = (x: unknown) => (typeof x === "string" ? x : "");
  const from = [text(c.owner), text(c.repo)].filter(Boolean).join("/") || hostOf(text(c.url));
  return from ? `${escapeControl(v.module ?? "")}: ${escapeControl(from)}` : `The ${escapeControl(v.module ?? "")} module`;
}

function filesSay(v: FeedProviderDef): string {
  const files = v.files ?? [];
  const out = (v.exclude ?? []).length;
  const taken = files.length === 1 ? escapeControl(files[0]?.match ?? "") : `${files.length || "No"} patterns`;
  return out > 0 ? `${taken}, ${out} excluded` : taken;
}

export function ProviderSteps({ api, overridden, children }: Readonly<{ api: ProviderForm; overridden: Overridden[]; children: React.ReactNode }>) {
  const v = api.v;
  const card = (id: keyof typeof PROVIDER_PARTS, says: string): StepCard => ({ id, ...PROVIDER_PARTS[id], says, ...marksIn(api, PROVIDER_PARTS[id].paths, overridden) });
  return (
    <Steps
      label="What this provider does"
      lanes={[
        { cards: [card("basics", v.enabled === false ? "Off: not checked" : "On: checked for changes")] },
        {
          title: "How a check runs, in order",
          ends: "Its feeds are updated",
          order: true,
          cards: [
            card("trigger", triggerSays(v.trigger)),
            card("source", sourceSays(v)),
            card("files", filesSay(v)),
          ],
        },
      ]}
    >
      {children}
    </Steps>
  );
}
