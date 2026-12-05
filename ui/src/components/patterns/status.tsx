import * as React from "react";
import { CircleAlertIcon, CircleCheckIcon, CircleDashedIcon, EyeIcon, InfoIcon, ShieldIcon, TriangleAlertIcon, type LucideIcon } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { MODE, type Mode } from "@/lib/terms";
import { cn } from "@/lib/utils";

/**
 * The status roles of the design system (DESIGN §7). A tone only reinforces: every use carries
 * an icon and words, so meaning never depends on colour (DESIGN §8.3).
 */
export type Tone = "neutral" | "ok" | "attention" | "critical" | "info" | "observing";

export const TONE_ICON: Record<Tone, LucideIcon> = {
  neutral: CircleDashedIcon,
  ok: CircleCheckIcon,
  attention: TriangleAlertIcon,
  critical: CircleAlertIcon,
  info: InfoIcon,
  observing: EyeIcon,
};

/** Text and border for a tone on the page or a card. */
export const TONE_TEXT: Record<Tone, string> = {
  neutral: "text-muted-foreground",
  ok: "text-ok-foreground",
  attention: "text-attention-foreground",
  critical: "text-critical-foreground",
  info: "text-info-foreground",
  observing: "text-observing-foreground",
};

/** A tinted surface with its border and text. */
export const TONE_SURFACE: Record<Tone, string> = {
  neutral: "border-border bg-muted text-foreground",
  ok: "border-ok/40 bg-ok-surface text-ok-foreground",
  attention: "border-attention/50 bg-attention-surface text-attention-foreground",
  critical: "border-critical/40 bg-critical-surface text-critical-foreground",
  info: "border-info/40 bg-info-surface text-info-foreground",
  observing: "border-observing/40 bg-observing-surface text-observing-foreground",
};

/** A status as icon and words. */
export function StatusBadge({
  tone = "neutral",
  icon,
  children,
  title,
  className,
}: {
  tone?: Tone;
  icon?: LucideIcon;
  children: React.ReactNode;
  /** A sentence shown on hover and focus: what the status means. */
  title?: string;
  className?: string;
}) {
  const Icon = icon ?? TONE_ICON[tone];
  const badge = (
    <span
      data-tone={tone}
      tabIndex={title ? 0 : undefined}
      className={cn("inline-flex w-fit max-w-full shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-caption font-medium max-sm:gap-0.5 max-sm:px-1 sm:whitespace-nowrap", TONE_SURFACE[tone], className)}
    >
      <Icon className="size-3 shrink-0" aria-hidden />
      {children}
    </span>
  );
  if (!title) return badge;
  return (
    <Tooltip>
      <TooltipTrigger asChild>{badge}</TooltipTrigger>
      <TooltipContent className="max-w-xs">{title}</TooltipContent>
    </Tooltip>
  );
}

/**
 * Whether something can change a reply (terminology §2): shown beside every check, trial,
 * lookup timing and audit, so "observing" is never mistaken for protection.
 */
export function ModeBadge({ mode, className }: { mode: Mode; className?: string }) {
  const t = MODE[mode];
  return (
    <StatusBadge tone={mode === "observing" ? "observing" : "info"} icon={mode === "observing" ? EyeIcon : ShieldIcon} title={t.help} className={className}>
      {t.label}
    </StatusBadge>
  );
}

/** A dot-free inline status for table cells: icon and words in the tone's text colour. */
export function StatusText({ tone = "neutral", icon, children, className }: { tone?: Tone; icon?: LucideIcon; children: React.ReactNode; className?: string }) {
  const Icon = icon ?? TONE_ICON[tone];
  return (
    <span data-tone={tone} className={cn("inline-flex items-center gap-1.5", TONE_TEXT[tone], className)}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      <span>{children}</span>
    </span>
  );
}
