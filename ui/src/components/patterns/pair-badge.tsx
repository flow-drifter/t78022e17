import * as React from "react";
import { Link, type LinkProps } from "@tanstack/react-router";
import { SafeText } from "@/components/patterns/text";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";
import { TONE_ICON, type Tone } from "./status";

const TONE_BORDER: Record<Tone, string> = {
  neutral: "border-border",
  ok: "border-ok/50",
  attention: "border-attention/60",
  critical: "border-critical/50",
  info: "border-info/50",
  observing: "border-observing/50",
};

/**
 * A paired key/value badge (DESIGN §6.2; #123): `Format | Adblock`, `Bundle | block-common`.
 * Used wherever a value would otherwise stand without its field. With `to` the badge links to
 * the object the value names. A tone adds an icon and a border, never the meaning. Read by a
 * screen reader as "Format: Adblock".
 */
export function PairBadge({
  k,
  children,
  to,
  params,
  search,
  tone = "neutral",
  mono,
  className,
}: {
  /** The field's label (terminology record), e.g. "Format". */
  k: string;
  /** The value: text (shown escaped) or nodes. */
  children: React.ReactNode;
  to?: LinkProps["to"];
  params?: Record<string, string>;
  search?: Record<string, unknown>;
  tone?: Tone;
  /** The value is an id, a name, an address or a rule. */
  mono?: boolean;
  className?: string;
}) {
  const Icon = tone === "neutral" ? null : TONE_ICON[tone];
  const value = typeof children === "string" ? <SafeText>{children}</SafeText> : children;
  const body = (
    <>
      <span className="flex items-center gap-1 bg-muted px-1.5 py-0.5 text-muted-foreground">
        {Icon && <Icon className="size-3 shrink-0" aria-hidden />}
        {k}
        <span className="sr-only">: </span>
      </span>
      <span className={cn("min-w-0 truncate px-1.5 py-0.5 font-medium text-foreground", mono && "font-mono font-normal")}>{value}</span>
    </>
  );
  const cls = cn(
    "inline-flex max-w-full min-w-0 items-stretch divide-x overflow-hidden rounded-md border bg-card text-caption",
    TONE_BORDER[tone],
    to && "transition-colors hover:border-primary hover:[&>span:last-child]:text-primary hover:[&>span:last-child]:underline",
    className,
  );
  if (to) {
    return (
      <Link to={to} params={params as never} search={search as never} data-slot="pair-badge" data-tone={tone} className={cls} aria-label={typeof children === "string" ? `${k}: ${escapeControl(children)}` : undefined}>
        {body}
      </Link>
    );
  }
  return (
    <span data-slot="pair-badge" data-tone={tone} className={cls}>
      {body}
    </span>
  );
}

/** A wrapping group of paired badges. */
export function PairBadges({ children, className, label }: { children: React.ReactNode; className?: string; label?: string }) {
  return (
    <div role={label ? "group" : undefined} aria-label={label} className={cn("flex min-w-0 flex-wrap items-center gap-1.5", className)}>
      {children}
    </div>
  );
}
