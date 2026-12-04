import * as React from "react";
import { CheckIcon, CopyIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";

/** Puts text on the clipboard; false when the browser refuses (no permission, plain HTTP). */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * A value to compare or paste elsewhere (a key fingerprint, a root's fingerprint, a URL), shown
 * whole: a fingerprint is compared character by character, so it wraps and is never cut short.
 * Copying says in words whether it worked, where the button is.
 */
export function CopyValue({ value, label, className }: { value: string; /** What the button copies: "Copy the root's fingerprint". */ label: string; className?: string }) {
  const [state, setState] = React.useState<"idle" | "copied" | "refused">("idle");
  React.useEffect(() => {
    if (state === "idle") return;
    const t = window.setTimeout(() => setState("idle"), 4_000);
    return () => window.clearTimeout(t);
  }, [state]);
  return (
    <span className={cn("inline-flex max-w-full flex-wrap items-center gap-x-1.5 gap-y-1", className)}>
      <code className="min-w-0 rounded bg-muted px-1.5 py-0.5 font-mono text-small break-all">{escapeControl(value)}</code>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={label} onClick={() => { void copyText(value).then((ok) => setState(ok ? "copied" : "refused")); }}>
        {state === "copied" ? <CheckIcon /> : <CopyIcon />}
      </Button>
      <span role="status" className="text-caption text-muted-foreground">
        {state === "copied" ? "Copied" : state === "refused" ? "The browser did not allow copying: select the text instead." : ""}
      </span>
    </span>
  );
}
