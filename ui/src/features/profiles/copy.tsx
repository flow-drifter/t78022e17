import * as React from "react";
import { CheckIcon, CopyIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/**
 * A value meant to be pasted somewhere else (a DoH URL, a DoT name, a list's address): the value
 * as text that can be selected, and a button that copies it and says so in place. When the
 * browser refuses the clipboard (an http page, a denied permission) it says to select the text.
 */
export function CopyValue({ value, label }: { value: string; /** The button's name: "Copy the DoH URL of lan-doh". */ label: string }) {
  const [state, setState] = React.useState<"idle" | "copied" | "failed">("idle");
  const timer = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  React.useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 4000);
  };
  return (
    <span data-slot="copy-value" className="inline-flex max-w-full min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
      <code className="min-w-0 rounded bg-muted px-1.5 py-0.5 font-mono text-small break-all">{value}</code>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={label} onClick={() => void copy()}>
        {state === "copied" ? <CheckIcon /> : <CopyIcon />}
      </Button>
      <span role="status" className="text-caption text-muted-foreground">
        {state === "copied" ? "Copied" : state === "failed" ? "Not copied: select the text instead" : ""}
      </span>
    </span>
  );
}
