// The way to "Find a setting" from any page: the top bar's button and Ctrl/⌘ K. The search reads
// every settings form's names, so it is loaded when first opened.
import * as React from "react";
import { SearchIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

const FindSettingDialog = React.lazy(() => import("./dialog"));

export function FindSettingButton() {
  const [open, setOpen] = React.useState(false);
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Not over another dialog: its draft would be left under this one.
      if (e.key.toLowerCase() !== "k" || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || document.querySelector("[role=dialog], [role=alertdialog]")) return;
      e.preventDefault();
      setOpen(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <>
      <Button variant="ghost" size="sm" className="gap-1.5 px-2 text-muted-foreground" aria-label="Find a setting" aria-keyshortcuts="Control+K Meta+K" title="Find a setting (Ctrl or ⌘ K)" onClick={() => setOpen(true)}>
        <SearchIcon aria-hidden />
        <span className="hidden md:inline">Find a setting</span>
      </Button>
      {open && (
        <React.Suspense fallback={null}>
          <FindSettingDialog onClose={() => setOpen(false)} />
        </React.Suspense>
      )}
    </>
  );
}
