import * as React from "react";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";

/**
 * A record's detail over the collection it was opened from (DESIGN §3). The page keeps which
 * record is open in its URL (`?record=`), so Back closes it and a link opens it; this component
 * is the surface. When it closes, focus goes back to where it was opened from: the element that
 * had focus then, or, when the page was loaded with the record already open, the element
 * `returnFocus` finds (the record's row link).
 */
export function DetailSheet({
  open,
  onClose,
  title,
  description,
  returnFocus,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  /** One sentence, with the link to the record as a page of its own. */
  description?: React.ReactNode;
  returnFocus?: () => HTMLElement | null;
  children: React.ReactNode;
}) {
  const opener = React.useRef<HTMLElement | null>(null);
  const latestReturn = React.useRef(returnFocus);
  React.useEffect(() => {
    latestReturn.current = returnFocus;
  });
  React.useEffect(() => {
    // What had focus when the sheet opened: the row's link, when it was opened from the list.
    if (open) opener.current = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null;
  }, [open]);
  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent
        className="overflow-y-auto sm:max-w-2xl"
        data-slot="detail-sheet"
        onOpenAutoFocus={(e) => {
          // Focus the sheet itself, so its title and description are read. The first control inside
          // is often a badge with a tooltip: focus there showed the tooltip, and Escape then closed
          // the tooltip and not the sheet.
          e.preventDefault();
          (e.currentTarget as HTMLElement).focus();
        }}
        onCloseAutoFocus={(e) => {
          const target = opener.current?.isConnected ? opener.current : (latestReturn.current?.() ?? null);
          if (target) {
            e.preventDefault();
            target.focus();
          }
        }}
      >
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          {description && <SheetDescription>{description}</SheetDescription>}
        </SheetHeader>
        <div className="px-4 pb-4">{children}</div>
      </SheetContent>
    </Sheet>
  );
}
