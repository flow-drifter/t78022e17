import { useEffect, useId, useState, type ReactElement, type ReactNode } from "react";
import { Popover } from "@base-ui/react/popover";
import { Tooltip } from "@base-ui/react/tooltip";
import { useShellOverlay } from "./overlay-context";

export function ActionHint({
  hint,
  children,
  disabled = false,
}: Readonly<{
  hint: ReactNode;
  children: ReactElement;
  disabled?: boolean;
}>) {
  const description = useId();
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!active) setOpen(false);
  }, [active]);
  if (!hint) return children;
  if (disabled) return <TouchHint hint={hint}>{children}</TouchHint>;
  return (
    <Tooltip.Root disableHoverablePopup open={active && open} onOpenChange={(next) => setOpen(active && next)}>
      <Tooltip.Trigger aria-describedby={description} delay={200} closeOnClick render={children} />
      <Tooltip.Portal>
        <Tooltip.Positioner className="action-hint" side="bottom" align="center" sideOffset={6} collisionPadding={10}>
          <Tooltip.Popup id={description} role="tooltip" className="popup action-description">
            {hint}
          </Tooltip.Popup>
        </Tooltip.Positioner>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function TouchHint({
  hint,
  children,
}: Readonly<{
  hint: ReactNode;
  children: ReactElement;
}>) {
  const description = useId();
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!active) setOpen(false);
  }, [active]);
  if (!hint) return children;
  return (
    <Popover.Root modal={false} open={active && open} onOpenChange={(next) => setOpen(active && next)}>
      <Popover.Trigger
        openOnHover
        delay={200}
        closeDelay={0}
        aria-haspopup={false}
        aria-describedby={active && open ? description : undefined}
        onFocus={(e) => {
          if (active && e.currentTarget.matches(":focus-visible")) setOpen(true);
        }}
        onKeyDown={(e) => {
          // Close before the browser picks the next Tab stop so it skips the popover guards.
          if (e.key === "Tab") setOpen(false);
        }}
        onBlur={() => setOpen(false)}
        render={children}
      />
      <Popover.Portal>
        <Popover.Positioner className="action-hint" side="bottom" align="center" sideOffset={6} collisionPadding={10}>
          <Popover.Popup id={description} role="tooltip" className="popup action-description" initialFocus={false}>
            {hint}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
