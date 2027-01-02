import { useEffect, useId, useState, type MouseEvent, type ReactElement, type ReactNode } from "react";
import { Popover } from "@base-ui/react/popover";
import { Tooltip } from "@base-ui/react/tooltip";
import { useShellOverlay } from "./overlay-context";

type HintProps = Readonly<{
  hint: ReactNode;
  children: ReactElement;
  selectable?: boolean;
}>;

// Portal clicks bubble through the trigger's React ancestors, including links and table rows.
function popupProps(selectable: boolean) {
  return {
    className: selectable ? "popup action-description selectable" : "popup action-description",
    onClick: selectable ? (event: MouseEvent) => event.stopPropagation() : undefined,
  };
}

export function ActionHint({
  hint,
  children,
  disabled = false,
  selectable = false,
}: HintProps & { readonly disabled?: boolean }) {
  const description = useId();
  const active = useShellOverlay();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!active) setOpen(false);
  }, [active]);
  if (!hint) return children;
  if (disabled) return <TouchHint selectable={selectable} hint={hint}>{children}</TouchHint>;
  return (
    <Tooltip.Root disableHoverablePopup={!selectable} open={active && open} onOpenChange={(next) => setOpen(active && next)}>
      <Tooltip.Trigger aria-describedby={description} delay={200} closeOnClick render={children} />
      <Tooltip.Portal>
        <Tooltip.Positioner className="action-hint" side="bottom" align="center" sideOffset={6} collisionPadding={10}>
          <Tooltip.Popup id={description} role="tooltip" {...popupProps(selectable)}>
            {hint}
          </Tooltip.Popup>
        </Tooltip.Positioner>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function TouchHint({ hint, children, selectable = false }: HintProps) {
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
        onBlur={(e) => {
          if (e.relatedTarget?.id !== description) setOpen(false);
        }}
        render={children}
      />
      <Popover.Portal>
        <Popover.Positioner className="action-hint" side="bottom" align="center" sideOffset={6} collisionPadding={10}>
          {/* Returning focus after selecting text would reopen the hint on Escape. */}
          <Popover.Popup
            id={description}
            role="tooltip"
            {...popupProps(selectable)}
            initialFocus={false}
            finalFocus={!selectable}
          >
            {hint}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
