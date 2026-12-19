import { useId, type ReactElement, type ReactNode } from "react";
import { Tooltip } from "@base-ui/react/tooltip";

export function ActionHint({
  hint,
  children,
  disabled = false,
}: {
  hint: ReactNode;
  children: ReactElement;
  disabled?: boolean;
}) {
  const description = useId();
  if (!hint) return children;
  return (
    <Tooltip.Root disableHoverablePopup>
      <Tooltip.Trigger aria-describedby={description} delay={200} closeOnClick={!disabled} render={children} />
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
