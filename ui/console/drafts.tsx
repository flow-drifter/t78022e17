import { Dialog } from "@base-ui/react/dialog";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ComponentProps,
  type FocusEvent,
  type RefObject,
} from "react";
import { useShellOverlay } from "./overlay-context";

// Settings and Records stay mounted when another inspector tab is visible.
export function hasDraft(root: ParentNode = document) {
  return !!root.querySelector("[data-unsaved]:not([data-finishing])");
}

export type DiscardPromptOptions = Readonly<{
  finalFocus?: ComponentProps<typeof Dialog.Popup>["finalFocus"];
}>;

export function useDiscardPrompt(scope?: RefObject<ParentNode | null>, options?: DiscardPromptOptions) {
  const active = useShellOverlay();
  const [pending, setPending] = useState<() => void>();
  const clear = useCallback(() => setPending(undefined), []);
  useEffect(() => {
    if (!active) setPending(undefined);
  }, [active]);
  const guard = useCallback(
    (proceed: () => void) => {
      const target = scope ? scope.current : document;
      if (!target || !hasDraft(target)) {
        proceed();
        return true;
      }
      setPending(() => proceed);
      return false;
    },
    [scope],
  );
  const dialog = (
    <Dialog.Root open={active && !!pending} onOpenChange={(open) => !open && setPending(undefined)}>
      <Dialog.Portal>
        <Dialog.Backdrop forceRender className="scrim discard-scrim" />
        <Dialog.Popup
          className="popup editor discard-dialog"
          role="alertdialog"
          finalFocus={active ? options?.finalFocus : false}
        >
          <Dialog.Title>Discard unsaved changes?</Dialog.Title>
          <Dialog.Description>Your changes haven’t been applied.</Dialog.Description>
          <div className="editor-footer">
            {/* Stop click bubbling across React portals so outer click handlers do not fire. */}
            <Dialog.Close type="button" className="secondary action" onClick={(e) => e.stopPropagation()}>
              Keep editing
            </Dialog.Close>
            <button
              type="button"
              className="primary action destructive"
              onClick={(e) => {
                e.stopPropagation();
                const action = pending;
                setPending(undefined);
                action?.();
              }}
            >
              Discard changes
            </button>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
  return { guard, clear, dialog };
}

export function useScopedDiscardDialog() {
  const popupRef = useRef<HTMLDivElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);
  const discardingRef = useRef(false);
  const { guard, clear, dialog } = useDiscardPrompt(bodyRef, {
    finalFocus: () => {
      if (discardingRef.current) return false;
      const last = lastFocusedRef.current;
      if (last?.isConnected && popupRef.current?.contains(last)) return last;
      return popupRef.current;
    },
  });
  const onFocusCapture = useCallback((e: FocusEvent) => {
    if (e.target instanceof HTMLElement && popupRef.current?.contains(e.target)) {
      lastFocusedRef.current = e.target;
    }
  }, []);
  const reset = useCallback(() => {
    discardingRef.current = false;
    clear();
  }, [clear]);
  const beginClose = useCallback(() => {
    discardingRef.current = true;
    clear();
  }, [clear]);
  return { popupRef, bodyRef, guard, reset, beginClose, dialog, onFocusCapture };
}
