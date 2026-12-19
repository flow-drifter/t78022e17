import { Dialog } from "@base-ui/react/dialog";
import { useCallback, useState } from "react";

// Settings and Records stay mounted when another inspector tab is visible.
export function hasDraft() {
  return !!document.querySelector("[data-unsaved]:not([data-finishing])");
}

export function useDiscardPrompt() {
  const [pending, setPending] = useState<() => void>();
  const clear = useCallback(() => setPending(undefined), []);
  function guard(proceed: () => void) {
    if (!hasDraft()) proceed();
    else setPending(() => proceed);
  }
  const dialog = (
    <Dialog.Root open={!!pending} onOpenChange={(open) => !open && setPending(undefined)}>
      <Dialog.Portal>
        <Dialog.Backdrop className="scrim" />
        <Dialog.Popup className="popup editor">
          <Dialog.Title>Discard unsaved changes?</Dialog.Title>
          <Dialog.Description>Your changes haven’t been applied.</Dialog.Description>
          <div className="editor-footer">
            <Dialog.Close className="secondary action">Keep editing</Dialog.Close>
            <button
              className="primary action destructive"
              onClick={() => {
                setPending(undefined);
                pending?.();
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
