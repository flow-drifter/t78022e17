import { useEffect, useEffectEvent, type ComponentProps, type FocusEventHandler, type ReactNode, type Ref, type RefObject } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import { useScopedDiscardDialog } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { firstField, PanelScope } from "../../console/primitives";

/**
 * The full side panel that a form for a new record opens in, over the page or panel it was started from.
 * The form inside is the one that the record's own page uses, with its own buttons at the bottom.
 */
export function CreatePanelPopup({
  title,
  popupRef,
  bodyRef,
  inert,
  finalFocus,
  onFocusCapture,
  children,
}: Readonly<{
  title: string;
  popupRef: Ref<HTMLDivElement>;
  bodyRef: RefObject<HTMLDivElement | null>;
  inert: boolean;
  finalFocus?: ComponentProps<typeof Dialog.Popup>["finalFocus"];
  onFocusCapture: FocusEventHandler;
  children: ReactNode;
}>) {
  return (
    <PanelScope>
      <Dialog.Popup
        ref={popupRef}
        className="inspector dependency action-panel"
        aria-label={title}
        inert={inert || undefined}
        initialFocus={(opened) => opened === "touch" || (firstField(bodyRef.current) ?? true)}
        finalFocus={finalFocus}
        onFocusCapture={onFocusCapture}
      >
        <div className="panel-head">
          <Dialog.Title render={<strong />}>{title}</Dialog.Title>
          <Dialog.Close className="icon" aria-label="Close">
            <X />
          </Dialog.Close>
        </div>
        {/* React hands events on to the form that this panel was opened from. */}
        <div ref={bodyRef} className="tab-body" onChange={(e) => e.stopPropagation()}>
          {children}
        </div>
      </Dialog.Popup>
    </PanelScope>
  );
}

/**
 * Where a panel goes: into the panel that holds what it was opened from, as anything beside that one is
 * hidden from screen readers, else into the console, so that its colours and sizes apply.
 */
export function panelContainer(from?: Element | null): HTMLElement | undefined {
  const parent = from?.closest<HTMLElement>("[data-base-ui-portal]");
  return parent ?? document.querySelector<HTMLElement>(".console") ?? undefined;
}

/** A form for a new record that a list's "New" button opens. Its draft survives a session that ends meanwhile. */
export function CreatePanel({
  open,
  title,
  onOpen,
  onClose,
  children,
}: Readonly<{
  open: boolean;
  title: string;
  /** Starts a new form, however the panel came to be opened. */
  onOpen?: () => void;
  onClose: () => void;
  children: (close: () => void) => ReactNode;
}>) {
  const active = useShellOverlay();
  const { popupRef, bodyRef, guard, reset, beginClose, dialog, onFocusCapture } = useScopedDiscardDialog();

  const started = useEffectEvent(() => onOpen?.());
  useEffect(() => {
    if (open) started();
    else reset();
  }, [open, reset]);

  function closeNow() {
    beginClose();
    onClose();
  }

  return (
    <Dialog.Root
      open={open && active}
      disablePointerDismissal
      onOpenChange={(next, details) => {
        if (active && !next && !guard(closeNow)) details.cancel();
      }}
    >
      <Dialog.Portal keepMounted={open} container={panelContainer()}>
        <CreatePanelPopup
          title={title}
          popupRef={popupRef}
          bodyRef={bodyRef}
          inert={!active}
          finalFocus={active ? undefined : false}
          onFocusCapture={onFocusCapture}
        >
          {open && children(closeNow)}
        </CreatePanelPopup>
      </Dialog.Portal>
      {dialog}
    </Dialog.Root>
  );
}
