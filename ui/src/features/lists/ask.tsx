// A question a save raises before it is sent (DESIGN §6.9): what the save does beyond the
// change that was typed, and a button that says it. The answer is a promise the form waits for.
import * as React from "react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useDraft } from "@/components/patterns/drafts";

export interface Question {
  title: string;
  /** What going on does, in full sentences. */
  body: React.ReactNode;
  confirmLabel: string;
  destructive?: boolean;
}

/**
 * Where the focus goes when a dialog opened by state (it has no trigger of its own) closes: back
 * to what had it when the dialog opened (DESIGN §8.1), unless that is gone or the page has moved
 * the focus to an outcome meanwhile. For `onCloseAutoFocus`.
 */
function returnFocusTo(opener: Element | null, e: Event) {
  e.preventDefault();
  const lost = document.activeElement === null || document.activeElement === document.body;
  if (lost && opener instanceof HTMLElement && opener.isConnected && opener !== document.body) opener.focus();
}

/**
 * `onCloseAutoFocus` for a dialog that is mounted when it opens. `from` is what had the focus when
 * the dialog was asked for, for one that opens only after an answer from core: a button disabled
 * while that is awaited has lost the focus by the time the dialog mounts.
 */
export function useReturnFocus(from?: Element | null) {
  const [opener] = React.useState(() => from ?? document.activeElement);
  return React.useCallback((e: Event) => returnFocusTo(opener, e), [opener]);
}

/** `ask` opens `dialog` and resolves to the reader's answer; closing it any other way answers no. */
export function useAsk() {
  const [open, setOpen] = React.useState<(Question & { answer: (yes: boolean) => void }) | null>(null);
  const opener = React.useRef<Element | null>(null);
  const ask = React.useCallback((q: Question) => {
    opener.current = document.activeElement;
    return new Promise<boolean>((resolve) => setOpen({ ...q, answer: resolve }));
  }, []);
  const end = (yes: boolean) => {
    open?.answer(yes);
    setOpen(null);
  };
  const dialog = (
    <AlertDialog open={open !== null} onOpenChange={(o) => !o && end(false)}>
      <AlertDialogContent data-slot="ask" onCloseAutoFocus={(e) => returnFocusTo(opener.current, e)}>
        <AlertDialogHeader>
          <AlertDialogTitle>{open?.title}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-body text-foreground">{open?.body}</div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Keep editing</AlertDialogCancel>
          <AlertDialogAction destructive={open?.destructive} onClick={() => end(true)}>
            {open?.confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
  return { ask, dialog };
}

/** Tells the draft scope around it that something outside the scope holds unsaved work. */
export function DraftMark({ dirty }: { dirty: boolean }) {
  useDraft(dirty);
  return null;
}
