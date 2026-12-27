import { useSyncExternalStore } from "react";
import { saveWarnings } from "@/api/save-warnings";
import { session } from "@/api/session";
import { escapeControl } from "@/lib/text";
import { Note } from "../../console/primitives";
import { refKindLabel } from "./references";

const count = (warnings: number) => (warnings === 1 ? "a warning" : `${warnings} warnings`);

/**
 * Core's warnings about what was saved, for every page: they stay through the move to a new
 * entity's page, until its next save here, Dismiss or the end of the session. They say what that save
 * was answered, so a change made in another tab doesn't end them.
 */
export function SaveWarnings() {
  useSyncExternalStore((cb) => session.subscribe(cb), session.generation);
  const kept = useSyncExternalStore(saveWarnings.subscribe, saveWarnings.get);
  // Always rendered: screen readers announce what is added to a live region they already know.
  return (
    <div className="save-warnings" aria-live="polite">
      {kept
        .filter((w) => session.isCurrent(w.mark))
        .map((w) => (
          <Note
            key={w.key}
            severity="warning"
            title={`${refKindLabel(w.kind)} "${escapeControl(w.name)}" saved with ${count(w.messages.length)}`}
            action={
              <button type="button" className="text-link" onClick={() => saveWarnings.dismiss(w.key)}>
                Dismiss
              </button>
            }
          >
            {w.messages.map((message) => (
              <p key={message}>{escapeControl(message)}</p>
            ))}
          </Note>
        ))}
    </div>
  );
}
