import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { useSaveEntity } from "@/api/queries/entities";
import type { EntityKind, EntityTypes } from "@/api/entities";
import { escapeControl } from "@/lib/text";
import { hasDraft } from "../../console/drafts";
import { firstField } from "../../console/primitives";
import { TitleEditor } from "../../console/title-editor";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

export type Rename = Readonly<{
  id: string;
  name: string;
  /** `from` is the name that the editor started from. */
  save: (name: string, from: string) => Promise<unknown>;
  /** `save` only queues the new name and has said so. */
  queued?: boolean;
  /** Why it can't be renamed at the moment. */
  refusal?: string;
}>;

/** Refuses a rename if the object got another name since the editor started from `from`. */
export function checkRename(current: Readonly<{ id?: string; name?: string }>, name: string, from: string) {
  const now = current.name || current.id || "";
  if (now !== from && now !== name) throw new Error(`It was renamed to “${escapeControl(now)}” in the meantime.`);
}

/** Renames one object. Only the name changes, on whatever Core has saved by then. */
export function useRenameEntity(kind: EntityKind, id: string): Rename["save"] {
  const save = useSaveEntity(kind);
  return (name, from) => {
    // Runs on each read, so also on the one after a conflict.
    const named = (current: EntityTypes[EntityKind]) => {
      checkRename(current, name, from);
      return { ...current, name };
    };
    // `over` works out what is sent; the body only names the entity.
    return save.mutateAsync({ id, body: { id, name }, over: named });
  };
}

function RenameTitle({ title, rename }: Readonly<{ title: string; rename: Rename }>) {
  const { notify } = useLiveSession();
  // A save goes on after the inspector closes. Its failure is then shown as a notification.
  const open = useRef(true);
  useEffect(() => {
    open.current = true;
    return () => {
      open.current = false;
    };
  }, []);
  return (
    <TitleEditor
      saved={rename.name}
      refusal={() => rename.refusal ?? (hasDraft() ? "Save or cancel your changes first." : undefined)}
      rename={async (name) => {
        if (name === rename.name) return;
        try {
          await rename.save(name, rename.name);
        } catch (e) {
          const { message } = mapWriteError(e);
          if (!open.current) notify(`Could not rename ${escapeControl(rename.name)}. ${message}`, true);
          throw new Error(message, { cause: e });
        }
        if (!rename.queued) notify(`Renamed to ${escapeControl(name)}`);
      }}
    >
      {title}
    </TitleEditor>
  );
}

// Panels owns the tab strip and scrolling pane. Do not wrap it in another tab body.
export function InspectorShell({
  title,
  rename,
  unsaved,
  startsInForm = false,
  dismiss,
  children,
}: Readonly<{
  title: string;
  /** Leave it out for an object that has no name of its own to change. */
  rename?: Rename;
  /** Marks edits kept outside the forms, so leaving asks first. */
  unsaved?: boolean;
  /** For a new record: the focus goes to the first field. */
  startsInForm?: boolean;
  dismiss: () => void;
  children: ReactNode;
}>) {
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (startsInForm) firstField(body.current)?.focus();
  }, [startsInForm]);
  return (
    <>
      <div className="panel-head">
        {rename ? <RenameTitle key={rename.id} title={title} rename={rename} /> : <strong>{title}</strong>}
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div ref={body} className="panel-body" data-unsaved={unsaved || undefined}>
        {children}
      </div>
    </>
  );
}
