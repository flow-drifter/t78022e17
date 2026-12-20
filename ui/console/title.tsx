import { isComposingKey } from "./keyboard";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Pencil } from "lucide-react";
import { isArea, newKind } from "./catalog";
import type { DetailProps } from "./inventory";
import type { List } from "./model";

// A title edit saves just the name, leaving unrelated Settings drafts untouched.
function renameAction(page: List, id: string, { data, demo }: DetailProps) {
  if (page === "clients" || page === "unifi") {
    const device = data[page].find((d) => d.id === id);
    if (!device) return;
    if ("standalone" in device) {
      const edgeId = device.standalone.id;
      return (name: string) => demo.saveEdge(edgeId, { ...demo.edgeView(edgeId).stored, name });
    }
    if (data.active(device.edge)) return (name: string) => demo.rename(device, name);
  }
  if (page === "profiles") return (name: string) => demo.editProfile(id, { name });
  if (page === "feeds") return (name: string) => demo.editFeed(id, { name });
  if (page === "bundles") return (name: string) => demo.editBundle(id, name);
  if (page === "upstreams" && data.upstreams.some((u) => u.id === id && u.owner)) return;
  if (isArea(page) && newKind(page)) return (name: string) => demo.renameEntry(page, id, name);
}

export function RecordTitle({
  page,
  id,
  saved,
  ctx,
  children,
}: Readonly<{
  page: List;
  id: string;
  saved: string;
  ctx: DetailProps;
  children: ReactNode;
}>) {
  const rename = renameAction(page, id, ctx);
  const [name, setName] = ctx.nameDraft;
  const [text, setText] = useState<string>();
  const [error, setError] = useState("");
  const trigger = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const editing = text !== undefined;
  useEffect(() => {
    if (editing) input.current?.focus();
  }, [editing]);
  if (!rename)
    return (
      <strong className={page === "queries" ? "query-title" : undefined} title={saved}>
        {children}
      </strong>
    );
  function finish(restoreFocus: boolean) {
    setText(undefined);
    setError("");
    if (restoreFocus) requestAnimationFrame(() => trigger.current?.focus({ preventScroll: true }));
  }
  if (text === undefined)
    return (
      <button
        type="button"
        ref={trigger}
        className="title-rename"
        aria-label={"Rename " + saved}
        title={"Rename " + saved}
        onClick={() => setText(name)}
      >
        <Pencil aria-hidden size={13} />
        <strong>{children}</strong>
      </button>
    );
  function save(enter: boolean) {
    if (!rename || text == null) return;
    const next = text.trim();
    if (!next) {
      if (enter) setError("Enter a name.");
      else finish(false);
      return;
    }
    if (next !== saved && (enter || text !== name)) {
      try {
        rename(next);
      } catch (e) {
        setError((e as Error).message);
        return;
      }
      ctx.changed("Renamed to " + next);
    }
    if (enter || text !== name) setName(next);
    finish(enter);
  }
  return (
    <div className="title-edit">
      <Pencil aria-hidden size={13} />
      <input
        ref={input}
        aria-label="Rename"
        maxLength={100}
        value={text}
        onFocus={(e) => e.currentTarget.select()}
        aria-invalid={!!error}
        onChange={(e) => {
          setText(e.target.value);
          setError("");
        }}
        onBlur={() => save(false)}
        onKeyDown={(e) => {
          if (isComposingKey(e.nativeEvent)) return;
          if (e.key === "Escape" || e.key === "Enter") {
            e.preventDefault();
            if (e.key === "Escape") finish(true);
            else save(true);
          }
        }}
      />
      {error && <span role="alert">{error}</span>}
    </div>
  );
}
