import { useEffect, useRef, useState, type ReactNode } from "react";
import { Pencil } from "lucide-react";
import { isComposingKey } from "./keyboard";

/**
 * An inspector title that renames its object: click it, type, then Enter or click elsewhere. Escape
 * cancels. `rename` saves just the name; while it runs the text stays, and so it does if it fails.
 */
export function TitleEditor({
  saved,
  draft = saved,
  refusal,
  rename,
  children,
}: Readonly<{
  saved: string;
  /** The name to start from, when it differs from the saved one. */
  draft?: string;
  /** Why renaming can't start now, asked when it is tried. */
  refusal?: () => string | undefined;
  rename: (name: string) => void | Promise<void>;
  children: ReactNode;
}>) {
  const [text, setText] = useState<string>();
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const editing = text !== undefined;
  useEffect(() => {
    if (editing) input.current?.focus();
  }, [editing]);

  function finish(restoreFocus: boolean) {
    setText(undefined);
    setError("");
    if (restoreFocus) requestAnimationFrame(() => trigger.current?.focus({ preventScroll: true }));
  }

  function fail(e: unknown) {
    setError(e instanceof Error ? e.message : String(e));
  }

  if (text === undefined) {
    return (
      <div className="title-slot">
        <button
          type="button"
          ref={trigger}
          className="title-rename"
          aria-label={"Rename " + saved}
          title={"Rename " + saved}
          onBlur={() => setError("")}
          onClick={() => {
            const reason = refusal?.();
            setError(reason ?? "");
            if (!reason) setText(draft);
          }}
        >
          <Pencil aria-hidden size={13} />
          <strong>{children}</strong>
        </button>
        {error && <span role="alert">{error}</span>}
      </div>
    );
  }

  function save(enter: boolean) {
    if (text === undefined || saving) return;
    const next = text.trim();
    if (!next) {
      if (enter) setError("Enter a name.");
      else finish(false);
      return;
    }
    if (!enter && text === draft) {
      finish(false);
      return;
    }
    try {
      const done = rename(next);
      if (!done) {
        finish(enter);
        return;
      }
      setSaving(true);
      done.then(() => finish(enter), fail).finally(() => setSaving(false));
    } catch (e) {
      fail(e);
    }
  }

  return (
    <div className="title-edit" data-unsaved={text !== draft || undefined}>
      <Pencil aria-hidden size={13} />
      <input
        ref={input}
        aria-label="Rename"
        maxLength={100}
        value={text}
        readOnly={saving}
        aria-busy={saving}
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
            e.stopPropagation();
            if (e.key === "Enter") save(true);
            else if (!saving) finish(true);
          }
        }}
      />
      {error && <span role="alert">{error}</span>}
    </div>
  );
}
