import { useEffect, useLayoutEffect, useRef, useState, type InputHTMLAttributes } from "react";
import { useNavigate, useRouter, useSearch } from "@tanstack/react-router";

/** The input filters rows immediately. The URL records a pause in typing or a completed edit. */
export function useListFilter(from: "/feeds" | "/feed-providers") {
  const search = useSearch({ from });
  const navigate = useNavigate({ from });
  const router = useRouter();
  const query = search.q ?? "";
  const [text, setText] = useState(query);
  const timer = useRef<number | undefined>(undefined);
  const composing = useRef(false);
  const written = useRef<string | null>(null);

  function cancel() {
    window.clearTimeout(timer.current);
    timer.current = undefined;
  }
  useEffect(() => cancel, []);
  useLayoutEffect(() => {
    // Back and shared links replace the draft. An acknowledgement of our own write can arrive
    // after the next keystroke and must leave that newer edit and its timer intact.
    if (written.current !== query) {
      cancel();
      setText(query);
    }
    written.current = null;
  }, [query]);

  function commit(value: string) {
    cancel();
    const next = value.trim() ? value : "";
    if (next === query || router.latestLocation.pathname !== from) return;
    written.current = next;
    void navigate({ search: prev => ({ ...prev, q: next || undefined }), replace: true, resetScroll: false });
  }
  function edit(value: string) {
    setText(value);
    cancel();
    if (!composing.current) {
      const href = router.latestLocation.href;
      timer.current = window.setTimeout(() => {
        if (router.latestLocation.href === href) commit(value);
      }, 180);
    }
  }
  const inputProps: InputHTMLAttributes<HTMLInputElement> = {
    value: text,
    maxLength: 512,
    onChange: e => edit(e.currentTarget.value),
    onBlur: e => { if (timer.current !== undefined && !composing.current) commit(e.currentTarget.value); },
    onCompositionStart: () => { composing.current = true; cancel(); },
    onCompositionEnd: e => { composing.current = false; edit(e.currentTarget.value); },
  };
  return { text, inputProps, cancel };
}
