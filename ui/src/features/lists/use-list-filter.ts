import { useEffect, useLayoutEffect, useRef, useState, type InputHTMLAttributes } from "react";
import { useLocation, useNavigate, useRouter } from "@tanstack/react-router";
import { parseListFilterSearch } from "./search";

/** The input filters rows immediately. The URL records a pause in typing or a completed edit. */
export function useListFilter(from: "/feeds" | "/feed-providers") {
  const { href, search, state } = useLocation();
  const navigate = useNavigate({ from });
  const router = useRouter();
  const query = parseListFilterSearch(search).q ?? "";
  const [text, setText] = useState(query);
  const timer = useRef<number | undefined>(undefined);
  const composing = useRef(false);
  const written = useRef<{ query: string; index: number } | null>(null);

  function cancel() {
    window.clearTimeout(timer.current);
    timer.current = undefined;
  }
  useEffect(() => cancel, []);
  useLayoutEffect(() => {
    // Back and shared links replace the draft. An acknowledgement of our own write can arrive
    // after the next keystroke and must leave that newer edit and its timer intact.
    if (written.current?.query !== query || written.current.index !== state.__TSR_index) {
      cancel();
      setText(query);
    }
    written.current = null;
  }, [query, href, state.__TSR_index, state.__TSR_key]);

  function commit(value: string) {
    cancel();
    const next = value.trim() ? value : "";
    if (next === query || router.latestLocation.pathname !== from) return;
    written.current = { query: next, index: state.__TSR_index };
    void navigate({ search: prev => ({ ...prev, q: next || undefined }), replace: true, resetScroll: false });
  }
  function edit(value: string) {
    setText(value);
    cancel();
    if (!composing.current) {
      const entry = router.latestLocation;
      timer.current = window.setTimeout(() => {
        const current = router.latestLocation;
        if (current.href === entry.href && current.state.__TSR_key === entry.state.__TSR_key) commit(value);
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
