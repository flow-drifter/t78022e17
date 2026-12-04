import { useEffect, useLayoutEffect, useRef, useState, type InputHTMLAttributes } from "react";
import { useLocation, useNavigate, useRouter, type ParsedLocation } from "@tanstack/react-router";
import { parseListFilterSearch } from "./search";

function sameEntry(a: ParsedLocation, b: ParsedLocation) {
  return a.href === b.href && a.state.__TSR_key === b.state.__TSR_key;
}

/** The input filters rows immediately. The URL records a pause in typing or a completed edit. */
export function useListFilter(from: "/feeds" | "/feed-providers") {
  const { href, search, state } = useLocation();
  const navigate = useNavigate({ from });
  const router = useRouter();
  const query = parseListFilterSearch(search).q ?? "";
  const [text, setText] = useState(query);
  const [inputKey, setInputKey] = useState(0);
  const pending = useRef<{ timer: number; flush: () => void } | null>(null);
  const composition = useRef<ParsedLocation | null>(null);
  const written = useRef<{ query: string; index: number } | null>(null);

  function cancel() {
    window.clearTimeout(pending.current?.timer);
    pending.current = null;
  }
  useEffect(() => cancel, []);
  useLayoutEffect(() => {
    // Back and shared links replace the draft. An acknowledgement of our own write can arrive
    // after the next keystroke and must leave that newer edit and its timer intact.
    if (written.current?.query === query && written.current.index === state.__TSR_index) {
      if (composition.current) composition.current = router.latestLocation;
    } else {
      cancel();
      if (composition.current && !sameEntry(composition.current, router.latestLocation)) {
        // Detach the old input so a trailing native IME event cannot edit the restored view.
        composition.current = null;
        setInputKey(key => key + 1);
      }
      setText(query);
    }
    written.current = null;
  }, [query, href, state.__TSR_index, state.__TSR_key, router]);

  function commit(value: string, entry: typeof router.latestLocation) {
    cancel();
    const current = router.latestLocation;
    if (current.pathname !== from || !sameEntry(entry, current)) return;

    const next = value.trim() ? value : "";
    if (next === (parseListFilterSearch(current.search).q ?? "")) return;
    written.current = { query: next, index: current.state.__TSR_index };
    void navigate({ search: prev => ({ ...prev, q: next || undefined }), replace: true, resetScroll: false });
  }
  function edit(value: string) {
    setText(value);
    cancel();
    const entry = router.latestLocation;
    const flush = () => commit(value, entry);
    pending.current = { timer: window.setTimeout(flush, 180), flush };
  }
  const inputProps: InputHTMLAttributes<HTMLInputElement> = {
    value: text,
    maxLength: 512,
    onChange: e => {
      if (!composition.current) edit(e.currentTarget.value);
      else if (sameEntry(composition.current, router.latestLocation)) setText(e.currentTarget.value);
    },
    onBlur: () => pending.current?.flush(),
    onCompositionStart: () => { composition.current = router.latestLocation; cancel(); },
    onCompositionEnd: e => {
      if (composition.current && sameEntry(composition.current, router.latestLocation)) {
        composition.current = null;
        edit(e.currentTarget.value);
      }
    },
  };
  return { text, inputKey, inputProps, cancel };
}
