import { useState } from "react";
import { useNavigate, useSearch } from "@tanstack/react-router";

/** Update the input immediately so typing in the middle preserves the caret while the URL changes. */
export function useListFilter(from: "/feeds" | "/feed-providers") {
  const search = useSearch({ from });
  const navigate = useNavigate({ from });
  const query = search.q ?? "";
  const [previousQuery, setPreviousQuery] = useState(query);
  const [text, setText] = useState(query);
  if (query !== previousQuery) {
    setPreviousQuery(query);
    setText(query);
  }
  function changeText(value: string) {
    setText(value);
    void navigate({
      search: prev => ({ ...prev, q: value.trim() ? value : undefined }),
      replace: true,
      resetScroll: false,
    });
  }
  return { text, changeText };
}
