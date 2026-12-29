import type { KeyboardEvent } from "react";
import { isComposingKey } from "./keyboard";

export function pageMatchesFinder(page: string, name: string, needle: string) {
  if (name.toLowerCase().includes(needle)) return true;
  if (page === "admin") return "password session instance identity".includes(needle);
  if (page === "diagnostics") return "logs".includes(needle);
  if (page === "health") return "status resources cpu memory disk storage queues jobs delivery".includes(needle);
  if (page === "ids") return "suricata rules".includes(needle);
  if (page === "browser") {
    return ["browser lists", "browser extension", "brave", "firefox"].some((alias) => alias.includes(needle));
  }
  return false;
}

/** The first result is what Enter opens, so a new search shows the list from its start. */
export function showFirstResult(input: HTMLInputElement) {
  const list = input.parentElement?.nextElementSibling;
  if (list) list.scrollTop = 0;
}

export function handleFinderInputKey(e: KeyboardEvent<HTMLInputElement>) {
  if (isComposingKey(e.nativeEvent)) return;
  const list = e.currentTarget.parentElement?.nextElementSibling;
  if (e.key === "Enter") {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.click();
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.focus();
  }
}
