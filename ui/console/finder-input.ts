import type { KeyboardEvent } from "react";

export function handleFinderInputKey(e: KeyboardEvent<HTMLInputElement>) {
  const list = e.currentTarget.parentElement?.nextElementSibling;
  // eslint-disable-next-line @typescript-eslint/no-deprecated -- WebKit can end composition before keydown, leaving only keyCode 229.
  if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.click();
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    list?.querySelector<HTMLElement>("a,button")?.focus();
  }
}
