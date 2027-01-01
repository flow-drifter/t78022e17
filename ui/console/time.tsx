import type { FocusEventHandler, KeyboardEventHandler } from "react";
import { ActionHint, TouchHint } from "./hint";
import { age, queryTime } from "./routes";

const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
const utc = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC", day: "2-digit", month: "short", year: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
});

const utcDate = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "2-digit", month: "short", year: "numeric" });

/** One of Core's days (`2027-01-01`), in the form of all other dates. */
export function dayText(day: string) {
  const date = new Date(day);
  return Number.isFinite(date.getTime()) ? utcDate.format(date) : day;
}

type Instant = string | number;
export type TimeOptions = {
  inline?: boolean;
  tabIndex?: number;
  onFocus?: FocusEventHandler<HTMLButtonElement>;
  onKeyDown?: KeyboardEventHandler<HTMLButtonElement>;
};

export function fullTime(value: Instant) {
  const date = new Date(value);
  const local = queryTime(value);
  if (zone === "UTC") return local + " UTC";
  const offset = -date.getTimezoneOffset();
  const minutes = Math.abs(offset);
  const hours = String(Math.floor(minutes / 60)).padStart(2, "0");
  const remainder = String(minutes % 60).padStart(2, "0");
  return local + " UTC" + (offset < 0 ? "-" : "+") + hours + ":" + remainder + "\n" + utc.format(date).replace(",", "") + " UTC";
}

// Keep the machine-readable instant and both time zones even on compact labels.
export function timestamp(value: Instant, label?: string, options?: TimeOptions) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "—";
  const text = label ?? queryTime(value);
  const title = fullTime(value);
  const element = (
    <time dateTime={date.toISOString()} title="" aria-label={text + " · " + title}>
      {text}
    </time>
  );
  if (options?.inline) {
    return <ActionHint selectable hint={<span className="time-hint">{title}</span>}>{element}</ActionHint>;
  }
  return (
    <TouchHint selectable hint={<span className="time-hint">{title}</span>}>
      <button
        type="button"
        className="time-trigger"
        tabIndex={options?.tabIndex}
        onFocus={options?.onFocus}
        onKeyDown={options?.onKeyDown}
      >
        {element}
      </button>
    </TouchHint>
  );
}

// Device and edge APIs report Unix seconds. Other numeric instants are milliseconds.
export function relativeTime(value?: Instant | null, at?: number, options?: TimeOptions) {
  if (!value) return "—";
  return timestamp(typeof value === "number" ? value * 1000 : value, age(value, at), options);
}

// Compute the next row index for roving-tabindex timestamp tables (Diagnostics).
export function nextTimeRowIndex(key: string, rowIndex: number, count: number) {
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  if (key === "ArrowDown") return Math.min(count - 1, rowIndex + 1);
  if (key === "ArrowUp") return Math.max(0, rowIndex - 1);
  return -1;
}
