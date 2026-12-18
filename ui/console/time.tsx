import { ActionHint } from "./hint";
import { age, queryTime } from "./model";

const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
const utc = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC", day: "2-digit", month: "short", year: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
});

type Instant = string | number;

export function fullTime(value: Instant) {
  const date = new Date(value);
  const local = queryTime(value);
  return zone === "UTC" ? local + " UTC" : local + "\n" + utc.format(date).replace(",", "") + " UTC";
}

// Keep the machine-readable instant and both time zones even on compact labels.
export function timestamp(value: Instant, label = queryTime(value)) {
  const title = fullTime(value);
  return (
    <ActionHint hint={<span className="time-hint">{title}</span>}>
      <time dateTime={new Date(value).toISOString()} title="" aria-label={label + " · " + title}>{label}</time>
    </ActionHint>
  );
}

// Device and edge APIs report Unix seconds. Other numeric instants are milliseconds.
export function relativeTime(value?: Instant | null, at?: number) {
  if (!value) return "—";
  return timestamp(typeof value === "number" ? value * 1000 : value, age(value, at));
}
