import { Fragment, useState } from "react";
import { timestamp } from "./time";
import { nextRuns } from "../src/lib/cron";
import { Choice, editMark } from "./shared";

const intervals: [string, string][] = [
  ["*/15 * * * *", "Every 15 minutes"],
  ["*/30 * * * *", "Every 30 minutes"],
  ["0 * * * *", "Every hour"],
  ["0 */6 * * *", "Every 6 hours"],
  ["0 */12 * * *", "Every 12 hours"],
];
const weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const date = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});
const pad = (part: string) => part.padStart(2, "0");

export function Schedule({
  label,
  value,
  trigger,
  edited,
  onChange,
}: {
  label: string;
  value: string;
  trigger?: string;
  edited: boolean;
  onChange: (cron: string, trigger: string) => void;
}) {
  // Keep a hand-written expression editable even when it matches a shortcut.
  const [manual, setManual] = useState<string>();
  const cron = value.trim();
  const timed = /^([0-5]?\d) ([01]?\d|2[0-3]) \* \* (\*|[0-6])$/.exec(cron);
  const at = timed ? pad(timed[2] ?? "0") + ":" + pad(timed[1] ?? "0") : "04:00";
  const day = timed && timed[3] !== "*" ? timed[3] ?? "1" : "1";
  const scheduled = !trigger || trigger === "Cron";
  function selection() {
    if (trigger && trigger !== "Cron") return trigger;
    if (manual === value) return "custom";
    if (intervals.some(([id]) => id === cron)) return cron;
    if (!timed) return "custom";
    return timed[3] === "*" ? "daily" : "weekly";
  }
  const mode = selection();
  const options: [string, string][] = [...intervals, ["daily", "Daily"], ["weekly", "Weekly"], ["custom", "Custom cron"]];
  if (trigger) options.unshift(["Dynamic", "Dynamic"], ["SQS", "SQS"]);
  const runs = scheduled ? nextRuns(cron, 2) : null;
  function setTime(time: string, weekday: string) {
    if (!time) return;
    const [hour, minute] = time.split(":");
    onChange(`${Number(minute)} ${Number(hour)} * * ${weekday}`, "Cron");
  }
  function select(id: string) {
    setManual(undefined);
    if (id === "Dynamic" || id === "SQS") onChange(value, id);
    else if (id === "custom") {
      const expression = value || "0 * * * *";
      setManual(expression);
      if (!scheduled) onChange(expression, "Cron");
    } else if (id === "daily" || id === "weekly")
      setTime(mode === "daily" || mode === "weekly" ? at : "04:00", id === "daily" ? "*" : day);
    else onChange(id, "Cron");
  }
  return (
    <div className="field schedule">
      <Choice label={label} value={mode} options={options} edited={edited} onChange={select} />
      {(mode === "daily" || mode === "weekly") && (
        <div className="schedule-time">
          {mode === "weekly" && (
            <Choice
              label="Run on"
              value={day}
              options={weekdays.map((name, i) => [String(i), name])}
              onChange={(d) => setTime(at, d)}
            />
          )}
          <input
            type="time"
            aria-label="Run at (UTC)"
            value={at}
            required
            onChange={(e) => setTime(e.target.value, mode === "daily" ? "*" : day)}
          />
        </div>
      )}
      {mode === "custom" && (
        <input
          aria-label="Cron expression"
          value={value}
          {...editMark(edited)}
          aria-invalid={!runs}
          placeholder="Minute hour day month weekday"
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => {
            setManual(e.target.value);
            onChange(e.target.value, "Cron");
          }}
        />
      )}
      {scheduled && (
        <small role="status" className={runs ? "muted" : "red"}>
          {!runs
            ? "Use five fields in UTC, e.g. 0 4 * * *"
            : runs.length
              ? <>Next {runs.map((d, i) => <Fragment key={+d}>{i > 0 && " · "}{timestamp(+d, date.format(d).replace(",", ""))}</Fragment>)} UTC</>
              : "No runs in the next two years."}
        </small>
      )}
    </div>
  );
}
