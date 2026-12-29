import { Fragment, useState, type ReactNode } from "react";
import { timestamp } from "./time";
import { nextRuns, parseCron } from "../src/lib/cron";
import { Choice, editMark, type ChoiceOption } from "./primitives";

const intervals: ChoiceOption[] = [
  { value: "*/15 * * * *", label: "Every 15 minutes" },
  { value: "*/30 * * * *", label: "Every 30 minutes" },
  { value: "0 * * * *", label: "Every hour" },
  { value: "0 */6 * * *", label: "Every 6 hours" },
  { value: "0 */12 * * *", label: "Every 12 hours" },
];
const weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const dateParts = { timeZone: "UTC", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" } as const;
const date = new Intl.DateTimeFormat("en-GB", dateParts);
const dateWithYear = new Intl.DateTimeFormat("en-GB", { ...dateParts, year: "numeric" });
const pad = (part: string) => part.padStart(2, "0");

export function Schedule({
  label,
  value,
  trigger,
  edited,
  error,
  onChange,
}: Readonly<{
  label: string;
  value: string;
  trigger?: string;
  edited?: boolean;
  /** Why the schedule can't be saved. */
  error?: string | null;
  onChange: (cron: string, trigger: string) => void;
}>) {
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
    if (intervals.some((opt) => opt.value === cron)) return cron;
    if (!timed) return "custom";
    return timed[3] === "*" ? "daily" : "weekly";
  }
  const mode = selection();
  const options: ChoiceOption[] = [
    ...intervals,
    { value: "daily", label: "Daily" },
    { value: "weekly", label: "Weekly" },
    { value: "custom", label: "Custom cron" },
  ];
  if (trigger) options.unshift({ value: "Dynamic", label: "Dynamic" }, { value: "SQS", label: "SQS" });
  const next = scheduled ? nextRunText(cron) : null;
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
              options={weekdays.map((name, i) => ({ value: String(i), label: name }))}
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
          aria-invalid={Boolean(error || next?.invalid)}
          placeholder="Minute hour day month weekday"
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => {
            setManual(e.target.value);
            onChange(e.target.value, "Cron");
          }}
        />
      )}
      {error ? (
        <output className="red" role="alert">{error}</output>
      ) : (
        next && <output className={next.invalid ? "red" : "muted"} aria-label="Next runs (UTC)">{next.text}</output>
      )}
    </div>
  );
}

export const CRON_NEVER_RUNS = "This schedule never runs: no date matches it.";

/** Why a schedule can't be saved, by the same reading as the preview. */
export function scheduleProblem(cron: string): string | undefined {
  if (!parseCron(cron)) return "Enter a valid five-field UTC schedule.";
  return nextRuns(cron, 1)?.length ? undefined : CRON_NEVER_RUNS;
}

function nextRunText(cron: string): { invalid?: boolean; text: ReactNode } {
  if (!cron) return { invalid: true, text: "Enter five fields in UTC, for example 0 4 * * *" };
  const runs = nextRuns(cron, 2);
  // Core reads more forms than the preview does.
  if (!runs) return { text: "No preview for this schedule. Core checks it when you save." };
  if (!runs.length) return { invalid: true, text: CRON_NEVER_RUNS };
  // Two runs of a yearly schedule differ in nothing else.
  const label = runs.some((d) => d.getUTCFullYear() !== runs[0]?.getUTCFullYear()) ? dateWithYear : date;
  return {
    text: (
      <>
        Next{" "}
        {runs.map((d, i) => (
          <Fragment key={+d}>
            {i > 0 && " · "}
            {timestamp(+d, label.format(d).replace(",", ""))}
          </Fragment>
        ))}{" "}
        UTC
      </>
    ),
  };
}
