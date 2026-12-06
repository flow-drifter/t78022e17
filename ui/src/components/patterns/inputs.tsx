import * as React from "react";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { nextRuns, parseCron } from "@/lib/cron";
import { formatTime, parseDuration } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import type { ControlProps } from "./field";
import { TagInput } from "./tag-input";

// Typed inputs (DESIGN §6.8): a value with a unit or a shape is entered as that, with what is
// wrong said in words under it. Each takes the control props of its `Field`.

/** Whether the text is an IPv4 or IPv6 address, or one with a prefix length (`192.0.2.0/24`). */
export function isAddressOrRange(text: string): boolean {
  const [addr, prefix, extra] = text.trim().split("/");
  if (extra !== undefined || !addr) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
  const max = v4 ? 32 : 128;
  if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > max)) return false;
  if (v4) return v4.slice(1).every((p) => Number(p) <= 255);
  if (!addr.includes(":") || !/^[0-9a-f:.]+$/i.test(addr)) return false;
  const halves = addr.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(":") : []));
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}

const COLON_MAC = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i;
const HYPHEN_MAC = /^[0-9a-f]{2}(?:-[0-9a-f]{2}){5}$/i;
const CISCO_MAC = /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i;

/**
 * A MAC device key (six pairs of hex digits joined by `:` or `-`) in core's canonical lowercase
 * `aa:bb:cc:dd:ee:ff` form, or null. Rejects IPv6 addresses and client names (including Cisco-style
 * `aabb.ccdd.eeff`, which core allows as a client name).
 */
export function normalizeMacKey(key: string): string | null {
  if (!COLON_MAC.test(key) && !HYPHEN_MAC.test(key)) return null;
  return key.toLowerCase().replaceAll("-", ":");
}

/** A MAC address in the form core stores (`aa:bb:cc:dd:ee:ff`), or null when the text is not one. */
export function normalizeMac(mac: string): string | null {
  const s = mac.trim();
  if (COLON_MAC.test(s) || HYPHEN_MAC.test(s)) return s.toLowerCase().replaceAll("-", ":");
  if (CISCO_MAC.test(s)) {
    const hex = s.toLowerCase().replaceAll(".", "");
    return hex.match(/../g)?.join(":") ?? null;
  }
  return null;
}

function Problems({ id, what, items }: { id: string; what: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <p id={id} role="alert" className="text-small text-critical-foreground">
      {what}: {items.map(escapeControl).join(", ")}
    </p>
  );
}

const describedBy = (control: Partial<ControlProps>, extra: string | false) => [control["aria-describedby"], extra].filter(Boolean).join(" ") || undefined;

/** A MAC address as core reads one: six pairs of hex digits joined by `:` or `-`. */
const isMac = (text: string) => normalizeMacKey(text.trim()) !== null;

/**
 * A list of addresses and address ranges (CIDR). Entries that are neither are named under the
 * input. With `macs`, MAC addresses are taken too, stored in core's form (a network's entries).
 */
export function AddressListInput({ value, onChange, disabled, macs = false, placeholder = macs ? "192.168.1.0/24, 192.168.1.20 or aa:bb:cc:dd:ee:ff" : "192.168.1.20 or 192.168.1.0/24", ...control }: { value: string[]; onChange: (v: string[]) => void; disabled?: boolean; macs?: boolean; placeholder?: string } & Partial<ControlProps>) {
  const own = React.useId();
  const bad = value.filter((v) => !isAddressOrRange(v) && !(macs && isMac(v)));
  const change = macs ? (v: string[]) => onChange([...new Set(v.map((x) => (isMac(x) ? (normalizeMac(x) ?? x) : x)))]) : onChange;
  return (
    <div className="space-y-1.5">
      <TagInput id={control.id} value={value} onChange={change} disabled={disabled} placeholder={placeholder} invalid={bad.length > 0 || control["aria-invalid"]} aria-describedby={describedBy(control, bad.length > 0 && own)} />
      <Problems id={own} what={macs ? "Not an address, an address range or a MAC address" : "Not an address or an address range"} items={bad} />
    </div>
  );
}

/** A list of MAC addresses, stored in core's form however they were typed (`AA-BB-…`, `aabb.ccdd.eeff`). */
export function MacListInput({ value, onChange, disabled, ...control }: { value: string[]; onChange: (v: string[]) => void; disabled?: boolean } & Partial<ControlProps>) {
  const own = React.useId();
  const bad = value.filter((m) => !normalizeMac(m));
  return (
    <div className="space-y-1.5">
      <TagInput
        id={control.id}
        value={value}
        onChange={(v) => onChange(v.map((m) => normalizeMac(m) ?? m))}
        disabled={disabled}
        placeholder="aa:bb:cc:dd:ee:ff"
        invalid={bad.length > 0 || control["aria-invalid"]}
        aria-describedby={describedBy(control, bad.length > 0 && own)}
      />
      <Problems id={own} what="Not a MAC address" items={bad} />
    </div>
  );
}

const DURATION_UNITS = [
  { unit: "s", label: "seconds", seconds: 1 },
  { unit: "m", label: "minutes", seconds: 60 },
  { unit: "h", label: "hours", seconds: 3600 },
  { unit: "d", label: "days", seconds: 86_400 },
] as const;
type DurationUnit = (typeof DURATION_UNITS)[number]["unit"];

/** A duration as core writes it (`90s`, `15m`, `2h`, `7d`) split into its number and the largest unit that divides it. */
export function splitDuration(text: string | null | undefined, units: readonly DurationUnit[] = ["s", "m", "h", "d"]): { n: number; unit: DurationUnit } | null {
  const s = parseDuration(text);
  if (s === null) return null;
  const fit = [...DURATION_UNITS].reverse().find((u) => units.includes(u.unit) && s % u.seconds === 0 && s >= u.seconds);
  const u = fit ?? DURATION_UNITS.find((x) => x.unit === units[0]) ?? DURATION_UNITS[0];
  return { n: s / u.seconds, unit: u.unit };
}

/**
 * A duration: a number and its unit, written back as core reads it (`15m`). Never free text
 * with the unit left to guess.
 */
export function DurationInput({
  value,
  onChange,
  units = ["s", "m", "h", "d"],
  disabled,
  unitLabel = "Unit",
  ...control
}: {
  value: string | null | undefined;
  onChange: (v: string | null) => void;
  units?: readonly DurationUnit[];
  disabled?: boolean;
  unitLabel?: string;
} & Partial<ControlProps>) {
  const parsed = splitDuration(value, units);
  const [unit, setUnit] = React.useState<DurationUnit>(parsed?.unit ?? units[0] ?? "s");
  const [text, setText] = React.useState(parsed ? String(parsed.n) : "");
  // A value set from outside (a reset, a loaded entity) replaces what was typed.
  const [seen, setSeen] = React.useState(value);
  if (seen !== value) {
    setSeen(value);
    const mine = text === "" ? null : `${text}${unit}`;
    if (parseDuration(mine) !== parseDuration(value)) {
      setText(parsed ? String(parsed.n) : "");
      if (parsed) setUnit(parsed.unit);
    }
  }
  const emit = (t: string, u: DurationUnit) => onChange(/^\d+$/.test(t) ? `${Number(t)}${u}` : null);
  return (
    <div className="flex gap-2">
      <Input
        {...control}
        inputMode="numeric"
        className="w-28 tabular-nums"
        value={text}
        disabled={disabled}
        onChange={(e) => {
          const t = e.target.value.replace(/[^\d]/g, "");
          setText(t);
          emit(t, unit);
        }}
      />
      <Select
        value={unit}
        disabled={disabled}
        onValueChange={(u) => {
          setUnit(u as DurationUnit);
          emit(text, u as DurationUnit);
        }}
      >
        <SelectTrigger aria-label={unitLabel} className="w-32">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {DURATION_UNITS.filter((u) => units.includes(u.unit)).map((u) => (
            <SelectItem key={u.unit} value={u.unit}>
              {u.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

const SCHEDULES = [
  { id: "hourly", label: "Every hour", cron: "0 * * * *" },
  { id: "6h", label: "Every 6 hours", cron: "0 */6 * * *" },
  { id: "daily", label: "Every day at 04:00", cron: "0 4 * * *" },
  { id: "weekly", label: "Every Monday at 04:00", cron: "0 4 * * 1" },
] as const;

/**
 * A schedule: one of the common ones by name, or a cron expression typed out, with the next
 * times it runs so the expression can be checked against what was meant.
 */
export function ScheduleInput({ value, onChange, disabled, ...control }: { value: string; onChange: (cron: string) => void; disabled?: boolean } & Partial<ControlProps>) {
  const own = React.useId();
  const preset = SCHEDULES.find((s) => s.cron === value.trim());
  const [custom, setCustom] = React.useState(!preset && value !== "");
  const mode = custom ? "custom" : (preset?.id ?? "custom");
  const valid = parseCron(value) !== null;
  const runs = valid ? nextRuns(value, 3) : null;
  return (
    <div className="space-y-1.5">
      <Select
        value={mode}
        disabled={disabled}
        onValueChange={(m) => {
          const s = SCHEDULES.find((x) => x.id === m);
          setCustom(!s);
          if (s) onChange(s.cron);
        }}
      >
        <SelectTrigger {...(mode === "custom" ? {} : control)} aria-label={mode === "custom" ? "Schedule" : undefined} className="w-full sm:w-72">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {SCHEDULES.map((s) => (
            <SelectItem key={s.id} value={s.id}>
              {s.label}
            </SelectItem>
          ))}
          <SelectItem value="custom">Custom (cron expression)</SelectItem>
        </SelectContent>
      </Select>
      {mode === "custom" && (
        <Input {...control} aria-invalid={!valid || control["aria-invalid"] ? true : undefined} aria-describedby={describedBy(control, own)} className="font-mono sm:w-72" value={value} disabled={disabled} placeholder="minute hour day month weekday" onChange={(e) => onChange(e.target.value)} />
      )}
      <p id={own} className={valid ? "text-small text-muted-foreground" : "text-small text-critical-foreground"} role={valid ? undefined : "alert"}>
        {runs && runs.length > 0 ? `Next: ${runs.map((d) => formatTime(d.getTime())).join(", ")}.` : "Not a cron expression: five fields, minute hour day month weekday (for example 0 4 * * *)."}
      </p>
    </div>
  );
}
