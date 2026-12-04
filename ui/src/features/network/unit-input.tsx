import type { ControlProps } from "@/components/patterns/field";
import { Input } from "@/components/ui/input";

/**
 * A number with its unit beside it ("256 MiB", "30 seconds"), never free text with the unit left
 * to guess. The value is the text as typed, so a half-typed number is still a draft; the form
 * says what is wrong with it.
 */
export function UnitInput({ value, onChange, unit, placeholder, disabled, ...control }: { value: string; onChange: (v: string) => void; unit: string; placeholder?: string; disabled?: boolean } & Partial<ControlProps>) {
  return (
    <div className="flex items-center gap-2">
      <Input {...control} value={value} onChange={(e) => onChange(e.target.value)} inputMode="numeric" autoComplete="off" placeholder={placeholder} disabled={disabled} className="w-32 tabular-nums" />
      <span className="text-small text-muted-foreground">{unit}</span>
    </div>
  );
}

/** A whole number typed in a `UnitInput`, within `min`..`max`; null when it is not one. */
export function wholeNumber(text: string, min: number, max: number): number | null {
  const t = text.trim();
  if (!/^\d{1,15}$/.test(t)) return null;
  const n = Number(t);
  return n >= min && n <= max ? n : null;
}

/** The message for a number field out of range. */
export const rangeText = (min: number, max: number, unit?: string) => `A whole number from ${min.toLocaleString("en-US")} to ${max.toLocaleString("en-US")}${unit ? ` ${unit}` : ""}.`;
