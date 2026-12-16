import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { escapeControl } from "@/lib/text";
import type { ControlProps } from "./field";

export interface SelectOption {
  value: string;
  label?: string;
  disabled?: boolean;
}

/**
 * Chooses one object by id from those that exist. A value that names nothing any more stays
 * visible as "(not found)" rather than vanishing, and `nullable` adds an explicit "none" whose
 * words say what none means here.
 */
export function IdSelect({
  value,
  onChange,
  options,
  nullable,
  noneLabel = "None",
  placeholder = "Choose…",
  optionsReady = true,
  disabled,
  className,
  inherited,
  ...control
}: {
  value: string | null | undefined;
  onChange: (v: string | null) => void;
  options: SelectOption[];
  nullable?: boolean;
  noneLabel?: string;
  placeholder?: string;
  optionsReady?: boolean;
  disabled?: boolean;
  className?: string;
  /** The option the setting would inherit, marked in the list: "Security (preset)". */
  inherited?: { value: string; from: "preset" | "default" };
} & Partial<ControlProps>) {
  const NONE = "__none__";
  const known = options.some((o) => o.value === value);
  return (
    <Select value={value ?? (nullable ? NONE : "")} onValueChange={(v) => onChange(v === NONE ? null : v)} disabled={disabled}>
      <SelectTrigger {...control} className={className ?? "w-full"}>
        <SelectValue placeholder={placeholder} />
      </SelectTrigger>
      <SelectContent>
        {nullable && <SelectItem value={NONE}>{noneLabel}</SelectItem>}
        {value && !known && <SelectItem value={value}>{escapeControl(value)}{optionsReady && " (not found)"}</SelectItem>}
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value} disabled={o.disabled}>
            {escapeControl(o.label ?? o.value)}
            {inherited?.value === o.value && ` (${inherited.from})`}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
