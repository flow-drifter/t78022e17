// Report missing required data where a contract or caller guarantees a value.
export function required<T>(value: T | undefined | null, field: string): T {
  if (value == null) throw new Error("Missing " + field + ".");
  return value;
}
