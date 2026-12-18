// Report missing demo data where a fixture or a saved object guarantees a value.
export function required<T>(value: T | undefined | null, field: string): T {
  if (value == null) throw Error("Missing " + field + ".");
  return value;
}
