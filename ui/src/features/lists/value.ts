/** A copy of `v` with the value at a dot-separated path replaced. */
export function withValueAt<T>(v: T, path: string, x: unknown): T {
  const at = path.indexOf(".");
  if (at < 0) return { ...v, [path]: x };
  const head = path.slice(0, at);
  const inner = (v as Record<string, unknown>)[head];
  return {
    ...v,
    [head]: withValueAt(inner !== null && typeof inner === "object" ? inner : {}, path.slice(at + 1), x),
  };
}
