/** A draft that can't be saved, and the field to correct, by the label that setting search knows. */
export class FieldError extends Error {
  readonly field: string;
  constructor(field: string, message: string) {
    super(message);
    this.field = field;
  }
}

export const fieldPath = (name: string): string =>
  name
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "-")
    .replace(/^-/, "")
    .replace(/-$/, "");

const REVEAL_CONTROLS = "input:not([type=hidden]),textarea,select,button:not(.setting-help, .reset-field)";

// Use the editor's accessible names for both native controls and composite fields.
export function revealSetting(root: Element, field: string, fallback?: string): boolean {
  const name = CSS.escape(field);
  const group = root.querySelector<HTMLElement>(`[aria-label="${name}"], [aria-label="${name} (optional)"], fieldset[aria-label^="${name} · "]`);
  const label = [...root.querySelectorAll("label")].find((l) => l.firstChild?.textContent?.trim() === field);
  // A list's first control can be off, as "Move up" is in its first row.
  const control = group?.matches(REVEAL_CONTROLS)
    ? group
    : [...(group?.querySelectorAll<HTMLElement>(REVEAL_CONTROLS) ?? [])].find((c) => !c.matches(":disabled")) ?? label?.control;
  if (!control || control.matches(":disabled")) {
    return fallback && fallback !== field ? revealSetting(root, fallback) : false;
  }
  for (let el = control.parentElement; el; el = el.parentElement) {
    if (el instanceof HTMLDetailsElement) el.open = true;
  }
  control.focus({ preventScroll: true });
  // The label names the field. Where there is little height, start there instead of centring the control.
  const row = control.closest("fieldset:not(.saving-fields), .field, label") ?? control;
  if (typeof row.scrollIntoView === "function") row.scrollIntoView({ block: window.innerHeight < 480 ? "start" : "center" });
  if (typeof control.animate === "function") {
    control.animate(
      [{ outline: "2px solid var(--blue)", outlineOffset: "3px" }, { outlineColor: "transparent" }],
      1800,
    );
  }
  return true;
}
