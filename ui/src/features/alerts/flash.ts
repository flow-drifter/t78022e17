// An outcome that outlives the page it happened on: deleting an alert from its own page leaves
// that page, so the list says what was deleted. Kept for one reading.
let pending: string | null = null;

export function leaveNote(text: string) {
  pending = text;
}

export function takeNote(): string | null {
  const t = pending;
  pending = null;
  return t;
}
