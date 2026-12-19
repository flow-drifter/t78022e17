// Shared policy for new administrator passwords (must match Core's check_new_password):
// non-empty, no Unicode control characters, and at most 1,024 UTF-8 bytes. No minimum length floor.
// Sign-in verification is intentionally unconstrained so existing credentials always authenticate.

export const MAX_PASSWORD_BYTES = 1024;
export const PASSWORD_CONTROL_RE = /\p{Cc}/u;
export const PASSWORD_CONTROL_HINT = "Remove tabs, line breaks and other control characters from the new password.";

const encoder = new TextEncoder();

export function passwordByteLength(value: string): number {
  return encoder.encode(value).length;
}

export function hasControlCharacter(value: string): boolean {
  return PASSWORD_CONTROL_RE.test(value);
}

/** Validates a new administrator password; returns a user-facing message or null when valid. */
export function validateNewPassword(value: string): string | null {
  if (value.length === 0) return "Enter a new password.";
  if (hasControlCharacter(value)) return PASSWORD_CONTROL_HINT;
  if (passwordByteLength(value) > MAX_PASSWORD_BYTES) return "Use at most 1,024 bytes.";
  return null;
}
