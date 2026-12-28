export function FieldError({ id, message }: Readonly<{ id?: string; message?: string | null }>) {
  if (!message) return null;
  return (
    <span id={id} className="field-error" role="alert">
      {message}
    </span>
  );
}
