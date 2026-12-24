export function FieldError({ message }: Readonly<{ message?: string }>) {
  if (!message) return null;
  return (
    <span className="field-error" role="alert">
      {message}
    </span>
  );
}
