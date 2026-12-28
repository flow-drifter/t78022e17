import { cloneElement, isValidElement, useId, type ComponentProps, type ReactElement, type ReactNode } from "react";
import { SettingInput, SettingLabel } from "../../console/primitives";
import { FieldError } from "./field-error";

type NativeProps = Pick<ComponentProps<"input">, "id" | "aria-invalid" | "aria-describedby">;

function isNativeControl(child: ReactNode): child is ReactElement<NativeProps> {
  return isValidElement(child) && (child.type === "input" || child.type === "textarea" || child.type === SettingInput);
}

/** A caption, its control, and what goes wrong or needs saying below it. A single native control is linked to the caption and the error. */
export function Field({
  label,
  help,
  error,
  action,
  children,
}: Readonly<{
  label: string;
  help?: string;
  error?: string | null;
  /** Beside the caption, such as Import. */
  action?: ReactNode;
  children: ReactNode;
}>) {
  const generated = useId();
  const native = isNativeControl(children);
  const id = native ? (children.props.id ?? generated) : undefined;
  const errorId = id && error ? `${id}-error` : undefined;
  const caption = <SettingLabel label={label} help={help} htmlFor={id} />;
  return (
    <div className="field">
      {action ? (
        <div className="source-heading">
          {caption}
          {action}
        </div>
      ) : (
        caption
      )}
      {native
        ? cloneElement(children, {
            id,
            ...(errorId ? { "aria-invalid": true, "aria-describedby": errorId } : {}),
          })
        : children}
      <FieldError id={errorId} message={error} />
    </div>
  );
}
