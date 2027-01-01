import { cloneElement, isValidElement, useId, type ComponentProps, type ReactElement, type ReactNode } from "react";
import { SettingInput, SettingLabel, optionalName } from "../../console/primitives";
import { FieldError } from "./field-error";

type NativeProps = Pick<ComponentProps<"input">, "id" | "aria-label" | "aria-invalid" | "aria-describedby">;

function isNativeControl(child: ReactNode): child is ReactElement<NativeProps> {
  return isValidElement(child) && (child.type === "input" || child.type === "textarea" || child.type === SettingInput);
}

/** A caption, its control, and what goes wrong or needs saying below it. A single native control is linked to the caption and the error. */
export function Field({
  label,
  help,
  error,
  optional,
  action,
  children,
}: Readonly<{
  label: string;
  help?: string;
  error?: string | null;
  /** Marks a box that may stay empty. Not for a choice or setting that shows its default. */
  optional?: boolean;
  /** Beside the caption, such as Import. */
  action?: ReactNode;
  children: ReactNode;
}>) {
  const generated = useId();
  const native = isNativeControl(children);
  const id = native ? (children.props.id ?? generated) : undefined;
  // A name of its own takes the place of the caption, so it gets the mark too.
  const name = native && optional ? children.props["aria-label"] : undefined;
  const errorId = id && error ? `${id}-error` : undefined;
  const caption = <SettingLabel label={label} help={help} htmlFor={id} optional={optional} />;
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
            ...(name ? { "aria-label": optionalName(name) } : {}),
            ...(errorId ? { "aria-invalid": true, "aria-describedby": errorId } : {}),
          })
        : children}
      <FieldError id={errorId} message={error} />
    </div>
  );
}
