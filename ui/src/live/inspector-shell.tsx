import type { ReactNode } from "react";
import { X } from "lucide-react";

// Panels owns the tab strip and scrolling pane. Do not wrap it in another tab body.
export function InspectorShell({
  title,
  dismiss,
  children,
}: Readonly<{
  title: string;
  dismiss: () => void;
  children: ReactNode;
}>) {
  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{children}</div>
    </>
  );
}
