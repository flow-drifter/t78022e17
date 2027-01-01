import { useState } from "react";
import { Copy } from "lucide-react";

/** What the form for a copy starts from: `read` as it was when the form opened, or undefined while nothing can be read. */
export function useCopySeed<T extends object>(open: boolean, read: (() => T) | undefined): T | undefined {
  const [seed, setSeed] = useState<T>();
  if (!open && seed) setSeed(undefined);
  if (open && !seed && read) setSeed(read());
  return open ? seed : undefined;
}

/** The row above Delete that opens the form for a copy. */
export function DuplicateSection({
  noun,
  dirty,
  onDuplicate,
}: Readonly<{
  noun: string;
  dirty: boolean;
  onDuplicate: () => void;
}>) {
  return (
    <div className="delete-row">
      <button
        type="button"
        className="action text-link"
        disabled={dirty}
        title={
          dirty
            ? "Apply or cancel changes before duplicating"
            : `Copy this ${noun}'s settings into a new ${noun} with a fresh ID`
        }
        onClick={onDuplicate}
      >
        <Copy size={15} /> Duplicate {noun}
      </button>
    </div>
  );
}
