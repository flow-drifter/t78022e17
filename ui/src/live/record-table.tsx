import type { ReactNode } from "react";
import { ChevronDown } from "lucide-react";

export function RecordTable({
  label,
  heading,
  selectable,
  children,
}: Readonly<{ label: string; heading: string; selectable?: boolean; children: ReactNode }>) {
  return (
    <table aria-label={label} className="grid records">
      <thead>
        <tr>
          {selectable && <th className="record-selection" aria-label="Select" />}
          <th>{heading}</th>
        </tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  );
}

export function RecordRow({
  selection,
  children,
}: Readonly<{
  selection?: { label: string; checked: boolean; toggle: () => void };
  children: ReactNode;
}>) {
  return (
    <tr aria-selected={selection?.checked || undefined}>
      {selection && (
        <td className="record-selection">
          <input type="checkbox" aria-label={selection.label} checked={selection.checked} onChange={selection.toggle} />
        </td>
      )}
      <td>
        <div className="record-content">{children}</div>
      </td>
    </tr>
  );
}

/** A record that opens to show its details. */
export function RecordEntry({
  text,
  detail,
  status,
  tone,
  open,
  onToggle,
  children,
}: Readonly<{
  text: string;
  /** Where it comes from, below the text. */
  detail?: ReactNode;
  status: string;
  tone: string;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}>) {
  return (
    <RecordRow>
      <button type="button" className="feed-entry" aria-expanded={open} onClick={onToggle}>
        <span>
          <code>{text}</code>
          {detail && <span className="under">{detail}</span>}
        </span>
        <small className={tone}>{status}</small>
        <ChevronDown size={15} aria-hidden />
      </button>
      {open && <div className="feed-entry-details">{children}</div>}
    </RecordRow>
  );
}
