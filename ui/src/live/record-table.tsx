import type { ReactNode } from "react";
import { ChevronDown } from "lucide-react";

interface Selection {
  label: string;
  checked: boolean;
  toggle: () => void;
}

function SelectionBox({ selection, some }: Readonly<{ selection: Selection; some?: boolean }>) {
  return (
    <input
      type="checkbox"
      aria-label={selection.label}
      checked={selection.checked}
      ref={(box) => {
        if (box) box.indeterminate = Boolean(some) && !selection.checked;
      }}
      onChange={selection.toggle}
    />
  );
}

/** Records of an inspector tab: what each is, and its status in a column of its own. */
export function RecordTable({
  label,
  columns: [main, status],
  selection,
  expandable,
  children,
}: Readonly<{
  label: string;
  columns: readonly [main: string, status: string];
  /** Ticks every record shown. */
  selection?: Selection & { some: boolean };
  /** Its records are `RecordEntry`s. */
  expandable?: boolean;
  children: ReactNode;
}>) {
  return (
    <table aria-label={label} className="grid records">
      <thead>
        <tr>
          {selection && (
            <th className="record-selection">
              <SelectionBox selection={selection} some={selection.some} />
            </th>
          )}
          <th>{main}</th>
          <th className="record-status">{status}</th>
          {expandable && <th className="record-open" aria-label="Details" />}
        </tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  );
}

export function RecordRow({ selection, status, children }: Readonly<{ selection: Selection; status: ReactNode; children: ReactNode }>) {
  return (
    <tr aria-selected={selection.checked || undefined}>
      <td className="record-selection">
        <SelectionBox selection={selection} />
      </td>
      <td>
        <div className="record-content">{children}</div>
      </td>
      <td className="record-status">{status}</td>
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
  /** What else tells it apart, below the text. */
  detail?: ReactNode;
  status: string;
  tone: string;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}>) {
  return (
    <>
      <tr className="record-entry">
        <td>
          <button type="button" className="feed-entry" aria-expanded={open} onClick={onToggle}>
            <code>{text}</code>
            {detail && <small>{detail}</small>}
          </button>
        </td>
        <td className={`record-status ${tone}`}>{status}</td>
        <td className="record-open">
          <ChevronDown size={15} aria-hidden />
        </td>
      </tr>
      {open && (
        <tr className="record-details">
          <td colSpan={3}>{children}</td>
        </tr>
      )}
    </>
  );
}
