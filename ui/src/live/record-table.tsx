import type { ReactNode } from "react";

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
