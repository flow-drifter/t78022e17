import type { EndpointDraft, ResolvedEndpoint } from "./time-span";

export function RangeTimeField({
  label,
  draft,
  resolved,
  onTextChange,
  onOffsetChange,
  problem,
}: Readonly<{
  /** Why this time can't be used. */
  problem?: string;
  label: string;
  draft: EndpointDraft;
  resolved: ResolvedEndpoint;
  onTextChange: (value: string) => void;
  onOffsetChange: (offsetMin: number) => void;
}>) {
  const { candidates, selected, skipped } = resolved;
  return (
    <div className="range-field">
      <label>
        <span>{label}</span>
        <input
          type="datetime-local"
          required
          step={1}
          value={draft.text}
          onChange={(e) => onTextChange(e.target.value)}
        />
      </label>
      {candidates.length > 1 && selected && (
        <div className="range-offset-row">
          <small>Repeated local time ({selected.label})</small>
          <fieldset className="segments range-offset" aria-label={`${label} offset`}>
            {candidates.map((candidate) => (
              <button
                key={candidate.offsetMin}
                type="button"
                aria-pressed={selected.offsetMin === candidate.offsetMin}
                onClick={() => onOffsetChange(candidate.offsetMin)}
              >
                {candidate.label}
              </button>
            ))}
          </fieldset>
        </div>
      )}
      {problem && <small className="amber">{problem}</small>}
      {skipped && <small className="amber">This local time is skipped by a clock change.</small>}
    </div>
  );
}
