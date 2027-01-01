export interface WayOn {
  label: string;
  go: () => void;
}

/** What to do about a list without rows, beside the sentence that says so. */
export function WaysOn({ ways }: Readonly<{ ways: readonly (WayOn | false | undefined)[] }>) {
  return ways.map(
    (way) =>
      way && (
        <button key={way.label} type="button" className="text-link" onClick={way.go}>
          {way.label}
        </button>
      ),
  );
}
