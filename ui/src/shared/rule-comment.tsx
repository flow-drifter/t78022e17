import { SettingLabel } from "./primitives";

/** Why a rule is there, saved at the end of its line. */
export function RuleComment({ value, onChange }: Readonly<{ value: string; onChange: (comment: string) => void }>) {
  return (
    <label className="field">
      <SettingLabel label="Comment" optional />
      <input value={value} maxLength={200} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}
