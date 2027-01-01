import type { PicketRule } from "@/api/types";
import { nameOfRule } from "./rule-name";
import { Note, Section, Toggle } from "../../../console/primitives";

/** Why a rule is off, where the admin didn't switch it off. */
const OFF: Partial<Record<NonNullable<PicketRule["why"]>, string>> = {
  blocked: "Off because one of your lists blocks this name. Switch it on to allow it all the same.",
  unreadable: "Off because Picket can’t tell whether one of your lists blocks this name.",
};

/** The rules of one of Picket's own lists, each with a switch. */
export function PicketRuleList({
  rules,
  error,
  onSwitch,
}: Readonly<{ rules: readonly PicketRule[]; error?: string; onSwitch: (rule: string, on: boolean) => void }>) {
  return (
    <Section title="Picket’s rules">
      <p>Picket keeps this list up to date. Switch off a rule you don’t want; it then stays off.</p>
      {rules.some((r) => r.why === "upgrade") && (
        <Note title="Switched off by the update that added this list">
          <p>
            Your own lists may already have these rules, so the update changed nothing. Switch a rule on to let Picket keep it up
            to date.
          </p>
        </Note>
      )}
      {error && <Note severity="warning">{error}</Note>}
      {rules.map((r) => (
        <div key={r.id} className="bundle-member">
          <div className="row">
            <div>
              <strong>{nameOfRule(r.rule)}</strong>
              <small>{r.about}</small>
              <small>
                <code>{r.rule}</code>
              </small>
            </div>
            <Toggle inline label={nameOfRule(r.rule)} value={r.on} onChange={(on) => onSwitch(r.id, on)} />
          </div>
          {r.why && OFF[r.why] && <small className="muted">{OFF[r.why]}</small>}
        </div>
      ))}
    </Section>
  );
}
