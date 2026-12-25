import type { EdgeStatusView } from "@/api/types";
import { nameReaderWords } from "@/features/edges/facts";
import { FactList, Note, Section, State, type FactRow } from "../../console/primitives";
import { fmt } from "../../console/routes";

const sum = (counts: Record<string, number> | undefined) => Object.values(counts ?? {}).reduce((a, b) => a + b, 0);

/**
 * The reader of connection names on the gateway: whether it works, and what became of the names. Without its
 * state here, a reader that doesn't run would look like one that found nothing.
 */
export function ConnectionNamesSection({ online, status }: Readonly<{ online: boolean; status: EdgeStatusView }>) {
  const view = status.name_reader;
  if (!view) return null;
  const state = nameReaderWords(view, online);
  const { status: reader, names } = view;
  const settling = names?.settling_s ?? 0;
  const rows: FactRow[] = [
    { label: "State", value: <State tone={state.tone}>{state.word}</State> },
    ...(reader && names
      ? [
          { label: "Names read", value: fmt(names.received ?? 0) },
          { label: "Of names blocked for the device", value: fmt(names.blocked ?? 0) },
          { label: "Not certain, so not reported", value: fmt(sum(names.uncertain)) },
          { label: "Not judged, too many at once", value: fmt(reader.dropped ?? 0) },
          ...(reader.lost
            ? [{ label: "Times packets were lost, so names are missing", value: fmt(reader.lost) }]
            : []),
          { label: "Packets read since the reader started", value: fmt(reader.packets ?? 0) },
        ]
      : []),
    { label: "Alerts", value: `${fmt(view.alerts)} of at most ${fmt(view.max_alerts)}` },
  ];
  return (
    <Section title="Names of connections">
      <p>
        The gateway reads the name in the first packets of each new connection. A device that reaches a name Picket
        blocks for it raises an alert. Nothing is blocked by this.
      </p>
      {state.help && (
        <Note severity="warning" title="Blocked names reached by address go unnoticed">
          <p>{state.help}</p>
        </Note>
      )}
      {settling > 0 && !state.help && (
        <Note title="Nothing is reported yet">
          <p>
            After its start the gateway can&apos;t tell a blocked name from one that was allowed until just now. It reports
            them in {fmt(Math.ceil(settling / 60))} min.
          </p>
        </Note>
      )}
      {view.alerts >= view.max_alerts && (
        <Note severity="warning" title="No new alerts">
          <p>Delete some alerts of this kind. Until then, no other name gets one.</p>
        </Note>
      )}
      <FactList rows={rows} />
    </Section>
  );
}
