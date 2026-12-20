import type { DecodedMessage } from "@/api/types";
import { displayText } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { FactList, Section } from "../../console/primitives";
import { fmt } from "../../console/routes";

export function keyedEntries<T>(items: readonly T[], baseKey: (item: T) => string): Array<{ key: string; item: T }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = baseKey(item);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { key: seen === 0 ? base : `${base}#${seen}`, item };
  });
}

function recordLineKey(rr: DecodedMessage["answer"][number]): string {
  return `${rr.name}|${rr.type}|${rr.ttl}|${rr.data}`;
}

export function DecodedDnsMessage({
  message,
  records,
  flagged,
  emptyMessage,
}: Readonly<{
  message: DecodedMessage | null | undefined;
  records: readonly string[];
  flagged: ReadonlySet<string>;
  emptyMessage?: string;
}>) {
  const show = (t: string) => displayText(t, flagged);
  const answers = message ? keyedEntries(message.answer, recordLineKey) : [];
  const authorities = message ? keyedEntries(message.authority, recordLineKey) : [];
  const additionals = message ? keyedEntries(message.additional, recordLineKey) : [];
  const rawLines = !message ? keyedEntries(records, (line) => line) : [];

  if (message) {
    return (
      <>
        <FactList
          rows={[
            { label: "Response code", value: escapeControl(message.rcode) },
            { label: "Flags", value: message.flags.join(", ") || "—" },
            ...(message.complete ? [] : [{ label: "Decoded", value: "Incomplete message" }]),
          ]}
        />
        {answers.length > 0 && (
          <div className="dns-records">
            {answers.map(({ key, item: rr }) => (
              <code key={key} className="rule">
                {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
              </code>
            ))}
          </div>
        )}
        {authorities.length > 0 && (
          <details open={answers.length === 0}>
            <summary>Authority records ({fmt(authorities.length)})</summary>
            <div className="dns-records">
              {authorities.map(({ key, item: rr }) => (
                <code key={key} className="rule">
                  {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
                </code>
              ))}
            </div>
          </details>
        )}
        {additionals.length > 0 && (
          <details>
            <summary>Additional records ({fmt(additionals.length)})</summary>
            <div className="dns-records">
              {additionals.map(({ key, item: rr }) => (
                <code key={key} className="rule">
                  {show(rr.name)} {rr.ttl} {escapeControl(rr.type)} {show(rr.data)}
                </code>
              ))}
            </div>
          </details>
        )}
      </>
    );
  }

  if (rawLines.length > 0) {
    return (
      <div className="dns-records">
        {rawLines.map(({ key, item: line }) => (
          <code key={key} className="rule">
            {show(line)}
          </code>
        ))}
      </div>
    );
  }

  return emptyMessage ? <p>{emptyMessage}</p> : null;
}

export function DecodedMessageSection({
  title,
  message,
  records,
  flagged,
  note,
}: Readonly<{
  title: string;
  message: DecodedMessage | null | undefined;
  records: readonly string[];
  flagged: ReadonlySet<string>;
  note?: string;
}>) {
  return (
    <Section title={title}>
      {note && <p>{note}</p>}
      <DecodedDnsMessage
        message={message}
        records={records}
        flagged={flagged}
        emptyMessage="No DNS records captured."
      />
    </Section>
  );
}
