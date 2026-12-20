// Line-based manual feed source parsing and writing helpers shared between the live console
// and offline demo without pulling demo fixtures into the production build.
import type { FeedFormat } from "@/api/schema";

export const exampleRule = (format: FeedFormat) =>
  ({
    adblock: "||example.org^",
    hosts: "0.0.0.0 example.org",
    plain: "example.org",
    suricata: 'alert dns any any -> any any (dns.query; content:"example.org"; endswith; sid:10001;)',
    "misp-warninglist": '{"type":"hostname","list":["example.org"]}',
  })[format];

export type SourceRow = {
  text: string;
  comment?: boolean;
  marker?: string;
  prefix?: string;
  indent?: string;
  tail?: string;
};

export function isFeedComment(text: string, format: FeedFormat): boolean {
  if (format === "adblock" && text.startsWith("##")) return false;
  return /^[!#]/.test(text) || (format === "plain" && text.startsWith(";"));
}

export function sourceRows(source: string, format: FeedFormat) {
  const rows: SourceRow[] = [];
  const eol = /\r?\n/.exec(source)?.[0] ?? "\n";
  const header = source.startsWith("\ufeff") ? "\ufeff" : "";
  let prefix = "";
  for (const raw of source.slice(header.length).split(/(?<=\n)/)) {
    const value = raw.trim();
    if (!value) {
      prefix += raw;
      continue;
    }
    const indent = raw.indexOf(value);
    const marker = isFeedComment(value, format) ? /^.\s*/.exec(value)?.[0] : undefined;
    rows.push({
      text: value.slice(marker?.length ?? 0),
      comment: Boolean(marker),
      marker,
      prefix,
      indent: raw.slice(0, indent),
      tail: raw.slice(indent + value.length),
    });
    prefix = "";
  }
  return { rows, header, eol, footer: prefix };
}

export function writeSource(
  rows: SourceRow[],
  format: FeedFormat,
  { header, eol, footer }: ReturnType<typeof sourceRows>,
): string {
  const marker = format === "adblock" ? "! " : "# ";
  return (
    header +
    rows
      .map((r) => {
        // An Adblock comment beginning with another # would become a cosmetic rule.
        const original = r.marker && isFeedComment(r.marker + r.text, format) ? r.marker : marker;
        const start = r.comment ? original : "";
        return (r.prefix ?? "") + (r.indent ?? "") + start + r.text + (r.tail ?? eol);
      })
      .join("") +
    footer
  );
}
