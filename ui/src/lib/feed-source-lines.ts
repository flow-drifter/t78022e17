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
  /** The line as it stood, trimmed. */
  original?: string;
  prefix?: string;
  indent?: string;
  tail?: string;
  lineNo?: number;
};

export function isFeedComment(text: string, format: FeedFormat): boolean {
  // Cosmetic rules without a domain: ##, #@#, #?#, #$#, #%# and their combinations.
  if (format === "adblock" && /^#[@?$%]*#/.test(text)) return false;
  return /^[!#]/.test(text) || (format === "plain" && text.startsWith(";"));
}

/** `!` before text like `#if` makes a directive of a comment. */
const DIRECTIVE = /^!\s*#\w/;

/** The marker of a comment line, with the spaces after it. */
const COMMENT_MARKER = /^(?:\/\/|[!#;])\s*/;

/**
 * The rows of a line-based source. `commentLines` are the lines Core reads as comments
 * (`FeedFile.comment_lines`); without it, a `//` line counts as a rule, since only some of them are not.
 */
export function sourceRows(source: string, format: FeedFormat, commentLines?: readonly number[]) {
  const comments = commentLines && new Set(commentLines);
  const rows: SourceRow[] = [];
  const eol = /\r?\n/.exec(source)?.[0] ?? "\n";
  const header = source.startsWith("\ufeff") ? "\ufeff" : "";
  let prefix = "";
  let lineNo = 1;
  for (const raw of source.slice(header.length).split(/(?<=\n)/)) {
    const value = raw.trim();
    if (!value) {
      prefix += raw;
      if (raw.endsWith("\n")) lineNo += 1;
      continue;
    }
    const indent = raw.indexOf(value);
    const isComment = comments ? comments.has(lineNo) : isFeedComment(value, format);
    const marker = isComment ? COMMENT_MARKER.exec(value)?.[0] : undefined;
    rows.push({
      text: value.slice(marker?.length ?? 0),
      comment: Boolean(marker),
      marker,
      original: value,
      prefix,
      indent: raw.slice(0, indent),
      tail: raw.slice(indent + value.length),
      lineNo,
    });
    prefix = "";
    if (raw.endsWith("\n")) lineNo += 1;
  }
  return { rows, header, eol, footer: prefix };
}

export function writeSource(
  rows: SourceRow[],
  format: FeedFormat,
  { header, eol, footer }: ReturnType<typeof sourceRows>,
): string {
  const usual = format === "adblock" ? "! " : "# ";
  return (
    header +
    rows
      .map((r, i) => {
        // An Adblock comment beginning with another # would become a cosmetic rule, and an edited // line could too.
        const line = r.marker && r.marker + r.text;
        const keeps = line && (line === r.original || (isFeedComment(line, format) && !DIRECTIVE.test(line)));
        const marker = DIRECTIVE.test(usual + r.text) ? "# " : usual;
        const start = r.comment ? (keeps && r.marker) || marker : "";
        let tail = r.tail ?? eol;
        // Any row followed by another row (or trailing footer text) must terminate its line so
        // appending or reordering after a file lacking a trailing newline never merges two rules.
        if (i < rows.length - 1 && !tail.endsWith("\n")) {
          tail += eol;
        }
        return (r.prefix ?? "") + (r.indent ?? "") + start + r.text + tail;
      })
      .join("") +
    footer
  );
}
