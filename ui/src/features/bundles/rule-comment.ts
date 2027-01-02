/** An element rule (`example.org##.ad #top`), whose ` #` is part of a selector. */
const ELEMENT_RULE = /^(?:[^\s#]|,\s)*#[@?$%]*#/;
/** A `/…/` rule up to the slash that closes it: a ` #` before that is part of the pattern. */
const PATTERN_RULE = /^\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^\\[])*?\/(?=$|\$|\s+#)/;

/** A line's rule, and the comment at its end: whitespace, `#`, the rest of the line. */
export function splitRule(line: string): { rule: string; comment: string } {
  const text = line.trim();
  const mark = text.startsWith("@@") ? 2 : 0;
  const start = mark + (PATTERN_RULE.exec(text.slice(mark))?.[0].length ?? 0);
  const at = ELEMENT_RULE.test(text) ? -1 : text.slice(start).search(/\s#/);
  if (at < 0) return { rule: text, comment: "" };
  return { rule: text.slice(0, start + at).trimEnd(), comment: text.slice(start + at + 2).trim() };
}

/** The same of a feed's record. Signatures and warning lists have no such comments. */
export function splitRecord(text: string, format: string | null | undefined) {
  return format === "suricata" || format === "misp-warninglist" ? { rule: text, comment: "" } : splitRule(text);
}

/** The same of an entry, whose rule Core tells from the note after it (`EntryView.rule`). */
export function splitEntry(entry: { raw: string; rule?: string | null }) {
  const { raw } = entry;
  const rule = entry.rule ?? raw;
  return { rule, comment: raw.slice(rule.length).trim().replace(/^(?:!--|[#;!])\s*/, "") };
}

/** The line that saves a rule with a comment, or the rule alone without one. */
export function withComment(rule: string, comment: string): string {
  const text = comment.replaceAll(/\s+/g, " ").trim();
  return text ? `${rule}  # ${text}` : rule;
}
