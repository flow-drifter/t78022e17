import { isIpAddress } from "../src/lib/ip";
import { importMismatch } from "../src/features/feeds/state";
import type { FeedFormat } from "../src/api/schema";
import { slugFromName } from "../src/lib/ids";
import { inspectImport, textWithoutBom } from "../src/lib/import-file";
import type { Feed } from "./model";

export const formatNames: Record<FeedFormat, string> = {
  adblock: "Adblock", hosts: "Hosts", plain: "Plain", suricata: "Suricata IDS", "misp-warninglist": "MISP warning list",
};
export const formatOptions = Object.entries(formatNames).map(([value, label]) => ({ value, label }));

export type ImportedRule = {
  text: string;
  name: string;
  does: "allow" | "block" | "rewrite";
  cname?: string;
  recordKind?: "ip" | "regex" | "source" | "browser" | "substring";
  mispType?: string;
};

// Mirror Core's format_info constraints for the offline bundle pickers.
export function acceptsFeed(purpose?: string | null, format?: FeedFormat | null) {
  if (purpose === "ids") return format === "suricata";
  return format !== "misp-warninglist" || purpose === "reference";
}

export const exampleRule = (format: FeedFormat) => ({
  adblock: "||example.org^",
  hosts: "0.0.0.0 example.org",
  plain: "example.org",
  suricata: 'alert dns any any -> any any (dns.query; content:"example.org"; endswith; sid:10001;)',
  "misp-warninglist": '{"type":"hostname","list":["example.org"]}',
})[format];

const domain = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?$/i;
function address(text: string) {
  const [ip, bits, extra] = text.split("/");
  return !!ip && isIpAddress(ip) && extra === undefined &&
    (bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= (ip.includes(":") ? 128 : 32)));
}

// Keep the original signature. Only preview simple DNS and IP examples here.
// The offline console never runs a user-supplied expression or an IDS engine.
function signature(text: string): ImportedRule | undefined {
  const start = text.indexOf("(");
  if (start < 0 || !text.endsWith(")")) return;
  const header = text.slice(0, start).trim().toLowerCase().split(/\s+/);
  const [action, protocol] = header;
  const arrow = header.findIndex((part) => ["->", "<>", "<-"].includes(part));
  if (!/^(alert|drop|reject(?:src|dst|both)?|pass)$/.test(action ?? "") || arrow < 4 || arrow + 3 > header.length) return;
  const rule: ImportedRule = { text, name: "", does: "block", recordKind: "source" };
  if (action === "pass" || header[arrow] !== "->") return rule;
  const src = header.slice(2, arrow).join(" ");
  const dest = header.slice(arrow + 1).join(" ");
  const body = text.slice(start + 1, -1).replace(/(?:^|;)\s*(?:msg|sid|rev|classtype|priority):[^;]*(?=;)/gi, "").replace(/^;+\s*/, "").trim();
  if (protocol === "dns" && src === "any any" && dest === "any any") {
    const name = /^dns\.query;\s*content:"([^"]+)";\s*(?:nocase;\s*)?endswith;$/i.exec(body)?.[1];
    if (name && domain.test(name)) return { text, name: name.toLowerCase(), does: "block" };
    if (/^dns\.query;\s*pcre:"\/.+\/[a-z]*";$/i.test(body)) rule.recordKind = "regex";
  }
  if (!body && protocol === "ip" && src === "any any" && dest.endsWith(" any") && address(dest.slice(0, -4))) rule.recordKind = "ip";
  return rule;
}

function parseMispRule(base: ImportedRule, text: string, mispType?: string): ImportedRule | undefined {
  if (mispType === "cidr") return address(text) ? { ...base, recordKind: "ip", mispType } : undefined;
  if (mispType === "regex" || mispType === "substring") return { ...base, recordKind: mispType, mispType };
  return domain.test(text) ? { ...base, name: text.toLowerCase(), mispType } : undefined;
}

function parseAdblockRule(base: ImportedRule, text: string): ImportedRule | undefined {
  if (/^\/.+\/$/.test(text)) return { ...base, recordKind: "regex" };
  if (/##.+/.test(text)) return { ...base, recordKind: "browser" };
  const adblock = /^(@@)?\|\|([a-z0-9_.-]+)\^(?:\$dnsrewrite=NOERROR;CNAME;([a-z0-9_.-]+))?$/i.exec(text);
  if (!adblock?.[2] || !domain.test(adblock[2])) return undefined;
  const cname = adblock[3];
  let does: ImportedRule["does"] = "block";
  if (cname) does = "rewrite";
  else if (adblock[1]) does = "allow";
  return { text, name: adblock[2].toLowerCase(), does, cname };
}

function parseRule(text: string, format: FeedFormat, mispType?: string): ImportedRule | undefined {
  const base: ImportedRule = { text, name: "", does: "block" };
  if (format === "suricata") return signature(text);
  if (format === "misp-warninglist") return parseMispRule(base, text, mispType);
  if (format === "adblock") {
    const adblock = parseAdblockRule(base, text);
    if (adblock) return adblock;
  }
  if (format !== "hosts" && address(text)) return { ...base, recordKind: "ip" };
  const name = format === "hosts" ? /^(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+(\S+)$/.exec(text)?.[1] : text;
  if (name && domain.test(name)) return { ...base, name: name.toLowerCase() };
}

// The editor exposes one row per nonblank line. Only an edited line needs
// rebuilding, including when the operator comments out a rule.
export type SourceRow = {
  text: string;
  comment?: boolean;
  marker?: string;
  prefix?: string;
  indent?: string;
  tail?: string;
};

export function sourceRows(source: string, format: FeedFormat) {
  const rows: SourceRow[] = [];
  const eol = source.match(/\r?\n/)?.[0] ?? "\n";
  const header = source.startsWith("\ufeff") ? "\ufeff" : "";
  let prefix = "";
  for (const raw of source.slice(header.length).split(/(?<=\n)/)) {
    const value = raw.trim();
    if (!value) {
      prefix += raw;
      continue;
    }
    const indent = raw.indexOf(value);
    const marker = isComment(value, format) ? value.match(/^.\s*/)?.[0] : undefined;
    rows.push({
      text: value.slice(marker?.length ?? 0),
      comment: !!marker,
      marker,
      prefix,
      indent: raw.slice(0, indent),
      tail: raw.slice(indent + value.length),
    });
    prefix = "";
  }
  return { rows, header, eol, footer: prefix };
}

function isComment(text: string, format: FeedFormat) {
  if (format === "adblock" && text.startsWith("##")) return false;
  return /^[!#]/.test(text) || (format === "plain" && text.startsWith(";"));
}

function stripInlineComment(text: string, markers: string) {
  let wsStart = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (/\s/.test(ch)) {
      if (wsStart < 0) wsStart = i;
      continue;
    }
    if (wsStart >= 0 && markers.includes(ch)) return text.slice(0, wsStart);
    wsStart = -1;
  }
  return text;
}

export function ruleValue(text: string, format: FeedFormat) {
  if (format === "hosts") return stripInlineComment(text, "#");
  if (format === "plain") return stripInlineComment(text, "#!;");
  return text;
}

export function writeSource(rows: SourceRow[], format: FeedFormat, { header, eol, footer }: ReturnType<typeof sourceRows>) {
  const marker = format === "adblock" ? "! " : "# ";
  return header + rows.map((r) => {
    // An Adblock comment beginning with another # would become a cosmetic rule.
    const original = r.marker && isComment(r.marker + r.text, format) ? r.marker : marker;
    const start = r.comment ? original : "";
    return (r.prefix ?? "") + (r.indent ?? "") + start + r.text + (r.tail ?? eol);
  }).join("") + footer;
}

export function appendSource(base: string, extra: string) {
  const separator = !base || base.endsWith("\n") ? "" : base.match(/\r?\n/)?.[0] ?? "\n";
  return base + separator + extra;
}

const EXPORT_HEADER_LINES = [
  "picket-feed-export: 1",
  "feed: ",
  "name: ",
  "format: ",
  "format_options: ",
  "category: ",
] as const;

function matchesExportHeaderLine(line: string, index: number, prefix: string): boolean {
  if ((line[0] !== "!" && line[0] !== "#") || line[1] !== " ") return false;
  const rest = line.slice(2);
  return index === 0 ? rest === prefix : rest.startsWith(prefix);
}

function stripExportHeader(body: string): string {
  let offset = 0;
  for (const [i, prefix] of EXPORT_HEADER_LINES.entries()) {
    const nl = body.indexOf("\n", offset);
    if (nl < 0) return body;
    const end = nl > offset && body[nl - 1] === "\r" ? nl - 1 : nl;
    if (!matchesExportHeaderLine(body.slice(offset, end), i, prefix)) return body;
    offset = nl + 1;
  }
  if (body.startsWith("\r\n", offset)) return body.slice(offset + 2);
  if (body.startsWith("\n", offset)) return body.slice(offset + 1);
  return body.slice(offset);
}

// Strip the metadata generated by List file, leaving the source itself intact.
export function importedSource(input: string, format: FeedFormat) {
  if (format === "misp-warninglist" || inspectImport(input).kind === "json-export") return;
  const bom = input.startsWith("\ufeff") ? "\ufeff" : "";
  return bom + stripExportHeader(bom ? input.slice(1) : input);
}

const MISP_TYPES = new Set(["hostname", "string", "cidr", "substring", "regex"]);

function isSingleLineRawEntry(entry: unknown): entry is { raw: string } {
  return !!entry && typeof entry === "object" && "raw" in entry && typeof entry.raw === "string" && !/[\r\n]/.test(entry.raw);
}

function parseJsonExportLines(input: string, declaredMispType?: string) {
  const json: unknown = JSON.parse(input);
  if (!json || typeof json !== "object" || !("picket_feed_export" in json) || !("entries" in json)) {
    throw Error("Choose a valid Picket JSON export.");
  }
  const { picket_feed_export, entries } = json;
  if (picket_feed_export !== 1 || !Array.isArray(entries) || !entries.every(isSingleLineRawEntry)) {
    throw Error("Choose a valid Picket JSON export.");
  }
  return { lines: entries.map((e) => e.raw), mispType: declaredMispType };
}

function parseMispWarningListLines(input: string, kind: string) {
  if (kind !== "misp-export" && kind !== "misp-list") throw Error("Choose a MISP warning list in JSON format.");
  const json: unknown = JSON.parse(input);
  if (!json || typeof json !== "object" || !("list" in json) || !("type" in json) || typeof json.type !== "string") {
    throw Error("Choose a MISP warning list in JSON format.");
  }
  const { type, list } = json;
  if (!Array.isArray(list) || !list.every((line: unknown): line is string => typeof line === "string" && !/[\r\n]/.test(line))) {
    throw Error("The warning list must contain single-line strings.");
  }
  return { lines: list, mispType: type };
}

type ParseTarget = Partial<Pick<Feed, "format" | "format_options" | "provider" | "mispType">>;

function extractImportLines(input: string, withoutBom: string, format: FeedFormat, kind: string, declaredMispType?: string) {
  if (kind === "json-export") return parseJsonExportLines(withoutBom, declaredMispType);
  if (format === "misp-warninglist") return parseMispWarningListLines(withoutBom, kind);
  if (kind === "file-export" || kind === "list") return { lines: input.split(/\r?\n/), mispType: undefined };
  throw Error("Choose a list or a Picket export.");
}

function validateMispType(mispType: string | undefined, target: ParseTarget | undefined, replace: boolean) {
  if (!mispType || !MISP_TYPES.has(mispType)) {
    throw Error("Choose a MISP list of type hostname, string, cidr, substring or regex.");
  }
  if (!replace && target?.mispType && target.mispType !== mispType) {
    throw Error("Only lists of the same MISP type can be merged.");
  }
}

function collectImportedRules(lines: string[], format: FeedFormat, mispType?: string) {
  const rules = new Map<string, ImportedRule>();
  for (const [i, raw] of lines.entries()) {
    const text = mispType ? raw : raw.trim();
    if (!mispType && (!text || isComment(text, format))) continue;
    const value = ruleValue(text, format);
    const rule = value.trim() && parseRule(value, format, mispType);
    if (!rule) throw Error(`Unsupported ${format} rule on line ${(i + 1)}. No changes made.`);
    rules.set(value, rule);
  }
  return [...rules.values()];
}

export function parseList(input: string, format: FeedFormat, target?: ParseTarget, replace = false): ImportedRule[] {
  const withoutBom = textWithoutBom(input);
  const { kind, declared } = inspectImport(withoutBom);
  const exported = kind === "json-export" || kind === "file-export" || kind === "misp-export";
  if (target?.provider && !exported) throw Error("Provider feeds require a Picket export.");
  if (exported && !declared?.format) throw Error("The export is missing its feed format.");
  const mismatch = importMismatch(declared, { ...target, format: target?.format ?? format });
  if (mismatch) throw Error(mismatch);
  const { lines, mispType } = extractImportLines(input, withoutBom, format, kind, declared?.misp_type);
  if (format === "misp-warninglist") validateMispType(mispType, target, replace);
  const rules = collectImportedRules(lines, format, mispType);
  // A manual list can have all its rules commented out.
  if (!rules.length) {
    const isTextImport = kind === "list" || kind === "file-export";
    const commentsOnly = isTextImport && (!target || replace) && importedSource(input, format)?.trim();
    if (!commentsOnly) throw Error("Include at least one rule.");
  }
  return rules;
}

function formatExportContent(feed: Feed, rules: string[], json: boolean) {
  const { id, name, category, format, format_options = {}, provider } = feed;
  const settings = { id, name, category, format, format_options, provider, misp_type: feed.mispType };
  const exported_at = new Date().toISOString();
  if (json) {
    return JSON.stringify({ picket_feed_export: 1, exported_at, feed: settings, entries: rules.map((raw) => ({ raw })) }, null, 2);
  }
  if (format === "misp-warninglist") {
    return JSON.stringify({ name, type: feed.mispType, picket_feed: settings, list: rules }, null, 2);
  }
  const marker = format === "hosts" || format === "suricata" ? "#" : "!";
  return [
    marker + " picket-feed-export: 1",
    marker + " feed: " + id,
    marker + " name: " + name,
    marker + " format: " + format,
    marker + " format_options: " + JSON.stringify(format_options),
    marker + " category: " + (category ?? "mixed"),
    "",
    feed.source ?? rules.join("\n") + "\n",
  ].join("\n");
}

function exportExtension(format: FeedFormat, json: boolean) {
  if (json || format === "misp-warninglist") return ".json";
  if (format === "suricata") return ".rules";
  return ".txt";
}

export function downloadList(feed: Feed, rules: string[], json: boolean, partial: boolean) {
  const { name, format } = feed;
  const misp = format === "misp-warninglist";
  const content = formatExportContent(feed, rules, json);
  const link = document.createElement("a");
  link.download = (slugFromName(name) || "feed") + (partial ? "-sample" : "") + exportExtension(format, json);
  link.href = URL.createObjectURL(new Blob([content], { type: json || misp ? "application/json" : "text/plain" }));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
