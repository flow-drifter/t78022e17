// A configuration export as a file (config/export.rs): its size bound, core's refusals in words,
// and what the top level of a chosen file says before anything is sent. Used by Settings →
// Backup and restore; kept apart from the page so it can be tested without it.
import { ApiError, errorMessage } from "@/api/errors";

/** config/export.rs `MAX_DOCUMENT_BYTES`: the largest document, a bound the export and the restore both keep (413 past it). */
export const MAX_EXPORT_BYTES = 1024 * 1024 * 1024;

/**
 * A refusal of the export or the restore in words (config/export.rs): one export and one restore
 * run at a time (409), a document is at most 1 GiB (413), a restore whose upload stalls never
 * begins (408), neither runs without room on the data disk besides a margin (507); a 422 is
 * core's own message (a part the restore wouldn't read, a malformed document, other lanca.zones,
 * a bad reference with its issues, a newer format).
 */
export function exportRefusal(e: unknown, what: "export" | "restore"): string {
  if (!(e instanceof ApiError)) return errorMessage(e);
  if (e.status === 409)
    return what === "export"
      ? "Another export is being written or downloaded (from another tab or by someone else): try again when it ends."
      : "Another restore is running (from another tab or by someone else): try again when it ends. Nothing was changed.";
  if (e.status === 413) return "The document is larger than a config export can be (1 GiB). Nothing was changed.";
  // Core's body deadline (`408 timeout`): the upload stalled, so the restore never began.
  if (e.status === 408 && what === "restore") return "The upload stalled before core had the whole document. Nothing was changed: try again.";
  if (e.status === 507) return `${errorMessage(e)}. Free space on core's data disk, then try again.${what === "restore" ? " Nothing was changed." : ""}`;
  return errorMessage(e);
}

/**
 * What the top level of a document says, as far as the restore cares (config/export/stream.rs
 * reads its keys in any order): a config export with its `format_version` (and `exported_at`,
 * `core_version` when given); a feed export (`picket_feed_export` first, for Feeds → Import); not
 * a JSON object, or an object whose top level has no `format_version`, which core refuses; or
 * `unknown`: not read to its end within the budget, cut short, or a format_version that isn't a
 * number, which core checks when it restores.
 */
export type ExportScan =
  | { kind: "export"; format: number; exportedAt?: string; coreVersion?: string }
  | { kind: "feed-export" }
  | { kind: "not-object" }
  | { kind: "no-format" }
  | { kind: "unknown" };

/** How much of a document the page reads looking for its top level's format_version. */
export const HEAD_SCAN_BUDGET = 64 * 1024 * 1024;
const HEAD_SCAN_CHUNK = 1024 * 1024;
/** The longest top-level key or scalar value kept while scanning (longer ones aren't the ones read). */
const SCAN_TEXT_MAX = 256;

/**
 * A JSON object's top-level keys and scalar values, read incrementally: strings (with escapes)
 * and nested values are skipped, never parsed, so a large document costs one pass over its
 * characters and a bounded amount of memory.
 */
class RootScanner {
  private started = false;
  /** Something came before the document's first token. */
  private leading = false;
  private depth = 0;
  private inString = false;
  private escape = false;
  private expectKey = false;
  private firstKey = true;
  /** The raw text (quotes included) of the top-level key being read. */
  private keyText: string | null = null;
  /** The top-level key whose value comes next. */
  private key: string | null = null;
  /** The raw text of a top-level value being kept (a key the restore reads). */
  private valueText: string | null = null;
  private format: number | undefined;
  private formatBad = false;
  private exportedAt: string | undefined;
  private coreVersion: string | undefined;
  result: ExportScan | null = null;

  push(text: string): ExportScan | null {
    const n = text.length;
    let i = 0;
    while (i < n && this.result === null) {
      if (this.inString) {
        if (this.escape) {
          this.escape = false;
          this.keep(text.charAt(i++));
          continue;
        }
        let j = i;
        while (j < n) {
          const c = text.charCodeAt(j);
          if (c === 34 || c === 92) break;
          j++;
        }
        if (this.keyText !== null || this.valueText !== null) this.keep(text.slice(i, Math.min(j, i + SCAN_TEXT_MAX + 1)));
        if (j === n) break;
        this.keep(text.charAt(j));
        if (text.charCodeAt(j) === 92) this.escape = true;
        else this.closeString();
        i = j + 1;
        continue;
      }
      this.step(text.charAt(i++));
    }
    return this.result;
  }

  /** At the end of the document (or of the budget, `complete` false). */
  end(complete: boolean): ExportScan {
    if (this.result) return this.result;
    if (!this.started) return complete ? { kind: "not-object" } : { kind: "unknown" };
    return this.found() ?? { kind: "unknown" };
  }

  private found(): ExportScan | null {
    if (this.format === undefined) return null;
    return { kind: "export", format: this.format, exportedAt: this.exportedAt, coreVersion: this.coreVersion };
  }

  /** Keeps text of the key or value being read, up to past SCAN_TEXT_MAX (then it reads as none the restore uses). */
  private keep(t: string) {
    if (this.keyText !== null && this.keyText.length <= SCAN_TEXT_MAX) this.keyText += t;
    if (this.valueText !== null && this.valueText.length <= SCAN_TEXT_MAX) this.valueText += t;
  }

  private closeString() {
    this.inString = false;
    if (this.keyText === null) return;
    let key: string;
    try {
      const parsed: unknown = JSON.parse(this.keyText);
      key = typeof parsed === "string" ? parsed : "";
    } catch {
      key = "";
    }
    this.keyText = null;
    this.key = key;
    if (this.firstKey && key === "picket_feed_export") this.result = { kind: "feed-export" };
    this.firstKey = false;
  }

  private step(ch: string) {
    if (!this.started) {
      // JSON's whitespace; a BOM only first (the UI sends the document without it).
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || (ch === "\uFEFF" && !this.leading)) {
        this.leading = true;
        return;
      }
      if (ch !== "{") {
        this.result = { kind: "not-object" };
        return;
      }
      this.started = true;
      this.depth = 1;
      this.expectKey = true;
      return;
    }
    if (ch === '"') {
      this.inString = true;
      if (this.depth === 1 && this.expectKey) {
        this.expectKey = false;
        this.keyText = '"';
      } else this.keep(ch);
      return;
    }
    if (this.depth > 1) {
      if (ch === "{" || ch === "[") this.depth++;
      else if (ch === "}" || ch === "]") this.depth--;
      return;
    }
    // The top level, outside strings.
    if (ch === ":") {
      if (this.key === "format_version" || this.key === "exported_at" || this.key === "core_version") this.valueText = "";
    } else if (ch === ",") {
      this.closeValue();
      this.expectKey = true;
    } else if (ch === "}") {
      this.closeValue();
      this.result = this.found() ?? (this.formatBad ? { kind: "unknown" } : { kind: "no-format" });
    } else if (ch === "{" || ch === "[") {
      this.depth++;
      // A nested value: not a format_version core reads (its kept text is dropped as not scalar).
      if (this.valueText !== null) this.valueText += ch;
    } else this.keep(ch);
  }

  private closeValue() {
    const key = this.key;
    const raw = this.valueText;
    this.valueText = null;
    this.key = null;
    if (raw === null) return;
    let v: unknown;
    try {
      v = JSON.parse(raw);
    } catch {
      v = undefined;
    }
    if (key === "format_version") {
      // stream.rs reads it as a u32; the last one given counts (serde's visitor), as here.
      if (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 0xffffffff) {
        this.format = v;
        this.formatBad = false;
      } else {
        this.format = undefined;
        this.formatBad = true;
      }
    } else if (typeof v === "string" && v.length <= 64) {
      if (key === "exported_at") this.exportedAt = v;
      else this.coreVersion = v;
    }
    // The three keys core writes first: nothing more to read.
    if (this.format !== undefined && this.exportedAt !== undefined && this.coreVersion !== undefined) this.result = this.found();
  }
}

/** `scanExportRoot` over text already in memory (a pasted document), up to `budget` characters. */
export function scanExportText(text: string, budget = HEAD_SCAN_BUDGET): ExportScan {
  const s = new RootScanner();
  return s.push(text.slice(0, budget)) ?? s.end(text.length <= budget);
}

/**
 * Reads a document's top level in chunks until it says what the document is (a file is never
 * read whole here): core's own exports name format_version first, so one chunk is read; a
 * reordered one is read up to `budget` bytes, past which it is `unknown`.
 */
export async function scanExportRoot(blob: Blob, { budget = HEAD_SCAN_BUDGET, chunk = HEAD_SCAN_CHUNK }: { budget?: number; chunk?: number } = {}): Promise<ExportScan> {
  const s = new RootScanner();
  const decoder = new TextDecoder();
  const end = Math.min(blob.size, budget);
  for (let at = 0; at < end; at += chunk) {
    const bytes = await blob.slice(at, Math.min(at + chunk, end)).arrayBuffer();
    const r = s.push(decoder.decode(bytes, { stream: true }));
    if (r) return r;
  }
  return s.push(decoder.decode()) ?? s.end(blob.size <= budget);
}

/** `s` without the dots it ends in (a scan, not a regex, so a long run of dots costs one pass). */
function withoutTrailingDots(s: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === ".") end -= 1;
  return s.slice(0, end);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** LAN CA zones as core compares them (lanca::same_zones): a set, case and a trailing dot aside. */
export function normalZones(zones: readonly unknown[]): string[] {
  return [
    ...new Set(
      zones
        .filter((z): z is string => typeof z === "string")
        .map((z) => withoutTrailingDots(z.trim()).toLowerCase()),
    ),
  ].sort((a, b) => a.localeCompare(b));
}

/** The largest file the page parses to say what a restore of it would remove; a larger one is restored without that comparison. */
export const PREVIEW_MAX_BYTES = 32 * 1024 * 1024;

/** What the page compares with the current configuration before a restore (config/export.rs `Configuration`). */
export interface RestorePreview {
  /**
   * The secrets the file names. An export never writes a value, but a restore stores one a file
   * carries (`SecretExport.value`, added by hand): `hasValue` says so. The value itself is never
   * kept by the page.
   */
  secrets: { name: string; hasValue: boolean }[];
  edges: { id: string; name: string }[];
  /** The admin's networks (the built-in ones come with the release), with their entries. */
  networks: { id: string; entries: string[] }[];
  /** The stored settings by key (`web.port`); a key left out has core's default. */
  settings: Record<string, unknown>;
}

/**
 * The parts of a configuration export the page compares with what core has now. Null when the
 * file is too large to parse in the page or is not a JSON object: the restore is still possible,
 * and the page says the comparison was not made.
 */
export async function readRestorePreview(file: Blob): Promise<RestorePreview | null> {
  if (file.size > PREVIEW_MAX_BYTES) return null;
  try {
    const raw: unknown = JSON.parse(new TextDecoder().decode(await file.arrayBuffer()));
    if (!isRecord(raw)) return null;
    if (raw.configuration !== undefined && !isRecord(raw.configuration)) return null;
    const c = raw.configuration ?? {};
    if (c.secrets !== undefined && !Array.isArray(c.secrets)) return null;
    if (c.edges !== undefined && !Array.isArray(c.edges)) return null;
    if (c.settings !== undefined && !isRecord(c.settings)) return null;
    const secrets: RestorePreview["secrets"] = [];
    for (const entry of c.secrets ?? []) {
      if (!isRecord(entry) || typeof entry.name !== "string") return null;
      if (entry.value !== undefined && entry.value !== null && typeof entry.value !== "string") return null;
      if (entry.name !== "") {
        secrets.push({ name: entry.name, hasValue: typeof entry.value === "string" });
      }
    }
    const edges: RestorePreview["edges"] = [];
    for (const entry of c.edges ?? []) {
      if (!isRecord(entry) || typeof entry.id !== "string") return null;
      if (entry.name !== undefined && entry.name !== null && typeof entry.name !== "string") return null;
      edges.push({ id: entry.id, name: typeof entry.name === "string" ? entry.name : entry.id });
    }
    if (c.networks !== undefined && !Array.isArray(c.networks)) return null;
    const networks: RestorePreview["networks"] = [];
    for (const entry of c.networks ?? []) {
      if (!isRecord(entry) || typeof entry.id !== "string" || !Array.isArray(entry.entries)) return null;
      networks.push({ id: entry.id, entries: entry.entries.filter((e): e is string => typeof e === "string") });
    }
    const settings = c.settings ?? {};
    return { secrets, edges, networks, settings };
  } catch {
    return null;
  }
}
