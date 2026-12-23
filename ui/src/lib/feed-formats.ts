// The formats a feed can be read as, tied to core's `FeedFormat`; which of them a download
// module's feeds may take and what a file's feed starts with (`download-modules`: core refuses a
// format the module does not write, config/validate.rs); and when two settings read a file alike
// (config/model.rs `FormatOptions::effective`).
import type { FeedDef, ModuleInfo, ParseSummary } from "@/api/types";

export type FeedFormat = NonNullable<FeedDef["format"]>;

/** Every format, in the order they are offered. */
export const FEED_FORMATS = ["adblock", "hosts", "plain", "suricata", "misp-warninglist"] as const satisfies readonly FeedFormat[];
/** A format core adds is missing above: this stops compiling until it is listed. */
export const EVERY_FEED_FORMAT_LISTED: FeedFormat extends (typeof FEED_FORMATS)[number] ? true : never = true;

/** The formats of a list written or pasted here, line by line. A MISP warninglist is a JSON file: it comes by import. */
export const LINE_FORMATS = ["adblock", "hosts", "plain", "suricata"] as const satisfies readonly FeedFormat[];

type Module = Pick<ModuleInfo, "id" | "formats" | "default_feed">;

/**
 * The formats a module's feeds may be read as, in the order they are offered. Every format while
 * the module is not known (the modules are not read, or core is older): core checks the save.
 */
export function moduleFormats(module: Partial<Module> | undefined): readonly string[] {
  const own: readonly string[] | undefined = module?.formats;
  if (!own || own.length === 0) return FEED_FORMATS;
  const known: readonly string[] = FEED_FORMATS;
  return [...known.filter((f) => own.includes(f)), ...own.filter((f) => !known.includes(f))];
}

/** The settings a file's feed starts with: the module's `default_feed`, else adblock. */
export function defaultFeed(module: Partial<Module> | undefined): Record<string, unknown> {
  const d = module?.default_feed;
  return d && typeof d === "object" && !Array.isArray(d) ? { ...(d as Record<string, unknown>) } : { format: "adblock" };
}

/** The format a picker starts on: the default feed's when the module writes it, else the first it writes. */
export function defaultFormat(module: Partial<Module> | undefined): string {
  const formats = moduleFormats(module);
  const f = defaultFeed(module).format;
  return typeof f === "string" && formats.includes(f) ? f : (formats[0] ?? "adblock");
}

/** Why fewer formats are offered than there are; null for a module that writes every format. */
export function formatsNote(module: Partial<Module> | undefined): string | null {
  if (!module?.id || !module.formats || module.formats.length === 0) return null;
  const formats = moduleFormats(module);
  if (FEED_FORMATS.every((f) => formats.includes(f))) return null;
  return `${module.id} writes ${formats.join(" or ")} files, so its feeds read them as ${formats.length === 1 ? "that" : "one of those"}.`;
}

/** Core's refusal of a format the module does not write, in core's words (config/validate.rs). */
export function formatRefusal(module: Partial<Module> | undefined, format: unknown): string | null {
  if (!module?.id || typeof format !== "string" || moduleFormats(module).includes(format)) return null;
  return `a ${module.id} feed's format must be ${moduleFormats(module).join(" or ")}`;
}

type Reads = Pick<FeedDef, "format" | "format_options">;

export type FormatOptionKey = "domains_as" | "bare_ips" | "literal_punycode" | "all_as_dns" | "important_all_as_dns";

/** The format options besides `strict_hostnames` that `format` has (core's `FormatInfo.options`). */
export function formatOptionKeys(format: FeedDef["format"]): readonly FormatOptionKey[] {
  switch (format ?? "adblock") {
    case "adblock":
      return ["domains_as", "bare_ips", "literal_punycode", "all_as_dns", "important_all_as_dns"];
    case "plain":
      return ["domains_as", "bare_ips", "literal_punycode"];
    case "hosts":
      return ["domains_as", "literal_punycode"];
    default:
      return [];
  }
}

/**
 * The options a format reads with: `exact` names, addresses kept and the others off unless it says otherwise. An
 * option left out and its default spelled out are one setting: neither re-reads the feed nor
 * refuses an import.
 */
export function effectiveOptions(feed: Reads): {
  domains_as?: string;
  bare_ips?: string;
  literal_punycode?: boolean;
  all_as_dns?: boolean;
  important_all_as_dns?: boolean;
} {
  const has = formatOptionKeys(feed.format);
  return {
    ...(has.includes("domains_as") ? { domains_as: feed.format_options?.domains_as ?? "exact" } : {}),
    ...(has.includes("bare_ips") ? { bare_ips: feed.format_options?.bare_ips ?? "keep" } : {}),
    ...(has.includes("literal_punycode") ? { literal_punycode: feed.format_options?.literal_punycode ?? false } : {}),
    ...(has.includes("all_as_dns") ? { all_as_dns: feed.format_options?.all_as_dns ?? false } : {}),
    ...(has.includes("important_all_as_dns") ? { important_all_as_dns: feed.format_options?.important_all_as_dns ?? false } : {}),
  };
}

type AllRules = NonNullable<ParseSummary["all_rules"]>;
type AllOption = "all_as_dns" | "important_all_as_dns";
/** Whether each option is on. */
export type AllOptions = { [K in AllOption]?: boolean | null };

/**
 * The `||name^` rules of a file with `$all`, `$document` or `$popup` that `option` turns on, given the options in force. An exception with
 * `$important` acts with either option, and is counted once: with the one that is on, or, with both on,
 * among the rules with `$important`.
 */
export function allRulesOf(
  all: AllRules,
  option: AllOption,
  on: AllOptions,
): { count: number; samples: string[] } {
  const important = option === "important_all_as_dns";
  const either = important ? on.important_all_as_dns || !on.all_as_dns : !on.important_all_as_dns;
  return {
    count: ((important ? all.important : all.names) ?? 0) + (either ? (all.important_exceptions ?? 0) : 0),
    samples: [
      ...((important ? all.important_samples : all.samples) ?? []),
      ...(either ? (all.important_exception_samples ?? []) : []),
    ],
  };
}

/** Two settings read a file as the same entries: the same format with the same effective options. */
export function readsAlike(a: Reads, b: Reads): boolean {
  const [x, y] = [effectiveOptions(a), effectiveOptions(b)];
  return (
    (a.format ?? "adblock") === (b.format ?? "adblock") &&
    !!a.format_options?.strict_hostnames === !!b.format_options?.strict_hostnames &&
    formatOptionKeys(a.format).every((k) => x[k] === y[k])
  );
}
