// What a feed holds: the rules of a text, or those of a long downloaded list. Such a list is some written lines and, for
// all others, a rule made from the number of its line, so that a list of 600,000 rules is no larger than one of ten.
import type { FeedDef } from "../../../src/api/types";
import { blockedTarget, holds, isAddress, parseText, rulesOfLine, ruleTarget, type Format, type Parsed, type Rule, type RuleType, type Totals } from "./rules";
import type { Schemas } from "../../routes";

export interface LongList {
  /** How many rules it has. */
  count: number;
  /** What the made rules are for; "none" for signatures that Picket takes no rule from. */
  fill: "dns" | "ip" | "none";
  /** Written lines, by number. */
  written?: Readonly<Record<number, string>>;
  signatures?: number;
  /** Changes the made names, for a list unlike the others. */
  word?: string;
}
export type Source = { text: string } | LongList;

/** The comment lines at the top of a long list. */
const HEADER = 12;
const WORDS = ["ads", "analytics", "banner", "beacon", "click", "collect", "count", "metrics", "pixel", "promo", "stats", "track"];
const ZONES = ["cdn", "edge", "media", "partner", "shop", "site", "web"];
const PERIOD = WORDS.length * ZONES.length;
const pick = (list: readonly string[], n: number) => list[n % list.length] ?? "";

const MADE_NAME = /^([a-z]+)-(\d+)\.([a-z]+)\.example$/;
type Counts = Schemas["MatchKindCounts"];

export class Content {
  readonly source: Source;
  readonly format: Format;
  readonly parsed: Parsed;
  readonly counts: Counts;
  /** The last line with a rule. */
  readonly last: number;
  readonly signatures: number;
  /** `$badfilter` rules, by the rule they cancel. */
  readonly badfilters = new Map<string, Rule>();
  readonly #reads: Pick<FeedDef, "format" | "format_options">;
  readonly #written = new Map<number, Rule[]>();
  readonly #targets = new Map<string, Rule[]>();
  readonly #patterns: Rule[] = [];
  readonly #ranges: Rule[] = [];

  constructor(def: Pick<FeedDef, "format" | "format_options">, source: Source) {
    this.source = source;
    this.format = def.format ?? "adblock";
    this.#reads = def;
    this.counts = {
      dns_exact: 0, dns_subdomains: 0, dns_pattern: 0, dns_regex: 0, dns_rewrite: 0, dns_exception: 0,
      ip_literal: 0, ip_range: 0, browser_network: 0, browser_cosmetic: 0, browser_other: 0,
    };
    if ("text" in source) {
      this.parsed = parseText(source.text, def);
      this.last = this.parsed.rules.at(-1)?.line ?? 0;
      this.signatures = this.parsed.signatures.length;
    } else {
      const rules = Object.entries(source.written ?? {}).flatMap(([line, raw]) => rulesOfLine(Number(line), raw, def));
      this.parsed = { rules, signatures: [], comments: [], disabled: [], errors: [], lines: source.count + HEADER };
      this.last = source.count + HEADER;
      this.signatures = source.signatures ?? 0;
      const made = this.#made(HEADER + 1);
      if (made) this.counts[made.kind] += source.count - new Set(rules.map((r) => r.line)).size;
    }
    for (const r of this.parsed.rules) this.#index(r);
  }

  #index(r: Rule) {
    this.counts[r.kind] += 1;
    this.#written.set(r.line, [...(this.#written.get(r.line) ?? []), r]);
    if (r.effect === "badfilter") {
      this.badfilters.set(r.raw.replace(/,?badfilter/, "").replace(/\$$/, "").replace("$,", "$"), r);
    } else if (r.matches) {
      if (r.type === "dns") this.#patterns.push(r);
    } else {
      this.#targets.set(r.target, [...(this.#targets.get(r.target) ?? []), r]);
      if (r.kind === "ip_range") this.#ranges.push(r);
    }
  }

  get totals(): Totals {
    const c = this.counts;
    return {
      dns: c.dns_exact + c.dns_subdomains + c.dns_pattern + c.dns_regex + c.dns_rewrite + c.dns_exception,
      ip: c.ip_literal + c.ip_range,
      browser: c.browser_network + c.browser_cosmetic + c.browser_other,
    };
  }

  /** The rule made for a line of a long list. */
  #made(line: number): Rule | undefined {
    const source = this.source;
    if ("text" in source || source.fill === "none" || line <= HEADER || line > this.last) return undefined;
    if (source.fill === "ip") return rulesOfLine(line, `2001:db8:${line.toString(16).padStart(4, "0").slice(-4)}::/48`, { format: "plain" })[0];
    const name = `${source.word ?? pick(WORDS, line)}-${line}.${pick(ZONES, line)}.example`;
    const raw = { adblock: `||${name}^`, hosts: `0.0.0.0 ${name}` }[this.format as string] ?? name;
    if (this.format !== "suricata") return rulesOfLine(line, raw, this.#reads)[0];
    return { line, raw: signatureOf(line, name), type: "dns", kind: "dns_subdomains", effect: "block", target: name, important: false, conditional: false };
  }

  at(line: number): readonly Rule[] {
    const written = this.#written.get(line);
    if (written) return written;
    const made = this.#made(line);
    return made ? [made] : [];
  }

  /** Which of the made rules can hold `q`, by their line: apart from their number, every 84th are alike. */
  #candidates(q: string, fits: (r: Rule) => boolean): (line: number) => boolean {
    const digits = /\d+/.exec(q)?.[0];
    if (digits !== undefined) return this.format === "adblock" && !("text" in this.source) && this.source.fill === "dns" ? (line) => String(line).includes(digits) : () => true;
    const can = new Set<number>();
    for (let line = Math.max(HEADER, this.last - PERIOD) + 1; line <= this.last; line++) {
      const made = this.#made(line);
      if (made && fits(made)) can.add(line % PERIOD);
    }
    return this.last - HEADER < PERIOD ? () => true : (line) => can.has(line % PERIOD);
  }

  /** The rules after a line whose text holds `q`, in the order of the file. */
  *rows(after: number, q: string, type: RuleType | undefined, takes: (r: Rule) => boolean): Generator<Rule> {
    const fits = (r: Rule) => (type === undefined || r.type === type) && takes(r) && r.raw.toLowerCase().includes(q);
    const can = this.#candidates(q, fits);
    for (let line = after + 1; line <= this.last; line++) {
      const written = this.#written.get(line);
      if (written) yield* written.filter(fits);
      else if (can(line)) yield* this.at(line).filter(fits);
    }
  }

  /** The DNS rules that match a name, or the IP rules that hold an address. */
  matching(name: string): Rule[] {
    if (isAddress(name)) return [...(this.#targets.get(name) ?? []), ...this.#ranges.filter((r) => holds(r.target, name))];
    const found = this.#patterns.filter((r) => r.matches?.(name));
    for (let at = 0; ; ) {
      const zone = name.slice(at);
      const rules = [...(this.#targets.get(zone) ?? []), ...this.#madeFor(zone)];
      found.push(...rules.filter((r) => r.type === "dns" && (at === 0 || r.kind !== "dns_exact" && !isExact(r))));
      const dot = name.indexOf(".", at);
      if (dot < 0) break;
      at = dot + 1;
    }
    return found;
  }

  #madeFor(name: string): Rule[] {
    const line = Number(MADE_NAME.exec(name)?.[2] ?? 0);
    const made = line && !this.#written.has(line) ? this.#made(line) : undefined;
    return made?.target === name ? [made] : [];
  }

  /** Whether an ignore bundle with this feed takes out the rules for a name, address or range. One with conditions doesn't. */
  ignores(target: string): boolean {
    return [...(this.#targets.get(target) ?? []), ...this.#madeFor(target)].some((r) => !r.conditional && blockedTarget(r) === target);
  }

  /** The block rules written for a name, address or range. */
  blocksOf(target: string): Rule[] {
    return [...(this.#targets.get(target) ?? []), ...this.#madeFor(target)].filter((r) => r.effect === "block" && ruleTarget(r.raw) === target);
  }

  signature(n: number): { line: number; raw: string; disabled: boolean } | undefined {
    if ("text" in this.source) return this.parsed.signatures[n];
    if (n >= this.signatures) return undefined;
    const line = HEADER + 1 + n;
    return { line, raw: signatureOf(line, `${this.source.word ?? pick(WORDS, line)}-${line}.${pick(ZONES, line)}.example`), disabled: n % 29 === 28 };
  }

  /** The file, in parts that are joined as they are. */
  *file(takes: (r: Rule) => boolean): Generator<string> {
    if ("text" in this.source) {
      yield this.source.text;
      return;
    }
    yield "! An export of Picket\n".replace("!", this.format === "adblock" ? "!" : "#");
    let part: string[] = [];
    const lines = this.format === "suricata" ? this.#signatureLines() : this.#ruleLines(takes);
    for (const raw of lines) {
      part.push(raw);
      if (part.length < 20_000) continue;
      yield part.join("\n") + "\n";
      part = [];
    }
    if (part.length > 0) yield part.join("\n") + "\n";
  }

  *#ruleLines(takes: (r: Rule) => boolean) {
    for (const r of this.rows(0, "", undefined, takes)) yield r.raw;
  }

  *#signatureLines() {
    for (let n = 0; n < this.signatures; n++) yield this.signature(n)?.raw ?? "";
  }

  /** About how long a line is. */
  get lineBytes(): number {
    if ("text" in this.source) return this.parsed.rules.length > 0 ? Math.ceil(this.source.text.length / this.parsed.rules.length) : 0;
    return (this.at(this.last)[0]?.raw.length ?? 180) + 1;
  }
}

/** An exception or a rewrite of `|name^`, which doesn't reach the names under it. */
const isExact = (r: Rule) => /^(?:@@)?\|[^|]/.test(r.raw);

const signatureOf = (line: number, name: string) =>
  `alert dns $HOME_NET any -> any any (msg:"EXAMPLE Query to ${name}"; dns.query; content:"${name}"; nocase; endswith; classtype:trojan-activity; sid:${2_900_000 + line}; rev:1;)`;
