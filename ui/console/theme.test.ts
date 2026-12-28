// WCAG contrast checks for both redesigned console theme palettes (dark and light) in styles.css,
// including tinted pill/badge compositing over primary and secondary/accent surfaces and profile colour coverage.
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { PROFILE_COLOUR } from "../src/lib/terms";
import { DECISIONS } from "./decisions";

const css = readFileSync(path.resolve(import.meta.dirname, "styles.css"), "utf8");
const strippedCss = css.replace(/\/\*[\s\S]*?\*\//g, "");

function splitTopLevelCommas(input: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "(" || ch === "[") depth++;
    else if ((ch === ")" || ch === "]") && depth > 0) depth--;
    else if (ch === "," && depth === 0) {
      parts.push(input.slice(start, i).trim().replace(/\s+/g, " "));
      start = i + 1;
    }
  }
  parts.push(input.slice(start).trim().replace(/\s+/g, " "));
  return parts.filter(Boolean);
}

interface CssRule {
  selectors: string[];
  backgrounds: string[];
}

function parseCssRules(source: string): CssRule[] {
  const rules: CssRule[] = [];
  for (const [, rawSelector, body] of source.matchAll(/([^{}]+)\{([^{}]+)\}/g)) {
    const selectors = splitTopLevelCommas(rawSelector!);
    const backgrounds = [...body!.matchAll(/(?:^|[;\s])background(?:-color)?:\s*([^;{}]+)/g)].map((m) => m[1]!.trim());
    if (backgrounds.length > 0) rules.push({ selectors, backgrounds });
  }
  return rules;
}

const cssRules = parseCssRules(strippedCss);

function stripBracketed(selector: string): string {
  let out = "";
  let depth = 0;
  for (const ch of selector) {
    if (ch === "(" || ch === "[") depth++;
    else if ((ch === ")" || ch === "]") && depth > 0) depth--;
    else if (depth === 0) out += ch;
  }
  return out;
}

function selectorCompoundParts(selector: string): string[] {
  return stripBracketed(selector).split(/[\s>+~]+/).filter(Boolean);
}

function hasClass(compound: string, className: string): boolean {
  return compound.split(":")[0]!.split(".").slice(1).includes(className);
}

function targetsClass(selector: string, className: string): boolean {
  const parts = selectorCompoundParts(selector);
  const last = parts.at(-1);
  return last !== undefined && hasClass(last, className);
}

function targetsNavlinkBadge(selector: string): boolean {
  const parts = selectorCompoundParts(selector);
  const last = parts.at(-1);
  return (
    last !== undefined &&
    last.split(":")[0]!.split(".")[0] === "b" &&
    parts.slice(0, -1).some((part) => hasClass(part, "navlink"))
  );
}

function parseColorMixBackground(expr: string): { toneVar: string; pct: number; baseSurface: string | null } | null {
  const match = /^in\s+srgb,\s*var\(--([a-z0-9-]+)\)\s+(\d+(?:\.\d+)?)%,\s*(transparent|var\(--([a-z0-9-]+)\))$/.exec(
    expr.trim(),
  );
  if (!match) return null;
  return {
    toneVar: match[1]!,
    pct: Number(match[2]!),
    baseSurface: match[4] ?? null,
  };
}

function tokens(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`Missing ${selector} block in console/styles.css`);
  const block = css.slice(start, css.indexOf("}", start));
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{3,8})\b/g)) {
    out[m[1]!] = m[2]!;
  }
  return out;
}

function extractMediaBody(source: string, query: string): string {
  const headerRe = new RegExp(`@media\\s*\\(\\s*${query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\)\\s*\\{`, "g");
  const bodies: string[] = [];
  for (const match of source.matchAll(headerRe)) {
    const bodyStart = match.index + match[0].length;
    let depth = 1;
    let i = bodyStart;
    while (i < source.length && depth > 0) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}") depth--;
      i++;
    }
    if (depth === 0) bodies.push(source.slice(bodyStart, i - 1));
  }
  return bodies.join("\n");
}

function declarationsFor(source: string, selector: string): Record<string, string> {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`(?:^|[}\\n])\\s*${escaped}\\s*\\{([^{}]*)\\}`).exec(source);
  if (!match) throw new Error(`Missing ${selector} rule in console/styles.css`);
  const out: Record<string, string> = {};
  for (const raw of match[1]!.split(";")) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(":");
    if (colon < 0) continue;
    out[trimmed.slice(0, colon).trim()] = trimmed.slice(colon + 1).trim().replace(/\s+/g, " ");
  }
  return out;
}

type Rgb = [number, number, number];

function hexToRgb(hex: string): Rgb {
  let raw = hex.slice(1);
  if (raw.length === 3) raw = raw.split("").map((c) => c + c).join("");
  if (raw.length !== 6) throw new Error(`Expected opaque 3- or 6-digit hex colour, got ${hex}`);
  return [
    Number.parseInt(raw.slice(0, 2), 16) / 255,
    Number.parseInt(raw.slice(2, 4), 16) / 255,
    Number.parseInt(raw.slice(4, 6), 16) / 255,
  ];
}

function mixSrgb(fg: Rgb, bg: Rgb, alpha: number): Rgb {
  return [
    fg[0] * alpha + bg[0] * (1 - alpha),
    fg[1] * alpha + bg[1] * (1 - alpha),
    fg[2] * alpha + bg[2] * (1 - alpha),
  ];
}

function luminanceRgb(rgb: Rgb): number {
  const [r, g, b] = rgb.map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrastRgb(a: Rgb, b: Rgb): number {
  const la = luminanceRgb(a);
  const lb = luminanceRgb(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function contrast(fg: string, bg: string): number {
  return contrastRgb(hexToRgb(fg), hexToRgb(bg));
}

const CORE_SURFACES = ["canvas", "surface", "raised"] as const;
const TEXT_TOKENS = ["ink", "text", "muted", "sub", "blue"] as const;
const TONE_TOKENS = ["mint", "coral", "gold", "violet", "aqua", "teal", "pink", "olive", "magenta", "brown"] as const;
const ALL_PILL_TONES = ["blue", ...TONE_TOKENS, "sub"] as const;
const MAX_TINT_PERCENT = 14;
const TINT_PERCENTAGES = [12, MAX_TINT_PERCENT] as const;
const OPAQUE_TINT_SURFACES = new Set(["canvas", "surface"]);

describe("console theme palettes (styles.css)", () => {
  const dark = tokens(":root");
  const light = tokens(':root[data-theme="light"]');

  it("defines the exact same colour tokens in both dark and light themes", () => {
    expect(Object.keys(light).sort()).toEqual(Object.keys(dark).sort());
  });

  it("mirrors light theme tokens in @media (prefers-color-scheme: light) for first paint before JS sets data-theme", () => {
    const lightMedia = extractMediaBody(strippedCss, "prefers-color-scheme: light");
    expect(lightMedia.length).toBeGreaterThan(0);

    expect(declarationsFor(lightMedia, ":root:not([data-theme])")).toEqual(
      declarationsFor(strippedCss, ':root[data-theme="light"]'),
    );
    expect(declarationsFor(lightMedia, ":root:not([data-theme]) .option[data-highlighted]")).toEqual(
      declarationsFor(strippedCss, ':root[data-theme="light"] .option[data-highlighted]'),
    );
    expect(declarationsFor(strippedCss, "body").background).toBe("var(--canvas)");
  });

  describe.each([
    ["dark", dark],
    ["light", light],
  ])("%s theme WCAG contrast", (name, palette) => {
    const textPairs = TEXT_TOKENS.flatMap((fg) => CORE_SURFACES.map((bg) => [fg, bg] as const));
    it.each(textPairs)("text token --%s on --%s reaches at least 4.5:1", (fg, bg) => {
      expect(contrast(palette[fg]!, palette[bg]!)).toBeGreaterThanOrEqual(4.5);
    });

    it.each(["ink", "text", "muted", "sub", "blue"] as const)("text token --%s on --surface2 reaches at least 4.5:1", (fg) => {
      expect(contrast(palette[fg]!, palette.surface2!)).toBeGreaterThanOrEqual(4.5);
    });

    const tonePairs = TONE_TOKENS.flatMap((fg) => (["canvas", "surface", "surface2"] as const).map((bg) => [fg, bg] as const));
    it.each(tonePairs)("semantic/profile tone --%s on --%s reaches at least 4.5:1", (fg, bg) => {
      expect(contrast(palette[fg]!, palette[bg]!)).toBeGreaterThanOrEqual(4.5);
    });

    it("active switch/checkbox fill --blue-fill with white indicator reaches at least 3:1", () => {
      expect(contrast("#ffffff", palette["blue-fill"]!)).toBeGreaterThanOrEqual(3);
    });

    it("active preset/navigation text --blue on --wash reaches at least 4.5:1", () => {
      expect(contrast(palette.blue!, palette.wash!)).toBeGreaterThanOrEqual(4.5);
    });

    it("keeps selected text and theme checks legible without weakening the popup highlight", () => {
      expect(strippedCss).toMatch(/\.popup\s*\{[^}]*background:\s*var\(--surface2\)/);
      expect(strippedCss).toMatch(/\.popup\s*\{[^}]*--option-highlight:\s*var\(--blue\)/);
      expect(strippedCss).toMatch(/\.option\[data-selected\]\s*\{[^}]*color:\s*var\(--blue\)/);
      expect(strippedCss).toMatch(/\.theme-menu \.option > span\s*\{[^}]*color:\s*var\(--blue\)/);
      const selector = ".option[data-highlighted]";
      const background = cssRules.findLast((rule) => rule.selectors.includes(selector))?.backgrounds.at(-1);
      const expr = background?.match(/^color-mix\((.+)\)$/)?.[1];
      const tint = parseColorMixBackground(expr ?? "");
      expect(tint).toMatchObject({ toneVar: "option-highlight", baseSurface: null });
      const blue = name === "light" ? tokens(':root[data-theme="light"] ' + selector).blue : palette.blue;
      const fg = hexToRgb(blue!);
      const popup = hexToRgb(palette.surface2!);
      const highlighted = mixSrgb(hexToRgb(palette.blue!), popup, tint!.pct / 100);
      // Rounding the tint to 8-bit RGB can push small multi-select metadata below 4.5:1.
      const rounded = highlighted.map((channel) => Math.round(channel * 255) / 255) as Rgb;
      for (const bg of [highlighted, rounded]) {
        expect(contrastRgb(fg, bg)).toBeGreaterThanOrEqual(4.5);
        expect(contrastRgb(hexToRgb(palette.muted!), bg)).toBeGreaterThanOrEqual(4.5);
      }
      // Preserve the existing keyboard highlight against the surrounding popup.
      expect(contrastRgb(highlighted, popup)).toBeGreaterThanOrEqual(name === "light" ? 1.2 : 1.24);
    });
  });

  describe("tinted pill and badge contrast (12%..14% sRGB tints)", () => {
    const tintedPairs = ALL_PILL_TONES.flatMap((tone) =>
      (["canvas", "surface"] as const).flatMap((bg) =>
        TINT_PERCENTAGES.map((pct) => [tone, pct, bg] as const),
      ),
    );

    describe.each([
      ["dark", dark],
      ["light", light],
    ])("%s theme", (_name, palette) => {
      it.each(tintedPairs)("--%s on %i%% tinted --%s reaches at least 4.5:1", (tone, pct, bg) => {
        const fg = hexToRgb(palette[tone]!);
        const tinted = mixSrgb(fg, hexToRgb(palette[bg]!), pct / 100);
        expect(contrastRgb(fg, tinted)).toBeGreaterThanOrEqual(4.5);
      });
    });

    it("keeps every color-mix tinted background in styles.css within the tested 14% sRGB tint ceiling", () => {
      const tintedBackgrounds = [...strippedCss.matchAll(/background(?:-color)?:\s*color-mix\(([^;{}]+)\)/g)];
      expect(tintedBackgrounds.length).toBeGreaterThan(0);
      for (const [, expr] of tintedBackgrounds) {
        const parsed = parseColorMixBackground(expr!);
        expect(parsed, `unexpected tinted background color-mix(${expr})`).not.toBeNull();
        expect(parsed!.pct, `color-mix(${expr}) exceeds ${MAX_TINT_PERCENT}%`).toBeLessThanOrEqual(MAX_TINT_PERCENT);
        if (parsed!.baseSurface !== null) {
          expect(
            OPAQUE_TINT_SURFACES.has(parsed!.baseSurface),
            `color-mix(${expr}) uses untested base surface --${parsed!.baseSurface}`,
          ).toBe(true);
        }
      }
    });

    // Tinted pills/badges that render over --surface2, --active, or --wash must composite against an
    // opaque --canvas/--surface base so their rendered background is independent of the parent surface.
    const opaqueTintedRules: readonly (readonly [string, (sel: string) => boolean, readonly (typeof ALL_PILL_TONES)[number][]])[] = [
      [".profile", (sel) => targetsClass(sel, "profile"), ALL_PILL_TONES],
      [".navlink b", targetsNavlinkBadge, ["coral"]],
      [".timing-total", (sel) => targetsClass(sel, "timing-total"), ALL_PILL_TONES],
    ];

    it.each(opaqueTintedRules)(
      "%s composites against an opaque --canvas/--surface base so it reaches at least 4.5:1 over --surface2, --active, and --wash",
      (label, matchesSelector, tones) => {
        const matchingBackgrounds = cssRules
          .filter((rule) => rule.selectors.some(matchesSelector))
          .flatMap((rule) => rule.backgrounds);
        const colorMixValues = matchingBackgrounds
          .map((value) => /^color-mix\((.+)\)$/.exec(value)?.[1])
          .filter((expr): expr is string => expr !== undefined);
        expect(colorMixValues.length, `expected color-mix background on ${label}`).toBeGreaterThan(0);
        for (const bg of matchingBackgrounds) {
          if (/^color-mix\(/.test(bg)) continue;
          // Non-color-mix overrides (e.g. responsive solid `.navlink b`) must stay opaque, never transparent/var(--wash).
          expect(bg, `unexpected non-opaque background "${bg}" on ${label}`).not.toMatch(/transparent|--(?:wash|active|surface2|hover)\b/);
        }
        for (const expr of colorMixValues) {
          const parsed = parseColorMixBackground(expr);
          expect(parsed, `unexpected color-mix(${expr}) on ${label}`).not.toBeNull();
          expect(parsed!.baseSurface, `${label} must not composite against transparent`).not.toBeNull();
          expect(OPAQUE_TINT_SURFACES.has(parsed!.baseSurface!)).toBe(true);
          for (const palette of [dark, light]) {
            const base = hexToRgb(palette[parsed!.baseSurface!]!);
            for (const tone of tones) {
              const fg = hexToRgb(palette[tone]!);
              const bg = mixSrgb(fg, base, parsed!.pct / 100);
              expect(contrastRgb(fg, bg)).toBeGreaterThanOrEqual(4.5);
            }
          }
        }
      },
    );
  });

  it("primary and destructive button fills reach at least 4.5:1 with white text at rest and on hover", () => {
    const primary = /\.primary\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    const primaryHover = /\.primary:enabled:hover\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    const destructive = /\.primary\.destructive\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    const destructiveHover = /\.primary\.destructive:hover\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    expect(primary).toBeDefined();
    expect(primaryHover).toBeDefined();
    expect(destructive).toBeDefined();
    expect(destructiveHover).toBeDefined();
    expect(primaryHover).not.toBe(primary);
    expect(destructiveHover).not.toBe(destructive);
    expect(contrast("#ffffff", primary!)).toBeGreaterThanOrEqual(4.5);
    expect(contrast("#ffffff", primaryHover!)).toBeGreaterThanOrEqual(4.5);
    expect(contrast("#ffffff", destructive!)).toBeGreaterThanOrEqual(4.5);
    expect(contrast("#ffffff", destructiveHover!)).toBeGreaterThanOrEqual(4.5);
  });

  it("preserves keyboard focus outlines on search input and time-range options and keeps diagnostics headings in the accessibility tree under 600px", () => {
    expect(strippedCss).not.toMatch(/\.find-input\s+input\s*\{[^}]*outline\s*:\s*(?:0|none)\b/);
    expect(strippedCss).toMatch(/\.find-input\s+input:focus-visible\s*\{[^}]*outline\s*:\s*2px\s+solid\s+var\(--blue\)/);
    expect(strippedCss).toMatch(/\.time-picker\s+\.option:focus-visible\s*\{[^}]*outline\s*:\s*2px\s+solid\s+var\(--blue\)/);
    expect(strippedCss).not.toMatch(/\.log-lines[^{}]*\sthead\s*\{[^}]*display\s*:\s*none\b/);
    expect(strippedCss).toMatch(/\.log-lines[^{}]*\sthead\s*\{[^}]*clip-path\s*:\s*inset\(50%\)/);
    expect(strippedCss).toMatch(/\.log-lines\s+td:last-child\s*\{[^}]*white-space\s*:\s*pre-wrap/);
    expect(strippedCss).toMatch(/\.log-lines\s+td:last-child\s*\{[^}]*overflow-wrap\s*:\s*anywhere/);
    expect(strippedCss).toMatch(/\.log-lines\s+small\s*\{[^}]*white-space\s*:\s*normal/);
  });

  it("maps every Core ProfileColour value to a colour class in console/styles.css", () => {
    for (const colour of Object.keys(PROFILE_COLOUR)) {
      expect(css, `missing .${colour} tone rule`).toMatch(new RegExp(`\\.${colour}\\b[^{]*\\{[^}]*--tone:`));
    }
  });

  it("has a tone and a visible bar colour in both themes for every decision", () => {
    for (const { label, colour, bar } of DECISIONS) {
      expect(css, `${label}: .${colour}`).toMatch(new RegExp(`\\.${colour}\\b[^{]*\\{[^}]*--tone:`));
      for (const palette of [dark, light]) {
        expect(palette[bar], `${label}: --${bar}`).toBeDefined();
        expect(contrast(palette[bar]!, palette.surface!)).toBeGreaterThanOrEqual(3);
      }
    }
  });

  it("defines every CSS custom property referenced via var() in styles.css", () => {
    const runtimeVars = new Set(["anchor-width", "available-height", "position"]);
    const defined = new Set([...strippedCss.matchAll(/--([a-z0-9-]+)\s*:/g)].map((m) => m[1]!));
    const referenced = new Set([...strippedCss.matchAll(/var\(\s*--([a-z0-9-]+)\b/g)].map((m) => m[1]!));
    const undefinedVars = [...referenced].filter((name) => !defined.has(name) && !runtimeVars.has(name)).sort();
    expect(undefinedVars).toEqual([]);
  });

  it("renders chart threshold rules with defined high-contrast --gold and --blue tokens in both themes", () => {
    expect(strippedCss).toMatch(/\.chart-threshold\s*\{[^}]*border-top:\s*1\.5px\s+dashed\s+var\(--gold\)/);
    expect(strippedCss).toMatch(/\.chart-threshold\.blue\s*\{[^}]*border-top-color:\s*var\(--blue\)/);
    for (const palette of [dark, light]) {
      for (const token of ["gold", "blue"] as const) {
        expect(palette[token]).toBeDefined();
        for (const bg of ["canvas", "surface", "surface2"] as const) {
          expect(contrast(palette[token]!, palette[bg]!)).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });
});
