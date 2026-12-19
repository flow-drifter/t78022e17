// WCAG contrast checks for both redesigned console theme palettes (dark and light) in styles.css,
// including 12%–14% tinted pill/badge compositing and profile colour token coverage.
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { PROFILE_COLOUR } from "../src/lib/terms";

const css = readFileSync(path.resolve(import.meta.dirname, "styles.css"), "utf8");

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

describe("console theme palettes (styles.css)", () => {
  const dark = tokens(":root");
  const light = tokens(':root[data-theme="light"]');

  it("defines the exact same colour tokens in both dark and light themes", () => {
    expect(Object.keys(light).sort()).toEqual(Object.keys(dark).sort());
  });

  describe.each([
    ["dark", dark],
    ["light", light],
  ])("%s theme WCAG contrast", (_name, palette) => {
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
  });

  describe("tinted pill and badge contrast (color-mix(in srgb, var(--tone) 12%..14%, transparent))", () => {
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
      const strippedCss = css.replace(/\/\*[\s\S]*?\*\//g, "");
      const tintedBackgrounds = [...strippedCss.matchAll(/background(?:-color)?:\s*color-mix\(([^;{}]+)\)/g)];
      expect(tintedBackgrounds.length).toBeGreaterThan(0);
      for (const [, expr] of tintedBackgrounds) {
        const match = /^in\s+srgb,\s*var\(--[a-z0-9-]+\)\s+(\d+(?:\.\d+)?)%,\s*transparent$/.exec(expr!.trim());
        expect(match, `unexpected tinted background color-mix(${expr})`).not.toBeNull();
        expect(Number(match![1]), `color-mix(${expr}) exceeds ${MAX_TINT_PERCENT}%`).toBeLessThanOrEqual(MAX_TINT_PERCENT);
      }
    });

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
    const strippedCss = css.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(strippedCss).not.toMatch(/\.find-input\s+input\s*\{[^}]*outline\s*:\s*(?:0|none)\b/);
    expect(strippedCss).toMatch(/\.find-input\s+input:focus-visible\s*\{[^}]*outline\s*:\s*2px\s+solid\s+var\(--blue\)/);
    expect(strippedCss).toMatch(/\.time-picker\s+\.option:focus-visible\s*\{[^}]*outline\s*:\s*2px\s+solid\s+var\(--blue\)/);
    expect(strippedCss).not.toMatch(/\.log-lines\s+thead\s*\{[^}]*display\s*:\s*none\b/);
    expect(strippedCss).toMatch(/\.log-lines\s+thead\s*\{[^}]*clip-path\s*:\s*inset\(50%\)/);
  });

  it("maps every Core ProfileColour value to a colour class in console/styles.css", () => {
    for (const colour of Object.keys(PROFILE_COLOUR)) {
      expect(css, `missing .${colour} tone rule`).toMatch(new RegExp(`\\.${colour}\\b[^{]*\\{[^}]*--tone:`));
    }
  });
});
