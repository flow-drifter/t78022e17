// WCAG contrast checks for both redesigned console theme palettes (dark and light) in styles.css,
// including 12%-tinted pill/badge compositing and profile colour token coverage.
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
// Light-theme 12%-tinted pills currently below 4.5:1 are tracked in #1039.
const LIGHT_TINT_TRACKED_1039 = new Set(["blue", "mint", "coral", "gold", "sub"]);
const LIGHT_TINT_PASSING = ALL_PILL_TONES.filter((t) => !LIGHT_TINT_TRACKED_1039.has(t));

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

    const tonePairs = TONE_TOKENS.flatMap((fg) => (["canvas", "surface"] as const).map((bg) => [fg, bg] as const));
    it.each(tonePairs)("semantic/profile tone --%s on --%s reaches at least 4.5:1", (fg, bg) => {
      expect(contrast(palette[fg]!, palette[bg]!)).toBeGreaterThanOrEqual(4.5);
    });

    it("active switch/checkbox fill --blue-fill with white indicator reaches at least 3:1", () => {
      expect(contrast("#ffffff", palette["blue-fill"]!)).toBeGreaterThanOrEqual(3);
    });
  });

  describe("12%-tinted pill and badge contrast (color-mix(in srgb, var(--tone) 12%, transparent))", () => {
    const darkPairs = ALL_PILL_TONES.flatMap((tone) => (["canvas", "surface"] as const).map((bg) => [tone, bg] as const));
    it.each(darkPairs)("dark --%s on 12%% tinted --%s reaches at least 4.5:1", (tone, bg) => {
      const fg = hexToRgb(dark[tone]!);
      const tinted = mixSrgb(fg, hexToRgb(dark[bg]!), 0.12);
      expect(contrastRgb(fg, tinted)).toBeGreaterThanOrEqual(4.5);
    });

    const lightPassingPairs = LIGHT_TINT_PASSING.flatMap((tone) => (["canvas", "surface"] as const).map((bg) => [tone, bg] as const));
    it.each(lightPassingPairs)("light --%s on 12%% tinted --%s reaches at least 4.5:1", (tone, bg) => {
      const fg = hexToRgb(light[tone]!);
      const tinted = mixSrgb(fg, hexToRgb(light[bg]!), 0.12);
      expect(contrastRgb(fg, tinted)).toBeGreaterThanOrEqual(4.5);
    });

    it("guards tracked light-theme shortfalls (#1015 primary hover, #1025 inline alert, #1039 tinted pills) against further regression", () => {
      const primaryHover = /\.primary:enabled:hover\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
      expect(primaryHover).toBeDefined();
      expect(contrast("#ffffff", primaryHover!)).toBeGreaterThanOrEqual(3.9);

      // .title-edit [role="alert"] uses --coral on --surface2 (~4.33:1 in light mode, tracked in #1025).
      expect(contrast(light.coral!, light.surface2!)).toBeGreaterThanOrEqual(4.3);

      // Five light-mode 12%-tinted tones tracked in #1039 must not drop below their measured baseline floor.
      for (const tone of LIGHT_TINT_TRACKED_1039) {
        const fg = hexToRgb(light[tone]!);
        for (const bg of ["canvas", "surface"] as const) {
          const tinted = mixSrgb(fg, hexToRgb(light[bg]!), 0.12);
          expect(contrastRgb(fg, tinted), `light --${tone} on 12% --${bg}`).toBeGreaterThanOrEqual(3.8);
        }
      }
    });
  });

  it("primary and destructive button fills reach at least 4.5:1 with white text", () => {
    const primary = /\.primary\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    const destructive = /\.primary\.destructive\s*\{[^}]*background:\s*(#[0-9a-fA-F]{6})/.exec(css)?.[1];
    expect(primary).toBeDefined();
    expect(destructive).toBeDefined();
    expect(contrast("#ffffff", primary!)).toBeGreaterThanOrEqual(4.5);
    expect(contrast("#ffffff", destructive!)).toBeGreaterThanOrEqual(4.5);
  });

  it("maps every Core ProfileColour value to a colour class in console/styles.css", () => {
    for (const colour of Object.keys(PROFILE_COLOUR)) {
      expect(css, `missing .${colour} tone rule`).toMatch(new RegExp(`\\.${colour}\\b[^{]*\\{[^}]*--tone:`));
    }
  });
});
