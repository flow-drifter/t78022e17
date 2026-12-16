import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { PROFILE_COLOUR } from "@/lib/terms";

// The theme's contrast (DESIGN §7): text tokens reach 4.5:1 on every surface they are used on,
// non-text UI 3:1, in the light and the dark theme. The ratios are computed from index.css, so a
// token change that loses contrast fails here.

const css = readFileSync(path.resolve(__dirname, "index.css"), "utf8");

function tokens(selector: string): Record<string, [number, number, number]> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`no ${selector} block in index.css`);
  const block = css.slice(start, css.indexOf("}", start));
  const out: Record<string, [number, number, number]> = {};
  for (const m of block.matchAll(/--([a-z0-9-]+):\s*oklch\(([\d.]+)\s+([\d.]+)\s+([\d.]+)\)/g)) {
    out[m[1]!] = [Number(m[2]), Number(m[3]), Number(m[4])];
  }
  return out;
}

/** OKLCH to relative luminance (WCAG), through linear sRGB clamped to the gamut. */
function luminance([l, c, h]: [number, number, number]): number {
  const a = c * Math.cos((h * Math.PI) / 180);
  const b = c * Math.sin((h * Math.PI) / 180);
  const l_ = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m_ = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s_ = (l - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const clamp = (v: number) => Math.min(1, Math.max(0, v));
  const r = clamp(4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_);
  const g = clamp(-1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_);
  const bl = clamp(-0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_);
  return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
}

function contrast(x: [number, number, number], y: [number, number, number]): number {
  const a = luminance(x);
  const b = luminance(y);
  const hi = Math.max(a, b);
  const lo = Math.min(a, b);
  return (hi + 0.05) / (lo + 0.05);
}

/** Text token on surface token: 4.5:1. */
const TEXT: [string, string][] = [
  ["foreground", "background"],
  ["foreground", "card"],
  ["foreground", "muted"],
  ["card-foreground", "card"],
  ["popover-foreground", "popover"], // tooltips and menus (#123: tooltip contrast in dark mode)
  ["muted-foreground", "background"],
  ["muted-foreground", "card"],
  ["muted-foreground", "muted"],
  ["muted-foreground", "popover"],
  ["primary-foreground", "primary"],
  ["primary", "background"], // links
  ["primary", "card"],
  ["secondary-foreground", "secondary"],
  ["accent-foreground", "accent"],
  ["sidebar-foreground", "sidebar"],
  ["sidebar-foreground", "sidebar-accent"],
  ["warning-foreground", "warning"],
  ...["ok", "attention", "critical", "info", "observing"].flatMap((role): [string, string][] => [
    [`${role}-foreground`, `${role}-surface`],
    [`${role}-foreground`, "card"],
    [`${role}-foreground`, "background"],
  ]),
];

/** Non-text UI on the surface it sits on: 3:1. */
const UI: [string, string][] = [
  ["ring", "background"],
  ["ring", "card"],
  ["input", "card"], // the border of inputs
  ["input", "background"],
  ["chart-boundary", "card"],
  ...["chart-1", "chart-2", "chart-3", "chart-4", "chart-5", "chart-6"].map((c): [string, string] => [c, "card"]),
  ...["ok", "attention", "critical", "info", "observing"].flatMap((r): [string, string][] => [
    [r, "card"],
    [r, "background"],
  ]),
];

describe.each([
  ["light", ":root"],
  ["dark", ".dark"],
])("%s theme contrast", (_name, selector) => {
  const t = tokens(selector);
  it.each(TEXT)("text %s on %s is at least 4.5:1", (fg, bg) => {
    expect(t[fg], fg).toBeDefined();
    expect(t[bg], bg).toBeDefined();
    expect(contrast(t[fg]!, t[bg]!)).toBeGreaterThanOrEqual(4.5);
  });
  it.each(UI)("%s on %s is at least 3:1", (fg, bg) => {
    expect(t[fg], fg).toBeDefined();
    expect(t[bg], bg).toBeDefined();
    expect(contrast(t[fg]!, t[bg]!)).toBeGreaterThanOrEqual(3);
  });
});

it("defines every token in both themes", () => {
  expect(Object.keys(tokens(".dark")).sort()).toEqual(Object.keys(tokens(":root")).sort());
});

describe("a profile's colours", () => {
  /** The declarations of a rule, the last one given for a name. */
  const rule = (selector: string) => {
    const start = css.indexOf(`${selector} {`);
    if (start < 0) return {};
    return Object.fromEntries([...css.slice(start, css.indexOf("}", start)).matchAll(/--(hue|profile-surface|profile-text): ([\d. ]+);/g)].map((m) => [m[1]!, m[2]!.split(" ").map(Number)]));
  };
  it.each(Object.keys(PROFILE_COLOUR))("%s reads on its own surface in both themes", (colour) => {
    const own = `  [data-profile-colour="${colour}"]`;
    for (const given of [{ ...rule(":root"), ...rule(own) }, { ...rule(".dark"), ...rule(own), ...rule(`.dark [data-profile-colour="${colour}"]`) }]) {
      const [hue] = given.hue!;
      const at = ([l, c]: number[]): [number, number, number] => [l!, c!, hue!];
      expect(contrast(at(given["profile-text"]!), at(given["profile-surface"]!))).toBeGreaterThanOrEqual(4.5);
    }
  });
});
