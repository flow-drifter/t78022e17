import { globSync, readFileSync } from "node:fs";
import path from "node:path";

const src = path.resolve(__dirname, "..");

/**
 * The text of the UI's source files matching `patterns` (relative to `src/`), by path. Read from
 * disk: importing them with `?raw` makes the coverage report take each for a loaded file without
 * any lines, so a file no test covers would be missing from it.
 */
export function sourceTexts(patterns: string[]): Record<string, string> {
  return Object.fromEntries(globSync(patterns, { cwd: src }).map((file) => [`/src/${file}`, readFileSync(path.join(src, file), "utf8")]));
}
