import { expect, test } from "vitest";
import { glob, literal } from "./glob";

// The cases of crates/picket-provider-sdk/src/download/glob.rs.
test.each([
  ["adblock/*.txt", "adblock/tif.txt", true],
  ["adblock/*.txt", "adblock/sub/tif.txt", false],
  ["**/*.txt", "a.txt", true],
  ["**/*.txt", "a/b/c.txt", true],
  ["lists/**/list.json", "lists/list.json", true],
  ["lists/**/list.json", "other/x/list.json", false],
  ["a/b.txt", "a/bxtxt", false],
  ["*", "a/b", false],
  ["a*b*c", "aXXbYYc", true],
  ["a*b*c", "aXXbYY", false],
  ["lists/**", "lists/sub/x.txt", true],
  [String.raw`lists/a\*b*.txt`, "lists/a*b1.txt", true],
  [String.raw`lists/a\*b*.txt`, "lists/aXb1.txt", false],
  ["q?x[1]*.txt", "q?x[1].txt", true],
  ["q?x[1]*.txt", "qax1.txt", false],
  [String.raw`a\b*`, String.raw`a\bc`, true],
])("%s against %s", (pattern, path, matches) => expect(glob(pattern, path)).toBe(matches));

test("a path as a pattern matches only itself", () => {
  for (const path of ["lists/a*b.txt", String.raw`back\slash*.txt`, "plain.txt"]) expect(glob(literal(path), path), path).toBe(true);
  expect(glob(literal("lists/a*b.txt"), "lists/aXb.txt")).toBe(false);
});
