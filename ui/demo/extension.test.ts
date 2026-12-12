import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { packagedBuilds } from "./extension";
import { seed } from "./seed";

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

const dirs: string[] = [];
function dist(files: Record<string, string>): string {
  const d = mkdtempSync(path.join(tmpdir(), "demo-extension-"));
  dirs.push(d);
  for (const [name, body] of Object.entries(files)) writeFileSync(path.join(d, name), body);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("the demo's browser extension builds", () => {
  it("lists an empty placeholder per browser, as core lists its builds", () => {
    const s = seed({ ...wave5, ...core });
    const a = handle(s, "GET", "/browser-extension", new URLSearchParams(), undefined);
    const empty = Buffer.from([0x50, 0x4b, 0x05, 0x06, ...Array<number>(18).fill(0)]);
    expect(a).toEqual({
      status: 200,
      body: {
        items: [
          { browser: "brave", version: "0.1.0-demo", file: "picket-browser-extension-0.1.0-demo-brave.zip", path: "/browser-extension/picket-browser-extension-0.1.0-demo-brave.zip", size: 22, sha256: sha(empty) },
          { browser: "firefox", version: "0.1.0-demo", file: "picket-browser-extension-0.1.0-demo-firefox.xpi", path: "/browser-extension/picket-browser-extension-0.1.0-demo-firefox.xpi", size: 22, sha256: sha(empty) },
        ],
      },
    });
  });

  it("serves the packaged archives in place of the placeholders, newest version first", () => {
    const d = dist({
      "picket-browser-extension-0.9.0-brave.zip": "old brave",
      "picket-browser-extension-0.10.0-brave.zip": "new brave",
      "picket-browser-extension-0.10.0-brave.zip.sha256": "not an archive",
      "picket-browser-extension--brave.zip": "no version",
    });
    const builds = packagedBuilds(d);
    expect(builds.map((b) => b.view.file)).toEqual([
      "picket-browser-extension-0.10.0-brave.zip",
      "picket-browser-extension-0.9.0-brave.zip",
      // Firefox wasn't packaged: its placeholder stays.
      "picket-browser-extension-0.1.0-demo-firefox.xpi",
    ]);
    expect(builds[0].view).toMatchObject({ browser: "brave", version: "0.10.0", size: 9, sha256: sha(Buffer.from("new brave")) });
    expect(builds[0].body.toString()).toBe("new brave");
  });

  it("falls back to the placeholders without a dist directory", () => {
    expect(packagedBuilds(path.join(tmpdir(), "no-such-demo-dist")).map((b) => b.view.version)).toEqual(["0.1.0-demo", "0.1.0-demo"]);
  });
});
