import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { packagedBuilds } from "./extension";
import { RELEASE } from "./seed";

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
  it("serves the packaged archives in place of the placeholders, and only files named as core accepts them", () => {
    const d = dist({
      "picket-browser-extension-0.2.0-brave.zip": "brave build",
      "picket-browser-extension-0.2.0-brave.zip.sha256": "not an archive",
      "picket-browser-extension-0.2.0 copy-firefox.xpi": "not a version core accepts",
      "picket-browser-extension-0..2-firefox.xpi": "not a path the page links",
    });
    // A directory named like a build isn't one.
    mkdirSync(path.join(d, "picket-browser-extension-0.2.0-firefox.xpi"));
    const builds = packagedBuilds(d);
    expect(builds.map((b) => b.view.file)).toEqual(["picket-browser-extension-0.2.0-brave.zip", `picket-browser-extension-${RELEASE}-firefox.xpi`]);
    expect(builds[0].view).toMatchObject({ browser: "brave", version: "0.2.0", size: 11, sha256: sha(Buffer.from("brave build")) });
    expect(builds[0].body.toString()).toBe("brave build");
  });

  it("shows a new package without a restart, and the placeholders without one", () => {
    const d = dist({});
    const dir = path.join(d, "dist");
    expect(packagedBuilds(dir).map((b) => b.view.version)).toEqual([RELEASE, RELEASE]);
    mkdirSync(dir);
    writeFileSync(path.join(dir, "picket-browser-extension-0.2.0-firefox.xpi"), "firefox build");
    expect(packagedBuilds(dir).map((b) => b.view.file)).toEqual([`picket-browser-extension-${RELEASE}-brave.zip`, "picket-browser-extension-0.2.0-firefox.xpi"]);
  });
});
