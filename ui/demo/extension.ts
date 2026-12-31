// The demo's stand-in for the browser extension builds core serves (apps/picket-core/src/web/
// browser_extension.rs): one Brave and one Firefox build, listed with their size and SHA-256 and
// downloaded from `/browser-extension/<file>`. By default each is an empty placeholder archive, so
// the page shows its builds without anything built first. Once `npm run package` has run in
// browser-extension/, the archives it left in browser-extension/dist replace them.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, type Dirent } from "node:fs";
import path from "node:path";
import type { BrowserExtensionBuild } from "../src/api/types";
import { RELEASE } from "./seed";

/** A build the demo lists, with the bytes it serves. */
export interface DemoBuild {
  view: BrowserExtensionBuild;
  body: Buffer;
}

const PREFIX = "picket-browser-extension-";
/** Each browser's archive, by the name `npm run package` gives it. */
const BROWSERS = [
  { browser: "brave", ext: ".zip" },
  { browser: "firefox", ext: ".xpi" },
] as const;
/** The placeholders' version: the demo core's (`/identity`). */
const PLACEHOLDER_VERSION = RELEASE;
/** An empty ZIP archive: an end-of-central-directory record and nothing else. */
const EMPTY_ZIP = Buffer.from([0x50, 0x4b, 0x05, 0x06, ...new Array<number>(18).fill(0)]);

function build(browser: string, version: string, file: string, body: Buffer): DemoBuild {
  const sha256 = createHash("sha256").update(body).digest("hex");
  return { view: { browser, version, file, path: `/browser-extension/${file}`, size: body.length, sha256 }, body };
}

/** An empty placeholder archive per browser. */
export function placeholderBuilds(): DemoBuild[] {
  return BROWSERS.map(({ browser, ext }) => build(browser, PLACEHOLDER_VERSION, `${PREFIX}${PLACEHOLDER_VERSION}-${browser}${ext}`, EMPTY_ZIP));
}

/** A packaged build's name as core accepts it (browser_extension.rs `parse_name`): its version and browser. */
const NAME = /^picket-browser-extension-([A-Za-z0-9._+-]{1,64})-(brave\.zip|firefox\.xpi)$/;

/**
 * The archives `npm run package` left in `dist`, each browser's in place of its placeholder. Read
 * on every call, so a new package shows without a restart. The package rebuilds `dist` from
 * scratch, so it holds one version per browser; a file it removes while a request reads `dist` is
 * skipped.
 */
export function packagedBuilds(dist: string): DemoBuild[] {
  let entries: Dirent[] = [];
  try {
    entries = readdirSync(dist, { withFileTypes: true });
  } catch {
    // No package yet.
  }
  const packaged = entries.flatMap((e) => {
    const m = NAME.exec(e.name);
    if (!e.isFile() || !m?.[1] || !m[2] || m[1].includes("..")) return [];
    try {
      return [build(m[2].split(".")[0] ?? "", m[1], e.name, readFileSync(path.join(dist, e.name)))];
    } catch {
      return [];
    }
  });
  return BROWSERS.flatMap(({ browser }) => {
    const own = packaged.filter((b) => b.view.browser === browser);
    return own.length > 0 ? own : placeholderBuilds().filter((b) => b.view.browser === browser);
  });
}
