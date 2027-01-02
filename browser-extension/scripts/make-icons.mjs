// Draws the extension's icons (public/icons/icon-<size>.png) from the console's favicon, so both
// have one drawing. Run by hand when that changes (`node scripts/make-icons.mjs`, after
// `npx playwright install chromium`); the PNGs are committed, so the build needs no browser.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { chromium } from '@playwright/test';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'public', 'icons');
const svg = await readFile(path.join(root, '..', 'ui', 'src', 'shared', 'favicon.svg'), 'base64');

const browser = await chromium.launch();
try {
  // The favicon turns lighter on a dark theme; a PNG has only the light theme's colours.
  const page = await browser.newPage({ colorScheme: 'light' });
  for (const size of [16, 32, 48, 128]) {
    await page.setContent(`<img src="data:image/svg+xml;base64,${svg}" width="${String(size)}" height="${String(size)}" />`);
    await page.locator('img').screenshot({ path: path.join(out, `icon-${String(size)}.png`), omitBackground: true });
  }
} finally {
  await browser.close();
}
console.log(`wrote ${out}`);
