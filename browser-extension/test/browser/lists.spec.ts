// Browser-list URLs (bundles.md §8 "Subscribe"): the options page builds the subscription URL of a
// profile's lists (all browser rules, offered first, or those Picket DNS doesn't already cover), or
// a bundle's, on core's address (from the core UI URL saved at
// setup, or typed), and copies it.

import { expect, setUp, test } from './harness/fixtures';

test('the options page builds browser-list URLs on core’s address', async ({ ext, edge }) => {
  await setUp(ext, edge, { coreUrl: 'https://core.test:8443/ui' });
  const page = (await ext.openExtensionTab('options.html')).surface();
  // Filled from the saved core UI URL.
  await expect.poll(() => page.run(() => document.querySelector<HTMLInputElement>('#list-base')!.value, null)).toBe('https://core.test:8443');
  const url = (): Promise<string> => page.run(() => document.querySelector<HTMLInputElement>('#list-url')!.value, null);

  await page.fill('#list-id', 'kids');
  await expect.poll(url).toBe('https://core.test:8443/lists/profiles/kids-all.txt');
  await page.select('#list-kind', 'not_covered_by_dns');
  await expect.poll(url).toBe('https://core.test:8443/lists/profiles/kids.txt');
  await page.select('#list-kind', 'bundle');
  expect(await page.text('#list-id-label')).toBe('Bundle ID');
  await page.fill('#list-id', 'block-common');
  await page.fill('#list-base', 'http://core.test:8080');
  await expect.poll(url).toBe('http://core.test:8080/lists/block-common.txt');

  // A profile ID never ends in -all.
  await page.select('#list-kind', 'all');
  await page.fill('#list-id', 'kids-all');
  await expect.poll(() => page.text('#list-status')).toBe('A profile ID never ends in "-all": choose "All browser rules" above instead.');
  expect(await url()).toBe('');

  await page.fill('#list-id', 'kids');
  await page.click('#copy-url');
  // Copied, or (no clipboard access in this browser) the URL selected for Ctrl+C.
  await expect.poll(() => page.text('#list-status')).toMatch(/^(Copied\.|Press Ctrl\+C \(⌘C\) to copy the selected URL\.)$/);
  expect(await page.run(() => {
    const el = document.querySelector<HTMLInputElement>('#list-url')!;
    return el.value.slice(el.selectionStart ?? 0, el.selectionEnd ?? 0);
  }, null)).toBe('http://core.test:8080/lists/profiles/kids-all.txt');
});
