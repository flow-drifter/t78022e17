import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

// Tests run in jsdom with an in-memory stand-in for the WebExtension APIs (test/fake-browser.ts),
// which sets itself as the global `browser`.
export default defineConfig({
  test: {
    environment: 'jsdom',
    include: ['test/**/*.test.ts'],
    setupFiles: ['./test/fake-browser.ts'],
    restoreMocks: true,
    // `npm test -- --coverage` writes coverage/cobertura-coverage.xml, which the coverage workflow
    // uploads. Its paths are relative to the repository root, as GitHub shows them.
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      reporter: [['cobertura', { projectRoot: fileURLToPath(new URL('..', import.meta.url)) }], 'text-summary'],
    },
  },
});
