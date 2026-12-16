// The WebExtension API, a global in every browser the extension supports. The types are Mozilla's,
// published under the name of its retired polyfill.

import type api from 'webextension-polyfill';

declare global {
  const browser: typeof api;
}
