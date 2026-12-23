// Loaded only by addons-linter. cheerio-select and css-select still read
// isTag from domutils. Version 4 removed that re-export, so use the same
// domhandler predicate until we can drop the domutils override.
import { createRequire } from 'node:module';

const fromLinter = createRequire(import.meta.resolve('addons-linter'));
const fromCheerio = createRequire(fromLinter.resolve('cheerio'));
const domutilsPath = fromCheerio.resolve('domutils');
const utils = fromCheerio('domutils');
const cached = fromCheerio.cache[domutilsPath];
if (!cached) {
  throw new Error('Failed to load domutils for addons-linter');
}
cached.exports = { ...utils, isTag: createRequire(domutilsPath)('domhandler').isTag };
