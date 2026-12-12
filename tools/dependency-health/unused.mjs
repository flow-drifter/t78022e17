// Resolve every tracked file's config. A plugin may be used only in tests or overrides.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const { ESLint } = createRequire(resolve('package.json'))('eslint');
const eslint = new ESLint();
const files = execFileSync('/usr/bin/git', ['ls-files', '-z', '*.ts', '*.tsx', '*.js', '*.mjs'], { encoding: 'utf8' });
const plugins = new Set();
const enabled = new Set();
const seen = new Set();
for (const file of files.split('\0').filter(Boolean)) {
  const config = await eslint.calculateConfigForFile(file);
  if (!config || seen.has(config)) continue;
  seen.add(config);
  for (const [id, plugin] of Object.entries(config.plugins ?? {})) {
    if (id !== '@' && plugin.rules) plugins.add(id);
  }
  for (const [name, [severity]] of Object.entries(config.rules ?? {})) {
    if (severity !== 0 && name.includes('/')) enabled.add(name.slice(0, name.lastIndexOf('/')));
  }
}
console.log(JSON.stringify([...plugins].filter(id => !enabled.has(id))));
