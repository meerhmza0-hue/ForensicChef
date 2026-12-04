// Build one self-contained, offline HTML file: dist/forensicchef.html
// The script and stylesheet are inlined, and a Content Security Policy
// pinned to their SHA-256 hashes blocks every network request.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const result = await build({
  entryPoints: ['src/main.ts'],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['chrome110', 'firefox115', 'safari16', 'edge110'],
  write: false,
  outdir: 'dist/tmp',
  legalComments: 'none',
  logLevel: 'error',
});

const js = result.outputFiles.find((f) => f.path.endsWith('.js')).text.replace(/<\/script/gi, '<\\/script');
const css = result.outputFiles.find((f) => f.path.endsWith('.css')).text.replace(/<\/style/gi, '<\\/style');
const hash = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

const csp = [
  "default-src 'none'",
  `script-src ${hash(js)}`,
  `style-src ${hash(css)}`,
  "img-src 'none'",
  "font-src 'none'",
  "connect-src 'none'",
  "media-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "manifest-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join('; ');

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const template = readFileSync('src/index.html', 'utf8');
const html = template
  .replace('%CSP%', csp)
  .replace('%VERSION%', pkg.version)
  .replace('%STYLE%', () => css)
  .replace('%SCRIPT%', () => js);

mkdirSync('dist', { recursive: true });
writeFileSync('dist/forensicchef.html', html);
console.log(`dist/forensicchef.html  ${(html.length / 1024).toFixed(1)} KB`);

// Local comparison tool (Node, offline): dist/compare-recmd.mjs
await build({
  entryPoints: ['tools/compare-recmd.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/compare-recmd.mjs',
  logLevel: 'error',
});
console.log('dist/compare-recmd.mjs');

await build({
  entryPoints: ['tools/run-bookmarks.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/run-bookmarks.mjs',
  logLevel: 'error',
});
console.log('dist/run-bookmarks.mjs');

await build({
  entryPoints: ['tools/compare-mftecmd.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/compare-mftecmd.mjs',
  logLevel: 'error',
});
console.log('dist/compare-mftecmd.mjs');

await build({
  entryPoints: ['tools/compare-pecmd.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/compare-pecmd.mjs',
  logLevel: 'error',
});
console.log('dist/compare-pecmd.mjs');

await build({
  entryPoints: ['tools/compare-rbcmd.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/compare-rbcmd.mjs',
  logLevel: 'error',
});
console.log('dist/compare-rbcmd.mjs');

await build({
  entryPoints: ['tools/compare-lecmd.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node18',
  outfile: 'dist/compare-lecmd.mjs',
  logLevel: 'error',
});
console.log('dist/compare-lecmd.mjs');

for (const name of ['compare-evtxecmd', 'dump-evtx']) {
  await build({ entryPoints: [`tools/${name}.ts`], bundle: true, platform: 'node', format: 'esm', target: 'node18', outfile: `dist/${name}.mjs`, logLevel: 'error' });
  console.log(`dist/${name}.mjs`);
}
