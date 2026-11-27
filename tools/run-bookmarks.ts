/**
 * Run every registry bookmark over local hive files and write one CSV per
 * bookmark, for checking against other tools. Runs locally with Node; the
 * hives are only read.
 *
 *   node dist/run-bookmarks.mjs --hives <folder> --out <folder>
 */
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { registryPlugin } from '../src/plugins/registry';
import { fromBytes, loadEvidence } from '../src/core/loader';
import { tableToCsv } from '../src/ui/export';

function arg(name: string): string {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0 || !process.argv[i + 1]) {
    console.error(`Missing --${name}`);
    process.exit(2);
  }
  return process.argv[i + 1];
}

const hives = arg('hives');
const out = arg('out');
mkdirSync(out, { recursive: true });
const files: ReturnType<typeof fromBytes>[] = [];
(function walk(d: string) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else files.push(fromBytes(p.slice(hives.length).replace(/^[\\/]/, ''), new Uint8Array(readFileSync(p))));
  }
})(hives);
const res = await loadEvidence([registryPlugin], files);
const summary: string[] = ['hive,bookmark,rows,notes'];
for (const art of res.opened) {
  for (const b of art.bookmarks()) {
    let rows = -1;
    let note = '';
    try {
      const t = b.run();
      rows = t.rows.length;
      note = (t.notes || []).join(' / ').replace(/[\r\n,]/g, ' ');
      writeFileSync(join(out, `${art.title}_${b.id}.csv`.replace(/[^\w.-]/g, '_')), tableToCsv(t));
    } catch (e) {
      note = `ERROR ${e instanceof Error ? e.message : String(e)}`.replace(/[\r\n,]/g, ' ');
    }
    summary.push(`${art.title},${b.id},${rows},${note}`);
  }
}
writeFileSync(join(out, '_summary.csv'), summary.join('\n'));
console.log(`${res.opened.length} hives, summary in ${join(out, '_summary.csv')}`);
