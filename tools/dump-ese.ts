// Offline dev tool: dump every table of an ESE database as JSON lines
// (one line per record, values as stored) for comparison with other readers.
import { readFileSync, writeFileSync } from 'node:fs';
import { EseDb } from '../src/core/ese/ese';

const [file, out] = process.argv.slice(2);
const db = new EseDb(new Uint8Array(readFileSync(file)));
const lines: string[] = [];
const fmt = (v: unknown): unknown => {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  if (typeof v === 'bigint') return v.toString();
  return v;
};
for (const t of db.tables()) {
  for (const r of t.records()) {
    const o: Record<string, unknown> = {};
    for (const c of t.columns) o[c.name] = fmt(r.get(c.id));
    lines.push(JSON.stringify({ t: t.name, r: o }));
  }
}
writeFileSync(out, lines.join('\n') + '\n');
console.log(`${lines.length} records, ${db.warnings.length} warnings`, db.warnings.slice(0, 5));
