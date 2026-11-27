/**
 * Compare ForensicChef's registry parser with a RECmd full dump.
 *
 * Runs locally with Node (no network). Evidence hives are only read.
 *
 *   node dist/compare-recmd.mjs --hives <folder with hive files> --dumps <folder with <HIVE>.csv> --out <report.md>
 *
 * The dump CSVs have the columns
 *   Hive, KeyPath, KeyName, LastWriteUTC, SubkeyCount, ValueCount, ValueName, ValueType, ValueData, DataRaw, Slack
 * (one row per value; keys without values have one row with empty value columns).
 *
 * The report lists counts and up to a few examples per kind of difference.
 * Examples include key paths and, for data differences, the first 80
 * characters of each side.
 */
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { Hive, type RegKey } from '../src/plugins/registry/hive';
import { decodeValue, typeName } from '../src/plugins/registry/values';
import { filetimeToString } from '../src/core/time';
import { hex } from '../src/core/bytes';

const EXAMPLES = 8;

function arg(name: string): string {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0 || !process.argv[i + 1]) {
    console.error(`Missing --${name}`);
    process.exit(2);
  }
  return process.argv[i + 1];
}

/** Minimal RFC 4180 CSV parser (handles quotes, commas and newlines in fields). */
function* parseCsv(text: string): Generator<string[]> {
  let i = 0;
  const n = text.length;
  if (text.charCodeAt(0) === 0xfeff) i = 1;
  while (i < n) {
    const row: string[] = [];
    for (;;) {
      let field = '';
      if (text[i] === '"') {
        i++;
        for (;;) {
          const q = text.indexOf('"', i);
          if (q < 0) { field += text.slice(i); i = n; break; }
          field += text.slice(i, q);
          i = q + 1;
          if (text[i] === '"') { field += '"'; i++; } else break;
        }
      } else {
        let j = i;
        while (j < n && text[j] !== ',' && text[j] !== '\n' && text[j] !== '\r') j++;
        field = text.slice(i, j);
        i = j;
      }
      row.push(field);
      if (text[i] === ',') { i++; continue; }
      if (text[i] === '\r') i++;
      if (text[i] === '\n') i++;
      break;
    }
    yield row;
  }
}

interface TheirValue { type: string; data: string; raw: string }
interface TheirKey { lastWrite: string; subkeys: number; values: number; vals: Map<string, TheirValue> }

function normType(t: string): string {
  return t.toLowerCase().replace(/^reg_?/, '').replace(/[^a-z0-9]/g, '');
}

/** RECmd raw data may be hex (with or without separators) or base64. Return upper-case hex. */
function normRaw(s: string): string {
  const t = s.trim();
  if (/^([0-9a-fA-F]{2}[-\s:]?)*$/.test(t)) return t.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return Buffer.from(t, 'base64').toString('hex').toUpperCase();
  return t.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

function normHex(s: string): string {
  return s.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

function normText(s: string): string {
  return s.replace(/\u0000/g, '').replace(/\s+/g, ' ').trim();
}

function stripRoot(p: string): string {
  const i = p.indexOf('\\');
  return i < 0 ? '' : p.slice(i + 1);
}

class Tally {
  counts = new Map<string, number>();
  examples = new Map<string, string[]>();
  add(kind: string, example: string) {
    this.counts.set(kind, (this.counts.get(kind) || 0) + 1);
    const ex = this.examples.get(kind) || [];
    if (ex.length < EXAMPLES) ex.push(example);
    this.examples.set(kind, ex);
  }
}

const clip = (s: string) => (s.length > 80 ? s.slice(0, 80) + '…' : s);

function compareHive(hivePath: string, dumpPath: string, lines: string[]) {
  const t0 = Date.now();
  const theirs = new Map<string, TheirKey>();
  let header: string[] | undefined;
  let col: Record<string, number> = {};
  for (const row of parseCsv(readFileSync(dumpPath, 'utf8'))) {
    if (!header) {
      header = row;
      col = Object.fromEntries(row.map((h, i) => [h.trim(), i]));
      continue;
    }
    if (row.length < 4) continue;
    const path = stripRoot(row[col.KeyPath] ?? '').toLowerCase();
    let k = theirs.get(path);
    if (!k) {
      k = { lastWrite: row[col.LastWriteUTC] ?? '', subkeys: Number(row[col.SubkeyCount] || 0), values: Number(row[col.ValueCount] || 0), vals: new Map() };
      theirs.set(path, k);
    }
    const vn = row[col.ValueName] ?? '';
    const vt = row[col.ValueType] ?? '';
    if (vn === '' && vt === '') continue;
    const name = vn === '(default)' ? '' : vn;
    k.vals.set(name.toLowerCase(), { type: vt, data: row[col.ValueData] ?? '', raw: row[col.DataRaw] ?? '' });
  }

  const bytes = new Uint8Array(readFileSync(hivePath));
  const hive = new Hive(bytes);
  const ours = new Map<string, RegKey>();
  const stack: RegKey[] = [hive.root()];
  while (stack.length) {
    const k = stack.pop()!;
    ours.set(k.path.toLowerCase(), k);
    for (const s of k.subkeys()) stack.push(s);
  }

  const tally = new Tally();
  let valuesCompared = 0;
  let valuesMatched = 0;
  for (const [path, tk] of theirs) {
    const ok = ours.get(path);
    if (!ok) { tally.add('Key in RECmd only', path || '(root)'); continue; }
    // Times: RECmd JSON is millisecond precision. Compare to the millisecond.
    const ourTime = filetimeToString(ok.lastWritten).slice(0, 23);
    const theirTime = tk.lastWrite.replace('T', ' ').replace(/Z$/, '').replace(/(\.\d{3})\d*/, '$1');
    if (theirTime && ourTime && Math.abs(Date.parse(ourTime + 'Z') - Date.parse(theirTime.padEnd(23, '0').slice(0, 23) + 'Z')) > 1) {
      tally.add('Key last-write time differs', `${path}: ours ${ourTime} / RECmd ${tk.lastWrite}`);
    }
    if (tk.subkeys !== ok.subkeys().length) tally.add('Subkey count differs', `${path}: ours ${ok.subkeys().length} / RECmd ${tk.subkeys}`);
    const ourVals = new Map(ok.values().map((v) => [v.name.toLowerCase(), v]));
    for (const [vn, tv] of tk.vals) {
      const ov = ourVals.get(vn);
      const where = `${path}\\${vn || '(default)'}`;
      if (!ov) { tally.add('Value in RECmd only', where); continue; }
      valuesCompared++;
      const ot = normType(typeName(ov.type));
      const tt = normType(tv.type);
      let same = true;
      if (ot !== tt && !(ot.startsWith('devproptype') || tt === 'unknown' || tt === 'filetime')) {
        tally.add(`Type differs (ours ${typeName(ov.type)} / RECmd ${tv.type})`, where);
        same = false;
      }
      const data = ov.data();
      if (tv.raw && tv.raw.trim().length > 0) {
        const ourHex = normHex(hex(data));
        const theirHex = normRaw(tv.raw);
        if (ourHex !== theirHex) {
          tally.add(`Raw data differs (${typeName(ov.type)})`, `${where}: ours ${data.length} bytes ${clip(ourHex)} / RECmd ${theirHex.length / 2} bytes ${clip(theirHex)}`);
          same = false;
        }
      } else if (ov.type === 1 || ov.type === 2 || ov.type === 4 || ov.type === 11) {
        const od = normText(decodeValue(ov.type, data).full);
        const td = normText(tv.data);
        if (od !== td) {
          tally.add(`Decoded data differs (${typeName(ov.type)})`, `${where}: ours "${clip(od)}" / RECmd "${clip(td)}"`);
          same = false;
        }
      }
      if (ov.dataNote) tally.add('Our parser flagged the data', `${where}: ${ov.dataNote}`);
      if (same) valuesMatched++;
    }
    for (const vn of ourVals.keys()) if (!tk.vals.has(vn)) tally.add('Value in ForensicChef only', `${path}\\${vn || '(default)'}`);
  }
  for (const path of ours.keys()) if (!theirs.has(path)) tally.add('Key in ForensicChef only', path || '(root)');

  lines.push(`## ${basename(hivePath)}`, '');
  lines.push(`- Keys: ForensicChef ${ours.size}, RECmd ${theirs.size}`);
  lines.push(`- Values compared: ${valuesCompared}, identical: ${valuesMatched}`);
  lines.push(`- Parser warnings: ${hive.warnings.length}${hive.warnings.length ? ' (first: ' + hive.warnings.slice(0, 3).join(' | ') + ')' : ''}`);
  lines.push(`- Time: ${Date.now() - t0} ms`, '');
  if (!tally.counts.size) lines.push('No differences.', '');
  for (const [kind, n] of [...tally.counts].sort((a, b) => b[1] - a[1])) {
    lines.push(`### ${kind}: ${n}`, '');
    for (const ex of tally.examples.get(kind)!) lines.push(`- \`${ex.replace(/`/g, "'")}\``);
    lines.push('');
  }
}

const hivesDir = arg('hives');
const dumpsDir = arg('dumps');
const out = arg('out');
const hiveFiles = new Map<string, string>();
(function walk(d: string) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else hiveFiles.set(f.toLowerCase(), p);
  }
})(hivesDir);

const lines = ['# ForensicChef vs RECmd', '', `Generated ${new Date().toISOString()}`, ''];
for (const f of readdirSync(dumpsDir)) {
  if (!f.toLowerCase().endsWith('.csv')) continue;
  const hiveName = f.slice(0, -4).toLowerCase();
  const hp = hiveFiles.get(hiveName);
  if (!hp) { lines.push(`## ${f}`, '', 'No matching hive file found.', ''); continue; }
  try {
    compareHive(hp, join(dumpsDir, f), lines);
  } catch (e) {
    lines.push(`## ${f}`, '', `Error: ${e instanceof Error ? e.stack : String(e)}`, '');
  }
  console.log(`compared ${f}`);
}
writeFileSync(out, lines.join('\n'));
console.log(`report: ${out}`);
