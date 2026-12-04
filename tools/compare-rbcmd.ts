/**
 * Offline check tool (Node): parse a $Recycle.Bin folder (or one SID folder)
 * with ForensicChef's Recycle Bin plugin, print every item, and compare each
 * $I with RBCmd's CSV (SourceName, FileType, FileName, FileSize, DeletedOn).
 * Every file is hashed before and after; nothing is written next to them.
 *
 * Usage: node compare-rbcmd.mjs --dir <folder> [--csv <RBCmd .csv>] [--out <report.txt>]
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { context, fromBytes } from '../src/core/loader';
import { recycleBinPlugin, rStatus, type RecycleBinArtifact } from '../src/plugins/recyclebin';
import { crc32, buildZip } from '../src/plugins/recyclebin/zip';

const args = process.argv.slice(2);
const opt = (k: string) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : undefined; };
const dir = opt('dir')!;
const csvPath = opt('csv');
const outPath = opt('out') ?? 'recyclebin-compare.txt';
const lines: string[] = [];
const log = (s = '') => { lines.push(s); console.log(s); };

function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  const t = text.replace(/^﻿/, '');
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

function walk(d: string): string[] {
  const out: string[] = [];
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p)); else if (st.isFile()) out.push(p);
  }
  return out;
}

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const paths = walk(dir).sort();
const before = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
const top = dir.split(/[\\/]/).filter(Boolean).pop()!;
const files = paths.map((p) => fromBytes(p.split(sep).pop()!, new Uint8Array(readFileSync(p)), [top, ...relative(dir, p).split(sep)].join('/')));
const claims = await recycleBinPlugin.claim(files);
const art = claims.length ? (await recycleBinPlugin.open(claims[0], context)) as RecycleBinArtifact : undefined;
const items = art?.items ?? [];
log(`Folder: ${dir}`);
log(`Files: ${paths.length}; taken: ${art?.sources.length ?? 0}; left out: ${paths.length - (art?.sources.length ?? 0)}`);
log(`Items: ${items.length}; $I parsed: ${items.filter((x) => x.i).length}; SIDs: ${art?.sids.join(', ')}`);
log('');
for (const x of items) {
  log(`[${x.sid}] $I${x.suffix}`);
  if (x.iFile) log(`  $I: ${x.iFile.size} bytes, sha256 ${x.iSha}${x.iError ? `, NOT PARSED: ${x.iError}` : ''}`);
  if (x.i) log(`  version ${x.i.version} | size ${x.i.size} | deleted ${x.deleted} UTC | path ${x.i.path}${x.i.warnings.length ? ` | notes: ${x.i.warnings.join(' ')}` : ''}`);
  log(`  $R: ${x.rName ?? '-'} ${x.rKind ?? ''} ${x.rName ? `${x.rSize} bytes in ${x.rFiles.length} file(s)` : ''} -> ${rStatus(x)}`);
  for (const f of x.rFiles) log(`    ${f.rel || '(file)'}  ${f.file.size}  ${f.sha256}`);
  if (x.rKind === 'folder' && x.rFiles.length) {
    // Zip check: stored entries must hold the exact bytes (CRC-32 of each file).
    const inputs = await Promise.all(x.rFiles.map(async (f) => ({ name: f.rel, data: await f.file.read() })));
    const parts = buildZip(inputs);
    log(`    zip: ${parts.reduce((s, p) => s + p.length, 0)} bytes, CRC-32 ${inputs.map((i) => crc32(i.data).toString(16).padStart(8, '0')).join(' ')}`);
  }
}

if (csvPath) {
  const rows = parseCsv(readFileSync(csvPath, 'utf8')).filter((r) => r.length > 1);
  const head = rows.shift()!;
  const col = (n: string) => head.indexOf(n);
  log('');
  log(`RBCmd CSV: ${csvPath}, ${rows.length} rows, columns ${head.join(', ')}`);
  let same = 0;
  let diff = 0;
  const seen = new Set<string>();
  for (const r of rows) {
    const src = r[col('SourceName')];
    const name = src.split(/[\\/]/).pop()!;
    seen.add(name.toLowerCase());
    const x = items.find((y) => y.iFile?.name.toLowerCase() === name.toLowerCase());
    if (!x) { log(`  ${name}: in RBCmd only`); diff++; continue; }
    const ours = { FileName: x.i?.path ?? '', FileSize: x.i ? String(x.i.size) : '', DeletedOn: x.deleted, FileType: x.i ? `$I` : '' };
    const fields: [string, string, string][] = [
      ['FileName', ours.FileName, r[col('FileName')]],
      ['FileSize', ours.FileSize, r[col('FileSize')]],
      ['DeletedOn', ours.DeletedOn, r[col('DeletedOn')]],
    ];
    const bad = fields.filter(([k, a, b]) => (k === 'DeletedOn' ? !sameTime(a, b) : a !== b));
    if (bad.length) { diff++; log(`  ${name}: DIFFERENT ${bad.map(([k, a, b]) => `${k} ours="${a}" rbcmd="${b}"`).join('; ')}`); }
    else { same++; log(`  ${name}: same (FileName, FileSize, DeletedOn; RBCmd FileType ${r[col('FileType')]})`); }
  }
  for (const x of items) if (x.iFile && !seen.has(x.iFile.name.toLowerCase())) log(`  ${x.iFile.name}: ours only (${x.iError ?? 'parsed'})`);
  log(`Same: ${same}; different: ${diff}`);
}

/** RBCmd prints "yyyy-MM-dd HH:mm:ss" (or with fraction); compare up to its precision. */
function sameTime(ours: string, theirs: string): boolean {
  const t = theirs.trim();
  return t === ours || ours.startsWith(t) || (t.length > 19 && ours.startsWith(t.replace(/0+$/, '')));
}

const after = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
const changed = paths.filter((p) => before.get(p) !== after.get(p));
log('');
log(`Hashes before/after: ${changed.length ? `CHANGED: ${changed.join(', ')}` : `unchanged (${paths.length} files)`}`);
writeFileSync(outPath, lines.join('\n') + '\n');
