/**
 * Offline check tool (Node): parse a Prefetch folder with ForensicChef's
 * Prefetch plugin and compare every file, field by field, with PECmd's CSV
 * (run PECmd with --mp so times keep 7 decimals). Files are only read.
 *
 * Usage: node compare-pecmd.mjs --pf <folder> --csv <PECmd output .csv> --out <report.txt>
 *        [--decomp <folder>]  also compare our decompressed bytes with files
 *                             decompressed by Windows (RtlDecompressBufferEx), same names.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { context, fromBytes } from '../src/core/loader';
import { prefetchPlugin, type PrefetchArtifact } from '../src/plugins/prefetch';
import { filetimeToString } from '../src/core/time';
import { runTimeline } from '../src/plugins/prefetch/dashboard';

const args = process.argv.slice(2);
const opt = (k: string) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : undefined; };
const dir = opt('pf')!;
const csvPath = opt('csv');
const outPath = opt('out') ?? 'prefetch-compare.txt';

function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  const t = text.replace(/^﻿/, '');
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++; } else q = false; }
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

const hex8 = (n: number) => n.toString(16).toUpperCase().padStart(8, '0');
const lines: string[] = [];
const log = (s = '') => { lines.push(s); console.log(s); };

const names = readdirSync(dir).filter((n) => statSync(join(dir, n)).isFile()).sort();
const hashBefore = new Map(names.map((n) => [n, createHash('sha256').update(readFileSync(join(dir, n))).digest('hex')]));
const files = names.map((n) => fromBytes(n, new Uint8Array(readFileSync(join(dir, n))), n));
const claims = await prefetchPlugin.claim(files);
const art = claims.length ? (await prefetchPlugin.open(claims[0], context)) as PrefetchArtifact : undefined;
const entries = art?.entries ?? [];
log(`Folder: ${dir}`);
log(`Files in folder: ${names.length}; taken as Prefetch: ${entries.length}; left out: ${names.length - entries.length} (${names.filter((n) => !entries.some((e) => e.file.name === n)).join(', ')})`);
log(`Parsed: ${entries.filter((e) => e.pf).length}; not parsed: ${entries.filter((e) => e.error).map((e) => `${e.file.name} (${e.error})`).join('; ') || 'none'}`);
log(`Hash in name differs from hash inside: ${entries.filter((e) => e.hashMatch === false).map((e) => e.file.name).join(', ') || 'none'}`);
log(`Total runs: ${entries.reduce((s, e) => s + (e.pf?.runCount ?? 0), 0)}; stored run times: ${runTimeline(entries).length}`);
const warn = entries.filter((e) => e.pf?.warnings.length);
log(`Reader notes: ${warn.length ? warn.map((e) => `${e.file.name}: ${e.pf!.warnings.join('; ')}`).join(' | ') : 'none'}`);

const decompDir = opt('decomp');
if (decompDir) {
  let same = 0;
  const bad: string[] = [];
  for (const e of entries) {
    const win = join(decompDir, e.file.name);
    let theirs: Uint8Array;
    try { theirs = new Uint8Array(readFileSync(win)); } catch { bad.push(`${e.file.name}: no Windows-decompressed file`); continue; }
    const ours = (await art!.reparse(e)).body;
    if (ours.length === theirs.length && ours.every((x, i) => x === theirs[i])) same++;
    else {
      let i = 0;
      while (i < Math.min(ours.length, theirs.length) && ours[i] === theirs[i]) i++;
      bad.push(`${e.file.name}: sizes ${ours.length} / ${theirs.length}, first different byte at ${i}`);
    }
  }
  log('');
  log(`Decompression vs Windows (${decompDir}): ${same} identical, ${bad.length} different`);
  bad.slice(0, 20).forEach((x) => log(`  ${x}`));
}

if (csvPath && !existsSync(csvPath)) log(`PECmd CSV not found: ${csvPath}`);
else if (csvPath) {
  const rows = parseCsv(readFileSync(csvPath, 'utf8')).filter((r) => r.length > 1);
  const head = rows[0];
  const col = (r: string[], name: string) => { const i = head.indexOf(name); return i >= 0 ? r[i] ?? '' : undefined; };
  log('');
  log(`PECmd CSV: ${csvPath}, ${rows.length - 1} rows, columns: ${head.join(', ')}`);
  const byName = new Map<string, string[]>();
  for (const r of rows.slice(1)) {
    const src = col(r, 'SourceFilename') ?? '';
    byName.set(src.split(/[\\/]/).pop()!.toLowerCase(), r);
  }
  const diffs = new Map<string, string[]>();
  const same = new Map<string, number>();
  const note = (field: string, ok: boolean, msg: string) => {
    if (ok) same.set(field, (same.get(field) ?? 0) + 1);
    else diffs.set(field, [...(diffs.get(field) ?? []), msg]);
  };
  const normTime = (s: string) => s.trim().replace('T', ' ').replace(/Z$/, '');
  const normList = (s: string) => s.split(/,\s*/).map((x) => x.trim()).filter(Boolean);
  let missing = 0;
  for (const e of entries) {
    const r = byName.get(e.file.name.toLowerCase());
    if (!r) { missing++; log(`Not in PECmd output: ${e.file.name}`); continue; }
    const p = e.pf;
    if (!p) { note('ParsingError', false, `${e.file.name}: ours failed (${e.error}), PECmd: ${col(r, 'ParsingError')}`); continue; }
    const f = e.file.name;
    const cmp = (field: string, ours: string) => {
      const theirs = col(r, field);
      if (theirs === undefined) return;
      note(field, ours === theirs.trim(), `${f}: ours "${ours}" PECmd "${theirs}"`);
    };
    cmp('ExecutableName', p.exeName);
    cmp('Hash', hex8(p.hash));
    cmp('Size', String(p.sizeField));
    cmp('RunCount', String(p.runCount));
    const lr = col(r, 'LastRun');
    if (lr !== undefined) note('LastRun', normTime(lr) === filetimeToString(p.runTimes[0] ?? 0n), `${f}: ours "${filetimeToString(p.runTimes[0] ?? 0n)}" PECmd "${lr}"`);
    for (let i = 0; i < 7; i++) {
      const v = col(r, `PreviousRun${i}`);
      if (v === undefined) continue;
      const ours = filetimeToString(p.runTimes[i + 1] ?? 0n);
      note(`PreviousRun${i}`, normTime(v) === ours, `${f}: ours "${ours}" PECmd "${v}"`);
    }
    for (let i = 0; i < 2; i++) {
      const vn = col(r, `Volume${i}Name`);
      if (vn === undefined) continue;
      const vol = p.volumes[i];
      note(`Volume${i}Name`, vn.trim() === (vol?.devicePath ?? ''), `${f}: ours "${vol?.devicePath ?? ''}" PECmd "${vn}"`);
      const vs = col(r, `Volume${i}Serial`) ?? '';
      note(`Volume${i}Serial`, vs.trim().toUpperCase() === (vol ? hex8(vol.serial) : ''), `${f}: ours "${vol ? hex8(vol.serial) : ''}" PECmd "${vs}"`);
      const vc = col(r, `Volume${i}Created`) ?? '';
      note(`Volume${i}Created`, normTime(vc) === (vol ? filetimeToString(vol.created) : ''), `${f}: ours "${vol ? filetimeToString(vol.created) : ''}" PECmd "${vc}"`);
    }
    const dirs = col(r, 'Directories');
    if (dirs !== undefined) {
      const ours = p.volumes.flatMap((v) => v.dirs);
      const theirs = normList(dirs);
      note('Directories', ours.join('|') === theirs.join('|'), `${f}: ours ${ours.length} PECmd ${theirs.length}; first difference: ${firstDiff(ours, theirs)}`);
    }
    const fl = col(r, 'FilesLoaded');
    if (fl !== undefined) {
      const ours = p.metrics.length ? p.metrics.map((m) => m.fileName) : p.filenames;
      const theirs = normList(fl);
      note('FilesLoaded', ours.join('|') === theirs.join('|'), `${f}: ours ${ours.length} PECmd ${theirs.length}; first difference: ${firstDiff(ours, theirs)}`);
    }
    const pe = col(r, 'ParsingError');
    if (pe !== undefined) note('ParsingError', !/true/i.test(pe), `${f}: PECmd ParsingError ${pe}`);
  }
  log(`Files missing from PECmd output: ${missing}; PECmd rows not ours: ${[...byName.keys()].filter((k) => !entries.some((e) => e.file.name.toLowerCase() === k)).join(', ') || 'none'}`);
  log('');
  log('Field                 same   different');
  const fields = [...new Set([...same.keys(), ...diffs.keys()])];
  for (const k of fields) log(`${k.padEnd(20)} ${String(same.get(k) ?? 0).padStart(6)} ${String(diffs.get(k)?.length ?? 0).padStart(10)}`);
  for (const [k, v] of diffs) {
    log('');
    log(`== ${k}: ${v.length} different (first 10)`);
    v.slice(0, 10).forEach((x) => log(`  ${x}`));
  }
}

const changed = names.filter((n) => createHash('sha256').update(readFileSync(join(dir, n))).digest('hex') !== hashBefore.get(n));
log('');
log(`Folder hashes after the run: ${changed.length ? `CHANGED: ${changed.join(', ')}` : 'unchanged'}`);
writeFileSync(outPath, lines.join('\n') + '\n');

function firstDiff(a: string[], b: string[]): string {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if (a[i] !== b[i]) return `#${i + 1} ours "${a[i] ?? ''}" PECmd "${b[i] ?? ''}"`;
  return 'none';
}
