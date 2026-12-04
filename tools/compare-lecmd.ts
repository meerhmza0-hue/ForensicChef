/**
 * Offline check tool (Node): parse a Recent folder copy with ForensicChef's
 * LNK and Jump List plugin and compare every shortcut with Eric Zimmerman's
 * LECmd CSV (loose .lnk) and JLECmd CSVs (AutomaticDestinations and
 * CustomDestinations). Files are only read and are hashed before and after.
 *
 * Usage: node compare-lecmd.mjs --dir <Recent folder> --lecmd <lecmd.csv>
 *          --auto <..._AutomaticDestinations.csv> --custom <..._CustomDestinations.csv> [--out report.md]
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { context, fromBytes } from '../src/core/loader';
import { lnkPlugin, type LnkArtifact, type ShortcutRow } from '../src/plugins/lnk';
import type { LnkParsed } from '../src/plugins/lnk/lnk';

const args = process.argv.slice(2);
const opt = (k: string) => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : undefined; };
const dir = opt('dir')!;
const outPath = opt('out') ?? 'lnk-compare.md';
const lines: string[] = [];
const log = (s = '') => { lines.push(s); console.log(s); };

function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  const t = text.replace(/^\uFEFF/, '');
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
  const [head, ...body] = rows;
  return body.filter((r) => r.length > 1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ''])));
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
const base = (p: string) => p.split(/[\\/]/).pop()!;

// ---------- ours ----------
const paths = walk(dir).sort();
const before = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
const top = dir.split(/[\\/]/).filter(Boolean).pop()!;
const files = paths.map((p) => fromBytes(base(p), new Uint8Array(readFileSync(p)), [top, ...relative(dir, p).split(sep)].join('/')));
const [claim] = await lnkPlugin.claim(files);
const art = (await lnkPlugin.open(claim, context)) as LnkArtifact;

// ---------- field mapping ----------
const BLOCK: Record<string, string> = {
  Tracker: 'TrackerDataBaseBlock', 'Property store': 'PropertyStoreDataBlock', 'Environment variables': 'EnvironmentVariableDataBlock',
  'Icon environment': 'IconEnvironmentDataBlock', 'Known folder': 'KnownFolderDataBlock', 'Special folder': 'SpecialFolderDataBlock',
  Console: 'ConsoleDataBlock', 'Console code page': 'ConsoleFEDataBlock', Darwin: 'DarwinDataBlock', Shim: 'ShimDataBlock',
  'Vista and above ID list': 'VistaAndAboveIDListDataBlock',
};
const FLAG_ALIAS: Record<string, string> = { HasLinkTargetIDList: 'HasTargetIdList' };
const ATTRS: [number, string][] = [[0x1, 'Readonly'], [0x2, 'Hidden'], [0x4, 'System'], [0x10, 'Directory'], [0x20, 'Archive'], [0x40, 'Device'], [0x80, 'Normal'], [0x100, 'Temporary'], [0x200, 'SparseFile'], [0x400, 'ReparsePoint'], [0x800, 'Compressed'], [0x1000, 'Offline'], [0x2000, 'NotContentIndexed'], [0x4000, 'Encrypted']];
const DRIVE: Record<string, string> = { Fixed: 'Fixed storage media (Hard drive)', Removable: 'Removable storage media (Floppy, USB)', 'CD-ROM': 'Optical disc (CD-ROM, DVD, BD)', 'Remote (network)': 'Remote storage', 'RAM disk': 'Ram disk', Unknown: 'Unknown', 'No root directory': 'No root directory' };
const set = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean).sort().join(', ');
const hexN = (n?: number) => (n === undefined ? '' : `0x${n.toString(16).toUpperCase()}`);
const guid = (g: string) => g.replace(/[{}]/g, '').toLowerCase();
const sec = (s: string) => s.slice(0, 19);

type Get = (l: LnkParsed) => string;
const lnkFields: [string, Get, (theirs: string) => string][] = [
  ['TargetCreated', (l) => l.created, (t) => t],
  ['TargetModified', (l) => l.modified, (t) => t],
  ['TargetAccessed', (l) => l.accessed, (t) => t],
  ['FileSize', (l) => String(l.fileSize), (t) => t],
  ['RelativePath', (l) => l.relativePath, (t) => t],
  ['WorkingDirectory', (l) => l.workingDir, (t) => t],
  ['Arguments', (l) => l.arguments, (t) => t],
  ['FileAttributes', (l) => (l.attributes ? ATTRS.filter(([b]) => l.attributes & b).map(([, n]) => `FileAttribute${n}`).sort().join(', ') : '0'), set],
  // When a value has bits outside the .NET FileAttributes names, EZ writes the number.
  ['FileAttributes (as number)', (l) => String(l.attributes), (t) => t],
  ['HeaderFlags', (l) => l.flagNames.map((f) => FLAG_ALIAS[f] ?? f).sort().join(', '), set],
  ['DriveType', (l) => (l.linkInfo?.driveType ? DRIVE[l.linkInfo.driveType] ?? l.linkInfo.driveType : '(None)'), (t) => t],
  ['VolumeSerialNumber', (l) => l.linkInfo?.driveSerial ?? '', (t) => t],
  ['VolumeLabel', (l) => l.linkInfo?.volumeLabel ?? '', (t) => t],
  ['LocalPath', (l) => l.linkInfo?.localBasePath ?? '', (t) => t],
  ['CommonPath', (l) => l.linkInfo?.commonPathSuffix ?? '', (t) => t],
  ['NetworkPath', (l) => l.linkInfo?.netName ?? '', (t) => t],
  // LECmd reports the MFT entry of the last shell item (the target) only.
  ['TargetMFTEntryNumber', (l) => hexN(l.idList.at(-1)?.mftEntry), (t) => t],
  ['TargetMFTSequenceNumber', (l) => hexN(l.idList.at(-1)?.mftSeq), (t) => t],
  ['MachineID', (l) => l.tracker?.machineId ?? '', (t) => t],
  ['MachineMACAddress', (l) => l.tracker?.fileDroidMac ?? '', (t) => t],
  ['TrackerCreatedOn', (l) => l.tracker?.fileDroidTime ?? '', (t) => t],
  ['ExtraBlocksPresent', (l) => l.extra.map((b) => BLOCK[b.name] ?? b.name).sort().join(', '), set],
  ['TargetIDAbsolutePath', (l) => l.idListPath, (t) => t],
];

interface Tally { same: number; explained: number; diff: number; examples: string[]; reasons: Map<string, { n: number; example: string }> }
const tallies = new Map<string, Tally>();
const ZERO_GUID = '00000000-0000-0000-0000-000000000000';
/**
 * Known differences in how the tools write the same value. Each returns the
 * reason when the pair differs only in that way, so it is counted apart from
 * real differences and listed in the report.
 */
function explain(field: string, ours: string, theirs: string): string | undefined {
  if (/MFT(Entry|Sequence)Number/.test(field) && ((ours === '' && theirs === '0x0') || (ours === '0x0' && theirs === ''))) return 'No MFT value in the last shell item: EZ writes 0x0 or empty, we leave it empty';
  if (theirs === '1601-01-01 00:00:00.0000000' && ours === '') return 'FILETIME is zero: EZ writes 1601-01-01, we leave it empty';
  if (theirs === '' && ours === ZERO_GUID) return 'Droid is all zero: EZ leaves it empty, we show the zero GUID as stored';
  if (/^(CreationTime|TrackerCreatedOn|MacAddress|MachineMACAddress)/.test(field) && ours === '' && theirs) return 'Droid is not a version 1 UUID, so it holds no time or MAC: EZ decodes it anyway (years like 3991), we leave it empty';
  if (field === 'Path' && theirs.startsWith(`${ours} ==> `)) return 'EZ appends a resolved name after " ==> "; we show the stored path';
  if (field === 'EntryName (category)' && theirs === '' && ours) return 'EZ leaves EntryName empty for the whole file; the category name is stored in the file (UTF-16 after the category type)';
  if (field === 'TargetIDAbsolutePath') {
    const t = theirs.replace(/^My Computer\\/, '').replace(/^([A-Za-z]:)\\\\/, '$1\\').split('\\');
    const o = ours.split('\\');
    if (t.length === o.length && t.every((x, i) => x === o[i] || x.startsWith('@') || (i === 0 && !/^[A-Za-z]:$/.test(x))))
      return 'Same items; naming differs: EZ adds "My Computer\\", shows some folders by their resource string (@shell32.dll,...) where we show the stored long name, names root folders differently (e.g. "Search Folder" for a users property view), and doubles the backslash after a drive held in a root item';
  }
  return undefined;
}
function check(group: string, field: string, ours: string, theirs: string, where: string) {
  const key = `${group}|${field}`;
  const t: Tally = tallies.get(key) ?? { same: 0, explained: 0, diff: 0, examples: [], reasons: new Map() };
  tallies.set(key, t);
  // LECmd writes whole seconds; JLECmd 7 decimals. Compare to the precision they wrote.
  const o = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(theirs) && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{7}$/.test(ours) ? sec(ours) : ours;
  if (o === theirs || (field === 'FileSize' && ours === '0' && theirs === '')) { t.same++; return; }
  const why = explain(field, o, theirs);
  if (why) {
    t.explained++;
    const e = t.reasons.get(why) ?? { n: 0, example: `${where}: ours "${o}" | theirs "${theirs}"` };
    e.n++;
    t.reasons.set(why, e);
    return;
  }
  t.diff++;
  if (t.examples.length < 8) t.examples.push(`${where}: ours "${o}" | theirs "${theirs}"`);
}
function checkLnk(group: string, l: LnkParsed | undefined, r: Record<string, string>, where: string) {
  if (!l) { check(group, 'parsed', 'no', 'yes', where); return; }
  for (const [col, get, norm] of lnkFields) {
    if (col === 'FileAttributes (as number)') { if (/^\d+$/.test(r.FileAttributes ?? '')) check(group, col, get(l), r.FileAttributes, where); continue; }
    if (col === 'FileAttributes' && /^\d+$/.test(r[col] ?? '')) continue;
    if (col in r) check(group, col, get(l), norm(r[col]), where);
  }
}

// ---------- LECmd ----------
const lePath = opt('lecmd');
if (lePath) {
  const rows = parseCsv(readFileSync(lePath, 'utf8'));
  const ours = new Map(art.rows.filter((r) => r.source === '.lnk').map((r) => [art.files[r.fileIdx].file.name, r]));
  let matched = 0;
  for (const r of rows) {
    const name = base(r.SourceFile);
    const o = ours.get(name);
    if (!o) { check('LECmd', 'row found in ours', 'missing', name, name); continue; }
    matched++;
    checkLnk('LECmd', o.lnk, r, name);
  }
  const theirs = new Set(rows.map((r) => base(r.SourceFile)));
  const onlyOurs = [...ours.entries()].filter(([n, r]) => r.lnk && !theirs.has(n)).map(([n]) => n);
  log(`## LECmd (.lnk files)\n\nLECmd rows: ${rows.length}. Matched to ours: ${matched}. Parsed by us but not in LECmd's CSV: ${onlyOurs.length}${onlyOurs.length ? ` (${onlyOurs.join('; ')})` : ''}.`);
  log(`Not parsed by us (listed as no data): ${[...ours.values()].filter((r) => !r.lnk).map((r) => `${art.files[r.fileIdx].file.name} (${r.error})`).join('; ') || 'none'}.\n`);
}

// ---------- JLECmd automatic ----------
const autoPath = opt('auto');
if (autoPath) {
  const rows = parseCsv(readFileSync(autoPath, 'utf8'));
  const ours = new Map<string, ShortcutRow>();
  for (const r of art.rows) if (r.source === 'Automatic' && r.dest) ours.set(`${art.files[r.fileIdx].appId}|${r.dest.entryNumber}`, r);
  let matched = 0;
  for (const r of rows) {
    // JLECmd writes EntryNumber in hex (the stream name), e.g. "1B" for 27.
    const key = `${r.AppId.toLowerCase()}|${parseInt(r.EntryNumber, 16)}`;
    const o = ours.get(key);
    const where = `${r.AppId} #${r.EntryNumber}`;
    if (!o) { check('JLECmd auto', 'row found in ours', 'missing', key, where); continue; }
    matched++;
    const d = o.dest!;
    const f = art.files[o.fileIdx];
    check('JLECmd auto', 'DestListVersion', String(f.auto?.header?.version ?? ''), r.DestListVersion, where);
    check('JLECmd auto', 'LastUsedEntryNumber', String(f.auto?.header?.lastEntryNumber ?? ''), r.LastUsedEntryNumber, where);
    check('JLECmd auto', 'LastModified (DestList last used)', d.lastUsed, r.LastModified, where);
    check('JLECmd auto', 'CreationTime (file droid time)', d.fileDroidTime, r.CreationTime, where);
    check('JLECmd auto', 'Hostname', d.hostName, r.Hostname, where);
    check('JLECmd auto', 'MacAddress', d.fileDroidMac, r.MacAddress, where);
    check('JLECmd auto', 'Path', d.path, r.Path, where);
    check('JLECmd auto', 'InteractionCount (access count)', String(d.accessCount ?? ''), r.InteractionCount, where);
    check('JLECmd auto', 'PinStatus', d.pinStatus >= 0 ? 'True' : 'False', r.PinStatus, where);
    check('JLECmd auto', 'FileDroid', guid(d.fileDroid), r.FileDroid, where);
    check('JLECmd auto', 'FileBirthDroid', guid(d.birthFileDroid), r.FileBirthDroid, where);
    check('JLECmd auto', 'VolumeDroid', guid(d.volumeDroid), r.VolumeDroid, where);
    check('JLECmd auto', 'VolumeBirthDroid', guid(d.birthVolumeDroid), r.VolumeBirthDroid, where);
    checkLnk('JLECmd auto LNK', o.lnk, r, where);
  }
  log(`## JLECmd AutomaticDestinations\n\nJLECmd rows: ${rows.length}. Matched to ours (AppID + entry number): ${matched}. Our DestList entries: ${ours.size}.\n`);
}

// ---------- JLECmd custom ----------
const custPath = opt('custom');
if (custPath) {
  const rows = parseCsv(readFileSync(custPath, 'utf8'));
  const byFile = new Map<string, Record<string, string>[]>();
  for (const r of rows) { const k = base(r.SourceFile); byFile.set(k, [...(byFile.get(k) ?? []), r]); }
  let matched = 0;
  for (const [name, list] of byFile) {
    const f = art.files.find((x) => x.file.name === name);
    const ours = f ? f.rows.map((i) => art.rows[i]) : [];
    if (ours.length !== list.length) check('JLECmd custom', 'shortcuts per file', String(ours.length), String(list.length), name);
    list.forEach((r, i) => {
      const o = ours[i];
      const where = `${name} #${i + 1}`;
      if (!o) return;
      matched++;
      const cat = (o.category ?? '').replace(/^Custom: /, '').replace(/^Tasks$/, '');
      check('JLECmd custom', 'EntryName (category)', cat, r.EntryName, where);
      checkLnk('JLECmd custom LNK', o.lnk, r, where);
    });
  }
  const oursCount = art.rows.filter((r) => r.source === 'Custom').length;
  log(`## JLECmd CustomDestinations\n\nJLECmd rows: ${rows.length}. Matched to ours (file + order): ${matched}. Our custom-list shortcuts: ${oursCount}.\n`);
}

// ---------- summary ----------
log('## Field by field\n');
log('| Group | Field | Same | Same value, written differently | Different |');
log('|---|---|---:|---:|---:|');
for (const [k, t] of tallies) { const [g, f] = k.split('|'); log(`| ${g} | ${f} | ${t.same} | ${t.explained} | ${t.diff} |`); }
log('');
const reasons = new Map<string, { n: number; fields: string[]; example: string }>();
for (const [k, t] of tallies) for (const [why, e] of t.reasons) {
  const x = reasons.get(why) ?? { n: 0, fields: [], example: e.example };
  x.n += e.n; x.fields.push(k.replace('|', ': ')); reasons.set(why, x);
}
if (reasons.size) {
  log('## Same value, written differently\n');
  for (const [why, x] of reasons) log(`- ${why}. ${x.n} values (${x.fields.join('; ')}). Example: ${x.example}`);
  log('');
}
log('## Different\n');
let any = false;
for (const [k, t] of tallies) if (t.diff) { any = true; log(`### ${k.replace('|', ': ')}`); for (const e of t.examples) log(`- ${e}`); log(''); }
if (!any) log('None.\n');

const changed = paths.filter((p) => sha(readFileSync(p)) !== before.get(p));
log(`Files hashed before and after: ${paths.length}. Changed: ${changed.length}.`);
writeFileSync(outPath, lines.join('\n') + '\n');
