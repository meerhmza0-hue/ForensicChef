/**
 * Compare ForensicChef's NTFS readers with MFTECmd CSV output.
 *
 * Runs locally with Node (no network). Evidence files are only read
 * (opened read-only, in slices), and each one is hashed before and after.
 *
 *   node dist/compare-mftecmd.mjs --out <report.md>
 *        [--mft <$MFT> --mft-csv <MFTECmd $MFT csv>]
 *        [--i30 <$I30> --i30-csv <MFTECmd $I30 csv>]
 *        [--boot <$Boot> --boot-csv <MFTECmd $Boot csv>]
 *        [--dump <entry,entry,...>]   (attributes of these records, with --mft)
 *
 * With --i30 and --mft but no --i30-csv, each $I30 entry is checked against $MFT.
 *
 * Rows are matched on entry, sequence, parent entry and file name. For each
 * matched row every shared field is compared after light normalising
 * (True/False vs Yes/No, trailing zeros in times, separators in flag lists).
 * The report lists counts and a few examples per kind of difference.
 */
import { createReadStream, openSync, readSync, closeSync, fstatSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import type { EvidenceFile } from '../src/core/plugin';
import { MftTable } from '../src/plugins/ntfs/mft';
import { parseI30, i30Table } from '../src/plugins/ntfs/i30';
import { parseBootSector } from '../src/plugins/ntfs/boot';
import { parseFileRecord } from '../src/plugins/ntfs/record';
import { attrName } from '../src/plugins/ntfs/structs';

const EXAMPLES = 8;

function opt(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

/** A read-only file reader that never loads more than the slice asked for. */
function nodeFile(path: string): EvidenceFile & { close(): void } {
  const fd = openSync(path, 'r');
  const size = fstatSync(fd).size;
  const readRange = async (offset: number, length: number) => {
    const n = Math.max(0, Math.min(length, size - offset));
    const b = new Uint8Array(n);
    let got = 0;
    while (got < n) {
      const r = readSync(fd, b, got, n - got, offset + got);
      if (r <= 0) break;
      got += r;
    }
    return got === n ? b : b.subarray(0, got);
  };
  return {
    name: basename(path), path, size,
    peek: (n) => readRange(0, n),
    read: () => readRange(0, size),
    readRange,
    close: () => closeSync(fd),
  };
}

async function sha256Of(path: string): Promise<string> {
  const h = createHash('sha256');
  for await (const c of createReadStream(path, { highWaterMark: 16 * 1024 * 1024 })) h.update(c as Buffer);
  return h.digest('hex');
}

/** Streaming RFC 4180 CSV reader: yields rows without holding the file in memory. */
async function* csvRows(path: string): AsyncGenerator<string[]> {
  let row: string[] = [];
  let field = '';
  let inQ = false;
  let quoteSeen = false;
  let first = true;
  for await (const chunk of createReadStream(path, { encoding: 'utf8', highWaterMark: 4 * 1024 * 1024 })) {
    let s = chunk as string;
    if (first) { if (s.charCodeAt(0) === 0xfeff) s = s.slice(1); first = false; }
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (inQ) {
        if (c === '"') { inQ = false; quoteSeen = true; } else field += c;
        continue;
      }
      if (c === '"') { if (quoteSeen) field += '"'; inQ = true; continue; }
      quoteSeen = false;
      if (c === ',') { row.push(field); field = ''; continue; }
      if (c === '\r') continue;
      if (c === '\n') { row.push(field); field = ''; yield row; row = []; continue; }
      field += c;
    }
  }
  if (field || row.length) { row.push(field); yield row; }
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
  write(lines: string[]) {
    if (!this.counts.size) { lines.push('No differences.', ''); return; }
    lines.push('| Difference | Rows |', '|---|---:|');
    for (const [k, n] of [...this.counts].sort((a, b) => b[1] - a[1])) lines.push(`| ${k} | ${n.toLocaleString('en-US')} |`);
    lines.push('');
    for (const [k, ex] of this.examples) {
      lines.push(`**${k}**`, '');
      for (const e of ex) lines.push(`- ${e.replace(/\|/g, '\\|')}`);
      lines.push('');
    }
  }
}

const clip = (s: string) => (s.length > 90 ? s.slice(0, 90) + '…' : s);
const bool = (s: string) => (/^(true|yes)$/i.test(s) ? 'yes' : /^(false|no)$/i.test(s) ? 'no' : s.toLowerCase());
const num = (s: string) => (s === '' ? '0' : s.replace(/^0+(?=\d)/, ''));
const time = (s: string) => s.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '');
const flags = (s: string) => s.replace(/\s*\(index view\)/gi, '').replace(/^none$/i, '').split(/[|,]/).map((x) => x.trim().toLowerCase().replace(/[^a-z0-9]/g, '')).filter(Boolean).sort().join('|');
const hexOnly = (s: string) => s.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
const text = (s: string) => s.replace(/\u0000/g, '').replace(/\s+/g, ' ').trim();
const path = (s: string) => (/^\.\\PathUnknown\\/i.test(s) ? '' : s).replace(/^\.\\?/, '').replace(/\\+$/, '').toLowerCase();
/** "27 4E 04 62" (stored bytes) and "6204-4E27" (number) compare equal. */
const serialNorm = (s: string) => (/\s/.test(s.trim()) ? s.trim().split(/\s+/).reverse().join('') : s).replace(/[^0-9a-fA-F]/g, '').toUpperCase();
const nameType = (s: string) => {
  const t = s.replace(/\s*\(DOS name.*\)$/, '').toLowerCase().replace(/[^a-z]/g, '');
  return t === 'windowsanddos' ? 'doswindows' : t;
};

interface FieldMap { theirs: string[]; ours: string; norm: (s: string) => string }

/** Find a column by any of its known names; -1 if absent. */
function colIndex(header: string[], names: string[]): number {
  const low = header.map((h) => h.trim().toLowerCase());
  for (const n of names) {
    const i = low.indexOf(n.toLowerCase());
    if (i >= 0) return i;
  }
  return -1;
}

const MFT_FIELDS: FieldMap[] = [
  { theirs: ['InUse'], ours: 'inUse', norm: bool },
  { theirs: ['ParentPath'], ours: 'parentPath', norm: path },
  { theirs: ['Extension'], ours: 'ext', norm: (s) => s.toLowerCase() },
  { theirs: ['FileSize'], ours: 'size', norm: num },
  { theirs: ['ReferenceCount'], ours: 'links', norm: num },
  { theirs: ['ReparseTarget'], ours: 'reparse', norm: text },
  { theirs: ['IsDirectory'], ours: 'dir', norm: bool },
  { theirs: ['HasAds'], ours: 'hasAds', norm: bool },
  { theirs: ['IsAds'], ours: 'isAds', norm: bool },
  { theirs: ['SiFlags'], ours: 'siFlags', norm: flags },
  { theirs: ['NameType'], ours: 'nameType', norm: nameType },
  { theirs: ['Created0x10'], ours: 'si0', norm: time },
  { theirs: ['Created0x30'], ours: 'fn0', norm: time },
  { theirs: ['LastModified0x10'], ours: 'si1', norm: time },
  { theirs: ['LastModified0x30'], ours: 'fn1', norm: time },
  { theirs: ['LastRecordChange0x10'], ours: 'si2', norm: time },
  { theirs: ['LastRecordChange0x30'], ours: 'fn2', norm: time },
  { theirs: ['LastAccess0x10'], ours: 'si3', norm: time },
  { theirs: ['LastAccess0x30'], ours: 'fn3', norm: time },
  { theirs: ['UpdateSequenceNumber'], ours: 'usn', norm: num },
  { theirs: ['LogfileSequenceNumber'], ours: 'lsn', norm: num },
  { theirs: ['SecurityId'], ours: 'secId', norm: num },
  { theirs: ['ObjectIdFileDroid'], ours: 'objectId', norm: (s) => hexOnly(s).replace(/^0+$/, '') },
  { theirs: ['LoggedUtilStream'], ours: 'lus', norm: text },
  { theirs: ['ZoneIdContents'], ours: 'zone', norm: text },
];

/** Compare field by field; "blank on one side" is counted apart from "different". */
function compareFields(fields: { name: string; i: number; ours: string; norm: (s: string) => string }[], their: string[], ours: (key: string) => string, id: string, t: Tally) {
  for (const f of fields) {
    if (f.i < 0) continue;
    const a = f.norm(their[f.i] ?? '');
    const b = f.norm(ours(f.ours));
    if (a === b) continue;
    const blankA = a === '' || a === '0';
    const blankB = b === '' || b === '0';
    const kind = blankA && !blankB ? `${f.name}: blank in MFTECmd, set in ForensicChef` : blankB && !blankA ? `${f.name}: set in MFTECmd, blank in ForensicChef` : `${f.name}: different`;
    t.add(kind, `${id}: MFTECmd "${clip(their[f.i] ?? '')}", ForensicChef "${clip(ours(f.ours))}"`);
  }
}

async function compareMft(mftPath: string, csvPath: string, lines: string[]): Promise<MftTable> {
  const t0 = Date.now();
  const f = nodeFile(mftPath);
  const m = await MftTable.open(f);
  f.close();
  const openMs = Date.now() - t0;
  const mem = process.memoryUsage();
  lines.push(`## $MFT`, '', `- File: \`${mftPath}\` (${f.size.toLocaleString('en-US')} bytes)`, `- ForensicChef: ${m.records.toLocaleString('en-US')} records, ${m.inUse.toLocaleString('en-US')} in use, ${m.count.toLocaleString('en-US')} rows, read in ${(openMs / 1000).toFixed(1)} s, heap ${(mem.heapUsed / 1048576).toFixed(0)} MB, RSS ${(mem.rss / 1048576).toFixed(0)} MB`, `- SHA-256 while reading: ${m.sha256}`);

  // Index our rows by entry|seq|parent|name.
  const key = (e: string, s: string, p: string, n: string) => `${e}|${s}|${p}|${n.toLowerCase()}`;
  const index = new Map<string, number | number[]>();
  for (let i = 0; i < m.count; i++) {
    const ads = m.cell(i, 'isAds') === 'Yes';
    const k = key(m.cell(i, 'entry'), m.cell(i, 'seq'), ads ? 'ads' : m.cell(i, 'parentEntry'), m.cell(i, 'name'));
    const had = index.get(k);
    if (had === undefined) index.set(k, i);
    else if (Array.isArray(had)) had.push(i);
    else index.set(k, [had, i]);
  }
  const matched = new Uint8Array(m.count);
  const t = new Tally();
  let header: string[] | undefined;
  let fields: { name: string; i: number; ours: string; norm: (s: string) => string }[] = [];
  let ie = -1, is = -1, ip = -1, iname = -1, iads = -1;
  let theirs = 0, onlyTheirs = 0, adsRepeats = 0;
  for await (const row of csvRows(csvPath)) {
    if (!header) {
      header = row;
      ie = colIndex(header, ['EntryNumber']); is = colIndex(header, ['SequenceNumber']);
      ip = colIndex(header, ['ParentEntryNumber']); iname = colIndex(header, ['FileName']); iads = colIndex(header, ['IsAds']);
      fields = MFT_FIELDS.map((x) => ({ name: x.theirs[0], i: colIndex(header!, x.theirs), ours: x.ours, norm: x.norm }));
      const missing = fields.filter((x) => x.i < 0).map((x) => x.name);
      lines.push(`- MFTECmd columns: ${header.join(', ')}`);
      if (missing.length) lines.push(`- Not compared (column not in this CSV): ${missing.join(', ')}`);
      continue;
    }
    if (row.length < 3) continue;
    theirs++;
    const theirAds = bool(row[iads] ?? '') === 'yes';
    const k = key(row[ie], row[is], theirAds ? 'ads' : row[ip] ?? '', row[iname] ?? '');
    const hit = index.get(k);
    let i = -1;
    if (typeof hit === 'number') { if (!matched[hit]) i = hit; }
    else if (Array.isArray(hit)) i = hit.find((x) => !matched[x]) ?? -1;
    if (i < 0 && theirAds && hit !== undefined) { adsRepeats++; continue; }
    if (i < 0) {
      onlyTheirs++;
      t.add('Row only in MFTECmd', `entry ${row[ie]}-${row[is]} parent ${row[ip]} "${clip(row[iname] ?? '')}"`);
      continue;
    }
    matched[i] = 1;
    compareFields(fields, row, (c) => m.cell(i, c), `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? '')}"`, t);
  }
  let onlyOurs = 0;
  for (let i = 0; i < m.count; i++) {
    if (matched[i]) continue;
    onlyOurs++;
    t.add(`Row only in ForensicChef${m.cell(i, 'note') ? ` (${m.cell(i, 'note').replace(/entry \d+/, 'entry N')})` : ''}`, `entry ${m.cell(i, 'entry')}-${m.cell(i, 'seq')} parent ${m.cell(i, 'parentEntry')} "${clip(m.cell(i, 'name'))}"${m.cell(i, 'note') ? ` (${m.cell(i, 'note')})` : ''}`);
  }
  lines.push(`- MFTECmd rows: ${theirs.toLocaleString('en-US')}; matched ${(theirs - onlyTheirs - adsRepeats).toLocaleString('en-US')}; ADS rows MFTECmd repeats for each extra hard link ${adsRepeats.toLocaleString('en-US')}; only in MFTECmd ${onlyTheirs.toLocaleString('en-US')}; only in ForensicChef ${onlyOurs.toLocaleString('en-US')}`, `- Total time ${((Date.now() - t0) / 1000).toFixed(1)} s`, '');
  t.write(lines);
  return m;
}

async function compareI30(i30Path: string, csvPath: string, lines: string[]) {
  const f = nodeFile(i30Path);
  const bytes = await f.read();
  f.close();
  const res = parseI30(bytes, 4096);
  const tbl = i30Table('i30', '$I30', res);
  lines.push('## $I30', '', `- File: \`${i30Path}\`; ForensicChef: ${res.blocks} blocks, ${res.entries.length} entries (${res.entries.filter((e) => e.fromSlack).length} from slack)`);
  const key = (e: string, s: string, n: string, slack: string) => `${e}|${s}|${n.toLowerCase()}|${bool(slack)}`;
  const index = new Map<string, number[]>();
  for (let i = 0; i < tbl.count; i++) {
    const k = key(tbl.cell(i, 'entry'), tbl.cell(i, 'seq'), tbl.cell(i, 'name'), tbl.cell(i, 'slack'));
    index.set(k, [...(index.get(k) ?? []), i]);
  }
  const matched = new Uint8Array(tbl.count);
  const t = new Tally();
  let header: string[] | undefined;
  let ie = -1, is = -1, iname = -1, islack = -1;
  let fields: { name: string; i: number; ours: string; norm: (s: string) => string }[] = [];
  let theirs = 0;
  for await (const row of csvRows(csvPath)) {
    if (!header) {
      header = row;
      ie = colIndex(header, ['MftEntry', 'SelfMftEntry', 'EntryNumber']);
      is = colIndex(header, ['MftSequence', 'SelfMftSequence', 'SequenceNumber']);
      iname = colIndex(header, ['FileName', 'Name']);
      islack = colIndex(header, ['FromSlack', 'IsSlack']);
      const map: [string[], string, (s: string) => string][] = [
        [['ParentMftEntry', 'ParentEntryNumber'], 'parentEntry', num],
        [['ParentMftSequence', 'ParentSequenceNumber'], 'parentSeq', num],
        [['NameType'], 'nameType', nameType],
        [['Flags'], 'flags', flags],
        [['CreatedOn', 'Created'], 'c', time],
        [['ContentModifiedOn', 'LastModified', 'Modified'], 'm', time],
        [['RecordModifiedOn', 'LastRecordChange', 'RecordChanged'], 'r', time],
        [['LastAccessedOn', 'LastAccess', 'Accessed'], 'a', time],
        [['PhysicalSize', 'AllocatedSize'], 'alloc', num],
        [['LogicalSize', 'RealSize'], 'real', num],
      ];
      fields = map.map(([names, ours, norm]) => ({ name: names[0], i: colIndex(header!, names), ours, norm }));
      lines.push(`- MFTECmd columns: ${header.join(', ')}`);
      continue;
    }
    if (row.length < 3) continue;
    theirs++;
    const k = key(row[ie], row[is], row[iname] ?? '', islack >= 0 ? row[islack] : 'no');
    const i = (index.get(k) ?? []).find((x) => !matched[x]) ?? -1;
    if (i < 0) { t.add('Row only in MFTECmd', `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? '')}" slack ${islack >= 0 ? row[islack] : '?'}`); continue; }
    matched[i] = 1;
    compareFields(fields, row, (c) => tbl.cell(i, c), `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? '')}"`, t);
  }
  for (let i = 0; i < tbl.count; i++) if (!matched[i]) t.add('Row only in ForensicChef', `entry ${tbl.cell(i, 'entry')}-${tbl.cell(i, 'seq')} "${clip(tbl.cell(i, 'name'))}" slack ${tbl.cell(i, 'slack')} at ${tbl.cell(i, 'offset')}`);
  lines.push(`- MFTECmd rows: ${theirs}`, '');
  t.write(lines);
}

async function compareBoot(bootPath: string, csvPath: string, lines: string[]) {
  const f = nodeFile(bootPath);
  const b = parseBootSector(await f.readRange(0, 512));
  f.close();
  lines.push('## $Boot', '');
  let header: string[] | undefined;
  let row: string[] | undefined;
  for await (const r of csvRows(csvPath)) { if (!header) header = r; else if (r.length > 2) { row = r; break; } }
  if (!header || !row) { lines.push('MFTECmd CSV has no data row.', ''); return; }
  const theirs = (names: string[]) => { const i = colIndex(header!, names); return i < 0 ? undefined : row![i]; };
  const checks: [string, string[], string, (s: string) => string][] = [
    ['Bytes per sector', ['BytesPerSector'], String(b.bytesPerSector ?? ''), num],
    ['Cluster size', ['ClusterSize'], String(b.clusterSize ?? ''), num],
    ['Total sectors', ['TotalSectors'], String(b.totalSectors ?? ''), num],
    ['$MFT cluster', ['MftClusterBlockNumber'], String(b.mftCluster ?? ''), num],
    ['File record size', ['MftEntrySize'], String(b.mftRecordSize ?? ''), num],
    ['Index record size', ['IndexEntrySize'], String(b.indexRecordSize ?? ''), num],
    ['Volume serial (MFTECmd shows the stored bytes, ForensicChef the number)', ['VolumeSerialNumber'], b.serial ?? '', serialNorm],
    ['Volume serial, 32-bit', ['VolumeSerialNumber32'], b.serial32 ?? '', serialNorm],
  ];
  lines.push('| Field | MFTECmd | ForensicChef | Same |', '|---|---|---|---|');
  for (const [label, names, ours, norm] of checks) {
    const t = theirs(names);
    lines.push(`| ${label} | ${t ?? '(no column)'} | ${ours} | ${t === undefined ? '' : norm(t) === norm(ours) ? 'yes' : '**NO**'} |`);
  }
  lines.push('', `MFTECmd columns: ${header.join(', ')}`, '', 'All ForensicChef boot fields:', '');
  for (const x of b.fields) lines.push(`- 0x${x.offset.toString(16).toUpperCase()} ${x.name}: ${x.value} (${x.raw})`);
  lines.push('');
}

/** $I30 has no MFTECmd baseline when MFTECmd fails on it: check each entry against the $MFT instead. */
async function i30VsMft(i30Path: string, m: MftTable, lines: string[]) {
  const f = nodeFile(i30Path);
  const bytes = await f.read();
  f.close();
  const res = parseI30(bytes, 4096);
  lines.push('## $I30 checked against $MFT', '', `- File: \`${i30Path}\`; ${res.blocks} INDX blocks (${res.badFixups} failed the update sequence check), ${res.entries.length} entries, ${res.entries.filter((e) => e.fromSlack).length} from slack`, '- Each entry is looked up in $MFT by entry number and name. Times in an index entry are a copy Windows updates less often, so they are listed, not judged.', '');
  lines.push('| Offset | Slack | Entry-seq | Name | In $MFT | $MFT seq / in use | Parent (index → $MFT) | Index created | $MFT FN created |', '|---|---|---|---|---|---|---|---|---|');
  for (const e of res.entries) {
    const rows = e.file.entry < m.records ? m.rowsOf(e.file.entry) : [];
    const lc = e.fn.name.toLowerCase();
    const hit = rows.find((i) => m.cell(i, 'name').toLowerCase() === lc || m.cell(i, 'nameType').toLowerCase().endsWith(`(dos name ${lc})`));
    const seq = e.file.entry < m.records ? m.cell(rows[0] ?? -1, 'seq') : '';
    lines.push(`| 0x${e.offset.toString(16).toUpperCase()} | ${e.fromSlack ? 'yes' : 'no'} | ${e.file.entry}-${e.file.seq} | ${e.fn.name.replace(/\|/g, '\\|')} | ${hit !== undefined ? 'name found' : 'name not found'} | ${hit !== undefined ? `${m.cell(hit, 'seq')} / ${m.cell(hit, 'inUse')}` : seq} | ${e.fn.parent.entry}-${e.fn.parent.seq} → ${hit !== undefined ? `${m.cell(hit, 'parentEntry')}-${m.cell(hit, 'parentSeq')}` : ''} | ${i30Table('x', 'x', { blocks: 0, badFixups: 0, entries: [e] }).cell(0, 'c')} | ${hit !== undefined ? m.cell(hit, 'fn0') : ''} |`);
  }
  lines.push('');
}

/** Attributes of chosen records and of their extension records, for looking into differences. */
async function dumpEntries(mftPath: string, m: MftTable, entries: number[], lines: string[]) {
  const f = nodeFile(mftPath);
  const rs = m.recordSize;
  lines.push('## Record dump', '');
  for (const e of entries) {
    const recs = [e, ...[...m.baseOf].filter(([, b]) => b === e).map(([x]) => x)];
    for (const r of recs) {
      const raw = await f.readRange(r * rs, rs);
      const rec = parseFileRecord(raw);
      if (!rec) { lines.push(`- entry ${r}: not a FILE record`); continue; }
      lines.push(`- entry ${r}${r !== e ? ` (extension of ${e})` : ''}: seq ${rec.seq}, flags ${rec.flags}, links ${rec.links}, base ${rec.base.entry}-${rec.base.seq}, fixups ${rec.fixupOk ? 'ok' : 'FAILED'}`);
      for (const a of rec.attrs) lines.push(`  - ${attrName(a.type)}${a.name ? ` "${a.name}"` : ''} ${a.nonResident ? `non-resident VCN ${a.startVcn}-${a.lastVcn} real ${a.realSize} alloc ${a.allocatedSize}` : `resident ${a.valueLength} bytes`}`);
      lines.push(`  - ForensicChef rows: ${m.rowsOf(e).map((i) => `"${m.cell(i, 'name')}" size ${m.cell(i, 'size')} links ${m.cell(i, 'links')}`).join('; ')}`);
    }
  }
  f.close();
  lines.push('');
}

async function main() {
  const out = opt('out');
  if (!out) { console.error('Missing --out <report.md>'); process.exit(2); }
  const lines: string[] = ['# ForensicChef NTFS readers vs MFTECmd', '', `Run ${new Date().toISOString()} (UTC). Evidence opened read-only; hashes below are taken before and after.`, ''];
  const evidence = ['mft', 'i30', 'boot'].map((k) => opt(k)).filter((x): x is string => !!x);
  const before = new Map<string, string>();
  for (const p of evidence) before.set(p, await sha256Of(p));
  if (opt('boot') && opt('boot-csv')) await compareBoot(opt('boot')!, opt('boot-csv')!, lines);
  if (opt('i30') && opt('i30-csv')) await compareI30(opt('i30')!, opt('i30-csv')!, lines);
  if (opt('mft') && opt('mft-csv')) {
    const m = await compareMft(opt('mft')!, opt('mft-csv')!, lines);
    if (opt('i30') && !opt('i30-csv')) await i30VsMft(opt('i30')!, m, lines);
    if (opt('dump')) await dumpEntries(opt('mft')!, m, opt('dump')!.split(',').map(Number), lines);
  }
  lines.push('## Evidence hashes', '', '| File | SHA-256 before | After |', '|---|---|---|');
  for (const p of evidence) {
    const after = await sha256Of(p);
    lines.push(`| \`${p}\` | ${before.get(p)} | ${after === before.get(p) ? 'same' : `**CHANGED** ${after}`} |`);
  }
  writeFileSync(out, lines.join('\n') + '\n');
  console.log(`Report written to ${out}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
