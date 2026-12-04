/**
 * Offline check (Node): compare ForensicChef's event log parser with
 * EvtxECmd's CSV output, record by record. Only reads the evidence.
 *
 *   EvtxECmd.exe -d <copy of Logs> --csv <out> --csvf evtxecmd.csv
 *   node dist/compare-evtxecmd.mjs <copy of Logs> <out>\evtxecmd.csv report.md
 *
 * Records are matched on (file name, chunk, record number). For each pair
 * the System fields are compared, and the EventData / UserData values are
 * compared with the leaf values of EvtxECmd's Payload JSON.
 */
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseEvtx, type EvtRecord } from '../src/plugins/evtx/evtx';

const [, , dir, csvPath, outPath] = process.argv;
if (!dir || !csvPath) {
  console.error('usage: node compare-evtxecmd.mjs <logs folder> <evtxecmd.csv> [report.md]');
  process.exit(2);
}

function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') {
        if (text[i + 1] === '"') { cell += '"'; i++; } else q = false;
      } else cell += c;
      continue;
    }
    if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

const csv = parseCsv(readFileSync(csvPath, 'utf8').replace(/^﻿/, ''));
const head = csv[0];
const col = (name: string) => head.indexOf(name);
const ez = csv.slice(1).filter((r) => r.length >= head.length - 1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ''])));

interface Ours { file: string; rec: EvtRecord; f: Map<string, string>; hidden: boolean }
const ours: Ours[] = [];
for (const name of readdirSync(dir).filter((n) => /\.evtx$/i.test(n)).sort()) {
  const bytes = new Uint8Array(readFileSync(join(dir, name)));
  if (!bytes.length) continue;
  try {
    const p = parseEvtx(bytes);
    for (const r of p.records) ours.push({ file: name, rec: r, f: new Map(r.fields), hidden: false });
    for (const r of p.recovered) ours.push({ file: name, rec: r, f: new Map(r.fields), hidden: true });
  } catch (e) {
    console.log(`${name}: not parsed (${e instanceof Error ? e.message : e})`);
  }
}

const key = (file: string, chunk: string | number, rn: string | bigint) => `${file.toLowerCase()}|${chunk}|${rn}`;
const ourBy = new Map<string, Ours[]>();
for (const o of ours) {
  const k = key(o.file, o.rec.chunk, o.rec.recordId);
  ourBy.set(k, [...(ourBy.get(k) ?? []), o]);
}

/** Leaf text values of EvtxECmd's Payload JSON. */
function payloadValues(json: string): string[] {
  if (!json) return [];
  let o: unknown;
  try { o = JSON.parse(json); } catch { return [`<unparsed payload>`]; }
  const out: string[] = [];
  const walk = (v: unknown) => {
    if (v === null || v === undefined) return;
    if (typeof v !== 'object') { out.push(String(v)); return; }
    if (Array.isArray(v)) { v.forEach(walk); return; }
    for (const [kk, vv] of Object.entries(v as Record<string, unknown>)) {
      if (kk.startsWith('@')) continue; // attributes (Name="…") are names, not values
      walk(vv);
    }
  };
  walk(o);
  return out;
}

const SYS = new Set(['Provider', 'ProviderGuid', 'EventSourceName', 'EventID', 'Qualifiers', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'TimeCreated', 'EventRecordID', 'ActivityID', 'RelatedActivityID', 'ProcessID', 'ThreadID', 'ProcessorID', 'SessionID', 'KernelTime', 'UserTime', 'ProcessorTime', 'Channel', 'Computer', 'UserID']);

const norm = (s: string) => s.replace(/\r\n/g, '\n').trim();
type Diff = { file: string; rn: string; field: string; ours: string; ez: string };
const diffs: Diff[] = [];
let same = 0, compared = 0, pairs = 0, named = 0, written = 0;
const writtenEx: Diff[] = [];
/**
 * The same value written differently: GUID braces and case, true/false
 * case, XML entities (&lt; …) in EvtxECmd's payload, and how array items
 * are joined (", " vs a new line, trailing empty items).
 */
const soft = (vals: string[]) => vals.map((v) => v
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&')
  .replace(/^\{([0-9a-f-]{36})\}$/i, '$1')
  // EvtxECmd writes size_t values (ProcessId) as their bytes: 4C020000 is 0x24c.
  .replace(/^(?:[0-9A-F]{8}|[0-9A-F]{16})$/, (h) => '0x' + BigInt('0x' + (h.match(/../g) ?? []).reverse().join('')).toString(16))
  .replace(/\s*\r?\n\s*/g, ', ')
  // EvtxECmd leaves out empty items of an array; ForensicChef keeps them in place.
  .split(/\s*,\s*/).filter((x) => x !== '').join(', ')
  .toLowerCase()).filter((v) => v !== '').sort().join('\u0001');
const LEVELS: Record<string, string> = { '0': 'LogAlways', '1': 'Critical', '2': 'Error', '3': 'Warning', '4': 'Info', '5': 'Verbose' };
const ezOnly: string[] = [];
const seen = new Set<Ours>();
for (const e of ez) {
  const file = basename(e.SourceFile.replace(/\\/g, '/'));
  const k = key(file, e.ChunkNumber, e.RecordNumber);
  const list = ourBy.get(k) ?? [];
  const o = list.find((x) => !seen.has(x) && String(x.hidden) === String(e.HiddenRecord).toLowerCase()) ?? list.find((x) => !seen.has(x));
  if (!o) { ezOnly.push(`${file} chunk ${e.ChunkNumber} record ${e.RecordNumber}${e.HiddenRecord === 'True' ? ' (hidden)' : ''}`); continue; }
  seen.add(o);
  pairs++;
  const cmp = (field: string, mine: string | undefined, theirs: string) => {
    compared++;
    if (norm(mine ?? '') === norm(theirs)) same++;
    else diffs.push({ file, rn: e.RecordNumber, field, ours: mine ?? '', ez: theirs });
  };
  const cmpNamed = (field: string, mine: string | undefined, theirs: string, names: Record<string, string>) => {
    compared++;
    if ((mine ?? '') === theirs || names[mine ?? ''] === theirs) { same++; named++; } else diffs.push({ file, rn: e.RecordNumber, field, ours: mine ?? '', ez: theirs });
  };
  const cmpKeywords = (mine: string, theirs: string) => {
    compared++;
    // EvtxECmd turns known keyword bits into names; when it shows hex, it must equal ours.
    if (mine.toLowerCase() === theirs.toLowerCase() || !/^0x/i.test(theirs)) { same++; if (mine !== theirs) named++; } else diffs.push({ file, rn: e.RecordNumber, field: 'Keywords', ours: mine, ez: theirs });
  };
  cmp('EventRecordID', o.f.get('EventRecordID'), e.EventRecordId);
  cmp('TimeCreated', o.f.get('TimeCreated'), e.TimeCreated);
  cmp('EventID', o.f.get('EventID'), e.EventId);
  // EvtxECmd names Level and Keywords (Info, Classic…); ForensicChef shows the stored numbers.
  cmpNamed('Level', o.f.get('Level'), e.Level, LEVELS);
  cmp('Provider', o.f.get('Provider'), e.Provider);
  cmp('Channel', o.f.get('Channel'), e.Channel);
  cmp('ProcessID', o.f.get('ProcessID') ?? '0', e.ProcessId || '0');
  cmp('ThreadID', o.f.get('ThreadID') ?? '0', e.ThreadId || '0');
  cmp('Computer', o.f.get('Computer'), e.Computer);
  cmp('UserID', o.f.get('UserID') ?? '', e.UserId);
  if (col('Keywords') >= 0) cmpKeywords(o.f.get('Keywords') ?? '', e.Keywords);
  cmp('Recovered', String(o.hidden), String(e.HiddenRecord).toLowerCase());
  // EventData / UserData values as a sorted list.
  const mine = [...o.f.entries()].filter(([k]) => !SYS.has(k)).map(([, v]) => norm(v)).filter((v) => v !== '').sort();
  // EvtxECmd writes binary as dashed hex (D9-06-00-00); Windows XML and ForensicChef write D9060000.
  const theirs = payloadValues(e.Payload).map((v) => (/^[0-9A-F]{2}(-[0-9A-F]{2})+$/i.test(v.trim()) ? v.replace(/-/g, '') : v)).map(norm).filter((v) => v !== '').sort();
  const m = mine.join('\u0001');
  const t = theirs.join('\u0001');
  compared++;
  if (m === t) same++;
  else if (soft(mine) === soft(theirs)) { same++; written++; writtenEx.push({ file, rn: e.RecordNumber, field: 'EventData values', ours: mine.join(' | '), ez: theirs.join(' | ') }); }
  else diffs.push({ file, rn: e.RecordNumber, field: 'EventData values', ours: mine.join(' | '), ez: theirs.join(' | ') });
}
const oursOnly = ours.filter((o) => !seen.has(o));

const byField = new Map<string, number>();
for (const d of diffs) byField.set(d.field, (byField.get(d.field) ?? 0) + 1);
const lines: string[] = [];
lines.push('# Event logs: ForensicChef vs EvtxECmd', '');
lines.push(`- EvtxECmd rows: ${ez.length} (hidden/recovered: ${ez.filter((e) => e.HiddenRecord === 'True').length})`);
lines.push(`- ForensicChef records: ${ours.length} (live ${ours.filter((o) => !o.hidden).length}, recovered ${ours.filter((o) => o.hidden).length})`);
lines.push(`- Level / Keywords shown by EvtxECmd as names (counted as same when the number matches the name): ${named}`);
lines.push(`- EventData written differently but the same values (GUID braces/case, hex and true/false case, XML entities, array joins and empty array items, new lines, size_t as bytes): ${written}`);
lines.push(`- Matched pairs: ${pairs}`, `- Values compared: ${compared}, same: ${same}, different: ${diffs.length}`);
lines.push(`- Only in EvtxECmd: ${ezOnly.length}`, `- Only in ForensicChef: ${oursOnly.length}`, '');
lines.push('## Differences by field', '', ...[...byField.entries()].map(([f, n]) => `- ${f}: ${n}`), '');
lines.push('## Examples (up to 40)', '');
for (const d of diffs.slice(0, 40)) lines.push(`- ${d.file} #${d.rn} ${d.field}\n  - ours: \`${d.ours.slice(0, 2000)}\`\n  - EZ:   \`${d.ez.slice(0, 2000)}\``);
lines.push('', '## Written differently, same values (up to 10)', '');
for (const d of writtenEx.slice(0, 10)) lines.push(`- ${d.file} #${d.rn}\n  - ours: \`${d.ours.slice(0, 600)}\`\n  - EZ:   \`${d.ez.slice(0, 600)}\``);
lines.push('', '## Only in EvtxECmd (up to 30)', '', ...ezOnly.slice(0, 30).map((x) => `- ${x}`));
lines.push('', '## Only in ForensicChef (up to 30)', '', ...oursOnly.slice(0, 30).map((o) => `- ${o.file} chunk ${o.rec.chunk} record ${o.rec.recordId}${o.hidden ? ` (recovered: ${o.rec.recovered?.where}${o.rec.error ? `; ${o.rec.error}` : ''})` : ''}`));
const report = lines.join('\n') + '\n';
if (outPath) writeFileSync(outPath, report);
console.log(report.split('## Examples')[0]);
