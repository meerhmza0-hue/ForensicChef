import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseEvtx } from '../src/plugins/evtx/evtx';
import { toXml } from '../src/plugins/evtx/binxml';
import { crc32 } from '../src/plugins/prefetch/xpress';
import { parseQuery, run, QueryError, bucket, type Source } from '../src/plugins/evtx/query';

// ---------------------------------------------------------------- a tiny EVTX writer (tests only)

class Buf {
  b: number[] = [];
  /** Chunk offset of the next byte. */
  constructor(public base: number) {}
  get pos() { return this.base + this.b.length; }
  u8(...v: number[]) { this.b.push(...v); return this; }
  u16(v: number) { this.b.push(v & 0xff, (v >> 8) & 0xff); return this; }
  u32(v: number) { for (let i = 0; i < 4; i++) this.b.push((v >>> (8 * i)) & 0xff); return this; }
  u64(v: bigint) { for (let i = 0n; i < 8n; i++) this.b.push(Number((v >> (8n * i)) & 0xffn)); return this; }
  utf16(s: string) { for (const ch of s) this.u16(ch.charCodeAt(0)); return this; }
  /** Inline name string. */
  name(s: string) { this.u32(0).u16(0).u16(s.length).utf16(s).u16(0); return this; }
  open(name: string, attrs: [string, (b: Buf) => void][] = []) {
    this.u8(attrs.length ? 0x41 : 0x01).u16(0xffff).u32(0);
    this.u32(this.pos + 4).name(name);
    if (attrs.length) {
      this.u32(0);
      for (const [a, val] of attrs) { this.u8(0x06); this.u32(this.pos + 4).name(a); val(this); }
    }
    return this;
  }
  sub(id: number, vt: number, optional = false) { return this.u8(optional ? 0x0e : 0x0d).u16(id).u8(vt); }
  text(s: string) { return this.u8(0x05, 0x01).u16(s.length).utf16(s); }
}

const FT = 130868000000000000n; // 2015-09-12 ...

function sid(): number[] {
  // S-1-5-18
  return [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
}

/** One record: an inline template (or a reference to `tplOff`) plus values. */
function record(chunkPos: number, id: bigint, eventId: number, user: string, names: string[] | null, tplOff?: number): { bytes: number[]; tplOff: number } {
  const b = new Buf(chunkPos + 24);
  b.u8(0x0f, 1, 1, 0);
  b.u8(0x0c, 1).u32(1);
  let defOff: number;
  if (tplOff === undefined) {
    defOff = b.pos + 4;
    b.u32(defOff);
    const t = new Buf(defOff + 24);
    t.u8(0x0f, 1, 1, 0);
    t.open('Event').u8(0x02);
    t.open('System').u8(0x02);
    t.open('Provider', [['Name', (x) => x.text('Test-Provider')]]).u8(0x03);
    t.open('EventID').u8(0x02).sub(0, 0x06).u8(0x04);
    t.open('TimeCreated', [['SystemTime', (x) => x.sub(1, 0x11)]]).u8(0x03);
    t.open('Channel').u8(0x02).text('Security').u8(0x04);
    t.open('Security', [['UserID', (x) => x.sub(4, 0x13, true)]]).u8(0x03);
    t.u8(0x04);
    t.open('EventData').u8(0x02);
    t.open('Data', [['Name', (x) => x.text('TargetUserName')]]).u8(0x02).sub(2, 0x01).u8(0x04);
    t.open('Data', [['Name', (x) => x.text('Status')]]).u8(0x02).sub(3, 0x14).u8(0x04);
    t.open('Data').u8(0x02).sub(5, 0x81).u8(0x04);
    t.u8(0x04);
    t.u8(0x04);
    t.u8(0x00);
    b.u32(0).u32(0).u32(0).u32(0).u32(0).u32(t.b.length).u8(...t.b);
  } else {
    defOff = tplOff;
    b.u32(defOff);
  }
  const vals: [number, number[]][] = [
    [0x06, [eventId & 0xff, eventId >> 8]],
    [0x11, [...new Buf(0).u64(FT + id).b]],
    [0x01, [...new Buf(0).utf16(user).b]],
    [0x14, [0x6d, 0x00, 0x00, 0xc0]],
    [0x13, sid()],
    [0x81, names ? [...new Buf(0).utf16(names.join('\u0000') + '\u0000').b] : []],
  ];
  b.u32(vals.length);
  for (const [vt, d] of vals) b.u16(d.length).u8(vt, 0);
  for (const [, d] of vals) b.u8(...d);
  b.u8(0x00);
  const size = 24 + b.b.length + 4;
  const pad = (8 - (size % 8)) % 8;
  const total = size + pad;
  const out = new Buf(0).u32(0x2a2a).u32(total).u64(id).u64(FT + id).b;
  out.push(...b.b, ...new Array(pad).fill(0));
  out.push(...new Buf(0).u32(total).b);
  return { bytes: out, tplOff: defOff };
}

function buildEvtx(opts: { slackCopy?: boolean } = {}): Uint8Array {
  const file = new Uint8Array(4096 + 65536);
  const c = new Uint8Array(65536);
  const enc = (s: string) => [...s].map((ch) => ch.charCodeAt(0));
  c.set(enc('ElfChnk\u0000'), 0);
  let p = 512;
  const r1 = record(p, 1n, 4624, 'alice', ['a', 'b']);
  c.set(r1.bytes, p); p += r1.bytes.length;
  const r2 = record(p, 2n, 4625, 'bob', null, r1.tplOff);
  c.set(r2.bytes, p); p += r2.bytes.length;
  const free = p;
  if (opts.slackCopy) {
    // An older record left in the unused end of the chunk.
    const r3 = record(p + 64, 7n, 1102, 'mallory', null, r1.tplOff);
    c.set(r3.bytes, p + 64);
  }
  const dv = new DataView(c.buffer);
  dv.setBigUint64(8, 1n, true); dv.setBigUint64(16, 2n, true); dv.setBigUint64(24, 1n, true); dv.setBigUint64(32, 2n, true);
  dv.setUint32(40, 128, true); dv.setUint32(48, free, true);
  dv.setUint32(52, crc32([c.subarray(512, free)]), true);
  dv.setUint32(124, crc32([c.subarray(0, 120), c.subarray(128, 512)]), true);
  file.set(enc('ElfFile\u0000'), 0);
  const fv = new DataView(file.buffer);
  fv.setBigUint64(24, 3n, true); fv.setUint32(32, 128, true); fv.setUint16(36, 1, true); fv.setUint16(38, 3, true); fv.setUint16(40, 4096, true); fv.setUint16(42, 1, true);
  fv.setUint32(124, crc32([file.subarray(0, 120)]), true);
  file.set(c, 4096);
  return file;
}

// ---------------------------------------------------------------- parser

test('parses records, templates, substitutions and value types', () => {
  const raw = buildEvtx();
  const copy = raw.slice();
  const p = parseEvtx(raw);
  assert.deepEqual(raw, copy, 'input must not change');
  assert.equal(p.header.major, 3);
  assert.equal(p.header.crcCalc, p.header.crcStored);
  assert.equal(p.chunks[0].headerCrcOk, true);
  assert.equal(p.chunks[0].dataCrcOk, true);
  assert.equal(p.records.length, 2);
  assert.equal(p.recovered.length, 0);
  const f = new Map(p.records[0].fields);
  assert.equal(f.get('Provider'), 'Test-Provider');
  assert.equal(f.get('EventID'), '4624');
  assert.equal(f.get('Channel'), 'Security');
  assert.equal(f.get('TimeCreated'), '2015-09-15 14:13:20.0000001');
  assert.equal(f.get('UserID'), 'S-1-5-18');
  assert.equal(f.get('TargetUserName'), 'alice');
  assert.equal(f.get('Status'), '0xc000006d');
  // A string array stays one value, items joined with ", " (as EvtxECmd shows it).
  assert.equal(f.get('Data[1]'), 'a, b');
  // Second record reuses the template by offset.
  const g = new Map(p.records[1].fields);
  assert.equal(g.get('EventID'), '4625');
  assert.equal(g.get('TargetUserName'), 'bob');
  assert.equal(g.get('Data[1]'), '');
  const xml = toXml(p.records[0].tree());
  assert.match(xml, /<Data Name="TargetUserName">alice<\/Data>/);
  assert.match(xml, /<TimeCreated SystemTime="2015-09-15 14:13:20.0000001" \/>/);
});

test('recovers a record from the unused end of a chunk', () => {
  const p = parseEvtx(buildEvtx({ slackCopy: true }));
  assert.equal(p.records.length, 2);
  assert.equal(p.recovered.length, 1);
  const r = p.recovered[0];
  assert.equal(r.recordId, 7n);
  assert.equal(r.recovered?.where, 'Unused space of chunk 0');
  assert.equal(new Map(r.fields).get('EventID'), '1102');
});

test('rejects a file without the signature', () => {
  assert.throws(() => parseEvtx(new Uint8Array(5000)), /Not an EVTX file/);
});

// ---------------------------------------------------------------- query language

type Item = Record<string, string>;
const SRC: Source<Item> = {
  get: (it, lc) => Object.entries(it).find(([k]) => k.toLowerCase() === lc)?.[1],
  all: (it) => Object.entries(it),
  timeField: 'timecreated',
};
const ITEMS: Item[] = [
  { EventID: '4624', Channel: 'Security', TargetUserName: 'alice', LogonType: '10', IpAddress: '10.0.0.5', TimeCreated: '2015-09-12 05:10:00.0000000' },
  { EventID: '4624', Channel: 'Security', TargetUserName: 'Alice', LogonType: '2', IpAddress: '-', TimeCreated: '2015-09-12 05:40:00.0000000' },
  { EventID: '4625', Channel: 'Security', TargetUserName: 'bob', LogonType: '10', IpAddress: '10.0.0.9', TimeCreated: '2015-09-12 06:05:00.0000000' },
  { EventID: '7045', Channel: 'System', ServiceName: 'evil', ImagePath: 'C:\\Windows\\Temp\\x.exe', TimeCreated: '2015-09-13 01:00:00.0000000' },
];
const q = (s: string) => run(s, ITEMS, SRC);

test('search part: fields, wildcards, IN, NOT, OR, compare, bare words', () => {
  assert.equal(q('EventID=4624').rows.length, 2);
  assert.equal(q('channel=security targetusername=ALICE').rows.length, 2);
  assert.equal(q('EventID IN (4624, 4625) LogonType=10').rows.length, 2);
  assert.equal(q('NOT channel=Security').rows.length, 1);
  assert.equal(q('EventID=4625 OR ServiceName=ev*').rows.length, 2);
  assert.equal(q('EventID>=4625').rows.length, 2);
  assert.equal(q('ImagePath="*\\Temp\\*"').rows.length, 1);
  assert.equal(q('temp').rows.length, 1);
  assert.equal(q('ServiceName!=evil').rows.length, 3);
  assert.equal(q('TimeCreated>="2015-09-12 06:00" TimeCreated<"2015-09-13"').rows.length, 1);
  assert.equal(q("ImagePath='C:\\Windows\\Temp\\x.exe'").rows.length, 1);
  assert.equal(q('ImagePath="C:\\Windows\\Temp\\x.exe"').rows.length, 1);
  assert.equal(q("O'Brien").rows.length, 0);
  assert.equal(q('*').rows.length, 4);
  assert.equal(q('').rows.length, 4);
});

test('pipe steps: stats, sort, head, dedup, top, table, rex, timeline', () => {
  const s = q('channel=Security | stats count, dc(IpAddress) as ips by EventID | sort -count');
  assert.deepEqual(s.columns, ['EventID', 'count', 'ips']);
  assert.equal(s.rows[0].vals!.get('eventid'), '4624');
  assert.equal(s.rows[0].vals!.get('count'), '2');
  assert.equal(s.rows[0].vals!.get('ips'), '2');
  assert.equal(q('* | sort -TimeCreated | head 1').rows[0].item!.EventID, '7045');
  assert.equal(q('channel=Security | dedup TargetUserName').rows.length, 3); // alice and Alice differ: dedup compares as stored
  const t = q('* | top 1 Channel');
  assert.equal(t.rows[0].vals!.get('channel'), 'Security');
  assert.equal(t.rows[0].vals!.get('count'), '3');
  assert.deepEqual(q('* | table EventID, Channel').columns, ['EventID', 'Channel']);
  const r = q('EventID=7045 | rex field=ImagePath "\\\\(?<exe>[^\\\\]+)$" | table ImagePath, exe');
  assert.equal(r.rows[0].vals!.get('exe'), 'x.exe');
  const tl = q('* | timeline span=1h');
  assert.deepEqual(tl.rows.map((x) => [x.vals!.get('time'), x.vals!.get('count')]), [['2015-09-12 05:00', '2'], ['2015-09-12 06:00', '1'], ['2015-09-13 01:00', '1']]);
  assert.equal(q('channel=Security | where LogonType=10 AND IpAddress!="-"').rows.length, 2);
});

test('query errors carry a position', () => {
  assert.throws(() => parseQuery('EventID IN (4624'), QueryError);
  assert.throws(() => parseQuery('* | frobnicate'), /Unknown step/);
  assert.throws(() => parseQuery('* | stats bogus(x)'), /Unknown stats function/);
  assert.throws(() => parseQuery('"open'), /quote/);
  try { parseQuery('EventID=4624 | sort'); } catch (e) { assert.fail(String(e)); }
});

test('bucket reads date text without any time zone', () => {
  assert.equal(bucket('2015-09-12 05:46:40.1234567', 60), '2015-09-12 05:00');
  assert.equal(bucket('2015-09-12 05:46:40', 15), '2015-09-12 05:45');
  assert.equal(bucket('not a date', 60), undefined);
});
