import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLnk, uuidV1 } from '../src/plugins/lnk/lnk';
import { parseCfb } from '../src/plugins/lnk/cfb';
import { parseAutomatic, parseCustom, parseDestList } from '../src/plugins/lnk/jumplist';
import { fatDateTime, parseIdList } from '../src/plugins/lnk/shellitems';
import { parsePropStore } from '../src/plugins/lnk/propstore';
import { fileKind, lnkPlugin, type LnkArtifact } from '../src/plugins/lnk';
import { fromBytes, context } from '../src/core/loader';

// ---------- byte builders ----------

class W {
  b: number[] = [];
  u8(v: number) { this.b.push(v & 0xff); return this; }
  u16(v: number) { this.b.push(v & 0xff, (v >> 8) & 0xff); return this; }
  u32(v: number) { for (let i = 0; i < 4; i++) this.b.push((v >>> (8 * i)) & 0xff); return this; }
  u64(v: bigint) { for (let i = 0n; i < 8n; i++) this.b.push(Number((v >> (8n * i)) & 0xffn)); return this; }
  bytes(a: ArrayLike<number>) { for (let i = 0; i < a.length; i++) this.b.push(a[i]); return this; }
  ascii(s: string, z = true) { for (const c of s) this.b.push(c.charCodeAt(0)); if (z) this.b.push(0); return this; }
  utf16(s: string, z = true) { for (const c of s) this.u16(c.charCodeAt(0)); if (z) this.u16(0); return this; }
  guid(g: string) {
    const h = g.replace(/[{}-]/g, '');
    const p = (s: string) => s.match(/../g)!.map((x) => parseInt(x, 16));
    this.bytes(p(h.slice(0, 8)).reverse()).bytes(p(h.slice(8, 12)).reverse()).bytes(p(h.slice(12, 16)).reverse()).bytes(p(h.slice(16)));
    return this;
  }
  pad(n: number) { while (this.b.length < n) this.b.push(0); return this; }
  get len() { return this.b.length; }
  out() { return new Uint8Array(this.b); }
}

const FT_C = 0x01dd5d4b8a7e3c00n;
const FT_A = 0x01dd5d4b8b000000n;
const FT_M = 0x01dd5d4b8c000000n;
// A version 1 UUID: time 2024-08-01 and node 02:11:22:33:44:55.
const DROID = '{4dd0c060-4fd5-11ef-a24a-021122334455}';

function fileEntryItem(name: string, mftEntry: number, seq: number): Uint8Array {
  // Type 0x32 (file), size, FAT modified, attributes, short name, then a version 9 0xBEEF0004 block.
  const head = new W().u16(0).u8(0x32).u8(0).u32(1234).u16(0x5961).u16(0x6b2d).u16(0x20).ascii('SHORT~1.TXT');
  if (head.len % 2) head.u8(0);
  const ext = new W().u16(0).u16(9).u32(0xbeef0004).u16(0x5961).u16(0x6b2d).u16(0x5961).u16(0x6b2e).u16(0x2e)
    .u16(0).u32(mftEntry).u16(0).u16(seq).u64(0n).u16(0).u32(0).u32(0).utf16(name).u16(0);
  const e = ext.out();
  e[0] = e.length & 0xff; e[1] = e.length >> 8;
  const all = new W().bytes(head.out()).bytes(e).u16(head.len).out();
  all[0] = all.length & 0xff; all[1] = all.length >> 8;
  return all;
}

function idList(): Uint8Array {
  const root = new W().u16(20).u8(0x1f).u8(0x50).guid('{20D04FE0-3AEA-1069-A2D8-08002B30309D}').out();
  const vol = new W().u16(25).u8(0x2f).ascii('C:\\').pad(25).out();
  const file = fileEntryItem('notes.txt', 0x1234, 7);
  return new W().bytes(root).bytes(vol).bytes(file).u16(0).out();
}

export function makeLnk(opts: { args?: string; tracker?: boolean } = {}): Uint8Array {
  const flags = 0x1 | 0x2 | 0x10 | 0x80 | (opts.args ? 0x20 : 0);
  const w = new W().u32(0x4c).guid('{00021401-0000-0000-C000-000000000046}').u32(flags).u32(0x20)
    .u64(FT_C).u64(FT_A).u64(FT_M).u32(1234).u32(0).u32(1).u16(0).pad(0x4c);
  const ids = idList();
  w.u16(ids.length).bytes(ids);
  // LinkInfo with VolumeID and local base path.
  const vol = new W().u32(0).u32(3).u32(0x1a2b3c4d).u32(0x10).ascii('OS').out();
  vol[0] = vol.length;
  const lbp = new W().ascii('C:\\notes.txt').out();
  const liHead = 0x1c;
  const li = new W().u32(0).u32(liHead).u32(1).u32(liHead).u32(liHead + vol.length).u32(0).u32(liHead + vol.length + lbp.length).bytes(vol).bytes(lbp).u8(0).out();
  li[0] = li.length;
  w.bytes(li);
  const str = (s: string) => w.u16(s.length).utf16(s, false);
  str('C:\\');
  if (opts.args) str(opts.args);
  if (opts.tracker !== false) {
    w.u32(0x60).u32(0xa0000003).u32(0x58).u32(0).ascii('host', false).pad(w.len + 12);
    w.guid('{11111111-2222-3333-4444-555555555555}').guid(DROID).guid('{11111111-2222-3333-4444-555555555555}').guid(DROID);
  }
  w.u32(0);
  return w.out();
}

// ---------- tests ----------

test('parses a shortcut: header times, LinkInfo, strings, shell items, tracker', () => {
  const l = parseLnk(makeLnk({ args: '/x' }));
  assert.match(l.created, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{7}$/);
  assert.equal(l.fileSize, 1234);
  assert.equal(l.linkInfo?.driveType, 'Fixed');
  assert.equal(l.linkInfo?.driveSerial, '1A2B3C4D');
  assert.equal(l.linkInfo?.volumeLabel, 'OS');
  assert.equal(l.linkInfo?.localBasePath, 'C:\\notes.txt');
  assert.equal(l.targetPath, 'C:\\notes.txt');
  assert.equal(l.workingDir, 'C:\\');
  assert.equal(l.arguments, '/x');
  assert.equal(l.idListPath, 'C:\\notes.txt');
  const fe = l.idList[2];
  assert.equal(fe.kind, 'File');
  assert.equal(fe.name, 'notes.txt');
  assert.equal(fe.mftEntry, 0x1234);
  assert.equal(fe.mftSeq, 7);
  assert.equal(l.tracker?.machineId, 'host');
  assert.equal(l.tracker?.fileDroidMac, '02:11:22:33:44:55');
  assert.ok(l.tracker?.fileDroidTime.startsWith('2024-07-31') || l.tracker?.fileDroidTime.startsWith('2024-08-01'));
  assert.deepEqual(l.warnings, []);
});

test('FAT dates are shown as stored', () => {
  assert.equal(fatDateTime(0x6b2d5961), '2024-11-01 13:25:26');
  assert.equal(fatDateTime(0), '');
});

test('UUID time is only read from version 1 UUIDs', () => {
  const v4 = new W().guid('{11111111-2222-4333-8444-555555555555}').out();
  assert.deepEqual(uuidV1(v4, 0), { time: '', mac: '' });
});

test('reports bad shortcuts without fixing them', () => {
  assert.throws(() => parseLnk(new Uint8Array(0)), /Empty file/);
  assert.throws(() => parseLnk(new Uint8Array(100)), /Every byte is zero/);
  const cut = makeLnk().slice(0, 120);
  const l = parseLnk(cut);
  assert.ok(l.warnings.length > 0);
});

test('shell item list stops at a size that does not fit', () => {
  const r = parseIdList(new Uint8Array([10, 0, 0x1f, 0]));
  assert.equal(r.items.length, 0);
  assert.equal(r.warnings.length, 1);
});

function propStore(): Uint8Array {
  const val = new W().u32(0).u32(14).u8(0).u16(0x40).u16(0).u64(FT_M).out();
  new DataView(val.buffer).setUint32(0, val.length, true);
  const str = new W().u32(0).u32(10).u8(0).u16(0x1f).u16(0).u32(6).utf16('a.txt').pad(0).out();
  const s2 = new W().bytes(str).pad(str.length + ((4 - (str.length % 4)) % 4)).out();
  new DataView(s2.buffer).setUint32(0, s2.length, true);
  const body = new W().u32(0).ascii('1SPS', false).guid('{B725F130-47EF-101A-A5F1-02608C9EEBAC}').bytes(val).bytes(s2).u32(0).out();
  new DataView(body.buffer).setUint32(0, body.length, true);
  return new W().bytes(body).u32(0).out();
}

test('property store values are decoded and named only when known', () => {
  const p = parsePropStore(propStore());
  assert.deepEqual(p.warnings, []);
  assert.equal(p.props.length, 2);
  assert.equal(p.props[0].name, 'System.DateModified');
  assert.equal(p.props[0].utc, true);
  assert.equal(p.props[1].name, 'System.ItemNameDisplay');
  assert.equal(p.props[1].value, 'a.txt');
});

function destEntry(version: number, n: number, path: string, pin: number, trailing?: Uint8Array): Uint8Array {
  const w = new W().u64(0x1122334455667788n).guid('{11111111-2222-3333-4444-555555555555}').guid(DROID)
    .guid('{11111111-2222-3333-4444-555555555555}').guid(DROID).ascii('host', false).pad(72 + 16)
    .u32(n).u32(0).u32(0x3f800000).u64(FT_M).u32(pin);
  if (version >= 2) w.u32(0xffffffff).u32(3).u64(0n);
  w.u16(path.length).utf16(path, false);
  if (version >= 5) { w.u32(trailing?.length ?? 0); if (trailing) w.bytes(trailing); } else if (version >= 2) w.u32(0);
  return w.out();
}

function destList(version: number, entries: Uint8Array[], pinned = 0): Uint8Array {
  const w = new W().u32(version).u32(entries.length).u32(pinned).u32(0).u32(entries.length).u32(0).u32(9).u32(0);
  for (const e of entries) w.bytes(e);
  return w.out();
}

test('DestList versions 1, 4 and 6 (with trailing property store)', () => {
  for (const v of [1, 4, 6]) {
    const d = parseDestList(destList(v, [destEntry(v, 1, 'C:\\a.txt', -1, v === 6 ? propStore() : undefined), destEntry(v, 2, 'C:\\b.txt', 0)]));
    assert.deepEqual(d.warnings, [], `version ${v}`);
    assert.equal(d.entries.length, 2);
    assert.equal(d.entries[0].path, 'C:\\a.txt');
    assert.equal(d.entries[1].streamName, '2');
    assert.equal(d.entries[1].pinStatus, 0);
    assert.equal(d.entries[0].hostName, 'host');
    assert.equal(d.entries[0].fileDroidMac, '02:11:22:33:44:55');
    if (v >= 2) assert.equal(d.entries[0].accessCount, 3);
    if (v === 6) assert.equal(d.entries[0].props.length, 2);
  }
});

/** Minimal compound file builder (512-byte sectors, mini stream for small streams). */
function makeCfb(streams: { name: string; data: Uint8Array }[]): Uint8Array {
  const SS = 512;
  const sectors: Uint8Array[] = [];
  const fat: number[] = [];
  const alloc = (data: Uint8Array): number => {
    const n = Math.max(1, Math.ceil(data.length / SS));
    const start = sectors.length;
    for (let i = 0; i < n; i++) {
      const s = new Uint8Array(SS);
      s.set(data.subarray(i * SS, (i + 1) * SS));
      sectors.push(s);
      fat.push(i === n - 1 ? 0xfffffffe : start + i + 1);
    }
    return start;
  };
  const mini: number[] = [];
  const miniFat: number[] = [];
  const starts: number[] = [];
  const big: number[] = [];
  for (const s of streams) {
    if (s.data.length < 4096) {
      const n = Math.max(1, Math.ceil(s.data.length / 64));
      const start = mini.length / 64;
      for (let i = 0; i < n * 64; i++) mini.push(s.data[i] ?? 0);
      for (let i = 0; i < n; i++) miniFat.push(i === n - 1 ? 0xfffffffe : start + i + 1);
      starts.push(start);
      big.push(0);
    } else { starts.push(-1); big.push(1); }
  }
  const dirEntries = streams.length + 1;
  const dir = new Uint8Array(Math.ceil(dirEntries / 4) * SS);
  const dirStart = alloc(dir);
  const mfBytes = new W(); miniFat.forEach((x) => mfBytes.u32(x));
  const miniFatStart = alloc(mfBytes.out());
  const miniStart = alloc(new Uint8Array(mini));
  streams.forEach((s, i) => { if (big[i]) starts[i] = alloc(s.data); });
  const fatSector = sectors.length;
  fat.push(0xfffffffd);
  const fatBytes = new W(); for (let i = 0; i < 128; i++) fatBytes.u32(fat[i] ?? 0xffffffff);
  sectors.push(fatBytes.out());
  const ent = (i: number, name: string, type: number, child: number, right: number, start: number, size: number) => {
    const w = new W().utf16(name).pad(64).u16((name.length + 1) * 2).u8(type).u8(1).u32(0xffffffff).u32(right).u32(child).pad(116).u32(start).u32(size).u32(0);
    dir.set(w.out(), i * 128);
  };
  ent(0, 'Root Entry', 5, streams.length ? 1 : 0xffffffff, 0xffffffff, miniStart, mini.length);
  streams.forEach((s, i) => ent(i + 1, s.name, 2, 0xffffffff, i + 2 <= streams.length ? i + 2 : 0xffffffff, starts[i], s.data.length));
  for (let i = 0; i < dir.length / SS; i++) sectors[dirStart + i].set(dir.subarray(i * SS, (i + 1) * SS));
  const hdr = new W().bytes([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).pad(0x18).u16(0x3e).u16(3).u16(0xfffe).u16(9).u16(6).pad(0x2c)
    .u32(1).u32(dirStart).u32(0).u32(4096).u32(miniFatStart).u32(1).u32(0xfffffffe).u32(0).u32(fatSector);
  for (let i = 1; i < 109; i++) hdr.u32(0xffffffff);
  const out = new W().bytes(hdr.out());
  for (const s of sectors) out.bytes(s);
  return out.out();
}

test('automatic jump list: DestList joined to its LNK streams', () => {
  const lnk = makeLnk();
  const big = new Uint8Array(5000); big.set(lnk);
  const bytes = makeCfb([
    { name: 'DestList', data: destList(6, [destEntry(6, 1, 'C:\\notes.txt', -1), destEntry(6, 0x1a, 'C:\\big.txt', 2)], 1) },
    { name: '1', data: lnk },
    { name: '1a', data: big },
  ]);
  const cfb = parseCfb(bytes);
  assert.deepEqual(cfb.warnings, []);
  const a = parseAutomatic(bytes);
  assert.equal(a.empty, '');
  assert.equal(a.entries.length, 2);
  assert.equal(a.lnks.get('1')?.lnk?.targetPath, 'C:\\notes.txt');
  assert.equal(a.lnks.get('1a')?.lnk?.targetPath, 'C:\\notes.txt');
  assert.deepEqual(a.orphanStreams, []);
  assert.deepEqual(a.missingStreams, []);
});

test('empty automatic jump lists are reported, not dropped', () => {
  assert.equal(parseAutomatic(new Uint8Array(0)).empty, 'Empty (0 bytes)');
  assert.equal(parseAutomatic(makeCfb([{ name: 'DestList', data: new Uint8Array(0) }])).empty, 'Empty jump list (DestList is 0 bytes)');
});

function makeCustom(): Uint8Array {
  const lnk = makeLnk();
  const clsid = new W().guid('{00021401-0000-0000-C000-000000000046}').out();
  return new W().u32(2).u32(3).u32(0)
    .u32(2).u32(1).bytes(clsid).bytes(lnk).u32(0xbabffbab)
    .u32(0).u16(6).utf16('Pinned', false).u32(1).bytes(clsid).bytes(lnk).u32(0xbabffbab)
    .u32(1).u32(2).u32(0xbabffbab).out();
}

test('custom jump list: categories, shortcuts and footers', () => {
  const c = parseCustom(makeCustom());
  assert.deepEqual(c.warnings, []);
  assert.equal(c.categories.length, 3);
  assert.equal(c.categories[0].label, 'Tasks');
  assert.equal(c.categories[2].label, 'Known category: Recent');
  assert.equal(c.entries.length, 2);
  assert.equal(c.entries[1].category, 'Custom: Pinned');
  assert.equal(c.entries[0].lnk?.targetPath, 'C:\\notes.txt');
  assert.equal(parseCustom(new Uint8Array(0)).empty, 'Empty (0 bytes)');
  assert.equal(parseCustom(new Uint8Array(24)).empty, 'Every byte is zero, no data');
  assert.throws(() => parseCustom(new TextEncoder().encode('_MSIDX4.xxxxxxxx')), /Not a CustomDestinations file/);
});

test('plugin claims only shortcut and jump list files and lists empty ones', async () => {
  const files = [
    fromBytes('a.lnk', makeLnk(), 'Recent/a.lnk'),
    fromBytes('b.lnk', new Uint8Array(0), 'Recent/b.lnk'),
    fromBytes('desktop.ini', new Uint8Array(4), 'Recent/desktop.ini'),
    fromBytes('$I30', new Uint8Array(4), 'Recent/$I30'),
    fromBytes('x.lnk.copy0', new Uint8Array(0), 'Recent/x.lnk.copy0'),
    fromBytes('5f7b5f1e01b83767.automaticDestinations-ms', makeCfb([{ name: 'DestList', data: destList(6, [destEntry(6, 1, 'C:\\notes.txt', -1)]) }, { name: '1', data: makeLnk() }]), 'Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms'),
    fromBytes('9b9cdc69c1c24e2b.customDestinations-ms', makeCustom(), 'Recent/CustomDestinations/9b9cdc69c1c24e2b.customDestinations-ms'),
    fromBytes('ABC.temp', new Uint8Array(0), 'Recent/CustomDestinations/ABC.temp'),
  ];
  assert.equal(fileKind(files[7]), 'custom');
  assert.equal(fileKind(files[2]), undefined);
  const [claim] = await lnkPlugin.claim(files);
  assert.equal(1 + claim.related.length, 5);
  const art = (await lnkPlugin.open(claim, context)) as LnkArtifact;
  assert.equal(art.rows.filter((r) => r.source === '.lnk').length, 2);
  assert.equal(art.rows.filter((r) => r.source === 'Automatic').length, 1);
  assert.equal(art.rows.filter((r) => r.source === 'Custom').length, 2);
  assert.equal(art.files.find((f) => f.file.name === 'b.lnk')?.empty, 'Empty (0 bytes)');
  assert.equal(art.files.find((f) => f.file.name === 'ABC.temp')?.empty, 'Empty (0 bytes)');
  const auto = art.files.find((f) => f.kind === 'auto')!;
  assert.equal(auto.appId, '5f7b5f1e01b83767');
  assert.equal(art.rows[auto.rows[0]].dest?.lastUsed !== '', true);
});

test('parsing never changes the input bytes', () => {
  const b = makeLnk({ args: '-a' });
  const copy = b.slice();
  parseLnk(b);
  const c = makeCustom();
  const cc = c.slice();
  parseCustom(c);
  assert.deepEqual(b, copy);
  assert.deepEqual(c, cc);
});

test('shell items seen in the sample: delegate (CFSF), drive in a root item, control panel category', () => {
  const hex = (s: string) => new Uint8Array(s.match(/../g)!.map((x) => parseInt(x, 16)));
  // Delegate item with an inner file entry and a 0xBEEF0004 v9 block (MFT 0x0C234A, seq 0x1E).
  const name = Buffer.from('.claude\0', 'utf16le').toString('hex');
  const beefBody = '0900' + '0400efbe' + '00000000' + '00000000' + '2e00' + '0000' + '4a230c000000' + '1e00' + '0000000000000000' + '0000' + '00000000' + '00000000' + name;
  const beef = ((beefBody.length / 2 + 2).toString(16).padStart(4, '0').replace(/(..)(..)/, '$2$1')) + beefBody;
  const inner = '1800' + '31' + '00' + '00000000' + '5e5dd649' + '1000' + Buffer.from('CLAUDE~1\0\0', 'latin1').toString('hex');
  const body = '74' + '00' + '1e00' + Buffer.from('CFSF').toString('hex') + inner + beef + '0000';
  const item = ((body.length / 2 + 2).toString(16).padStart(4, '0').replace(/(..)(..)/, '$2$1')) + body;
  const drive = '1800' + '1f00' + '2f00' + '10b7a6f51900' + '2f443a5c00' + '00000000000000';
  const cat = '0c00' + '0100' + '8421de39' + '05000000';
  const { items, warnings } = parseIdList(hex(drive + item + cat + '0000'));
  assert.deepEqual(warnings, []);
  assert.equal(items[0].kind, 'Root folder (drive)');
  assert.equal(items[0].name, 'D:');
  assert.equal(items[1].kind, 'Delegate item');
  assert.equal(items[1].name, '.claude');
  assert.equal(items[1].mftEntry, 0x0c234a);
  assert.equal(items[1].mftSeq, 0x1e);
  assert.equal(items[2].kind, 'Control panel category');
  assert.equal(items[2].name, 'System and Security');
});
