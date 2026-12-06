import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Sha256, sha256File } from '../src/core/hash';
import { fromBytes } from '../src/core/loader';
import { UsnTable } from '../src/plugins/ntfs/usn';
import { parseBootSector } from '../src/plugins/ntfs/boot';
import { applyFixups, runList } from '../src/plugins/ntfs/structs';
import { crc32, parseMbr, mountedDevicesMbr } from '../src/plugins/disk/parts';

function u16(b: Uint8Array, o: number, v: number) { new DataView(b.buffer).setUint16(o, v, true); }
function u32(b: Uint8Array, o: number, v: number) { new DataView(b.buffer).setUint32(o, v, true); }
function u64(b: Uint8Array, o: number, v: bigint) { new DataView(b.buffer).setBigUint64(o, v, true); }

test('incremental SHA-256 matches node crypto across odd chunk sizes', async () => {
  const data = new Uint8Array(1_000_003);
  for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 0xff;
  const want = createHash('sha256').update(data).digest('hex');
  const s = new Sha256();
  for (let o = 0; o < data.length; o += 777) s.update(data.subarray(o, o + 777));
  assert.equal(s.hex(), want);
  assert.equal(await sha256File(fromBytes('x', data)), want);
  assert.equal(new Sha256().update(new Uint8Array(0)).hex(), createHash('sha256').digest('hex'));
});

/** A version 2 USN record. */
function usnV2(name: string, entry: number, seq: number, parent: number, pseq: number, usn: bigint, ts: bigint, reason: number): Uint8Array {
  const nb = Buffer.from(name, 'utf16le');
  const len = (0x3c + nb.length + 7) & ~7;
  const b = new Uint8Array(len);
  u32(b, 0, len); u16(b, 4, 2); u16(b, 6, 0);
  u32(b, 8, entry); u16(b, 14, seq);
  u32(b, 16, parent); u16(b, 22, pseq);
  u64(b, 24, usn); u64(b, 32, ts);
  u32(b, 40, reason); u32(b, 44, 0); u32(b, 48, 0x123); u32(b, 52, 0x20);
  u16(b, 0x38, nb.length); u16(b, 0x3a, 0x3c);
  b.set(nb, 0x3c);
  return b;
}

/** A version 3 USN record (128-bit ids). */
function usnV3(name: string, entry: number, seq: number, parent: number, pseq: number, ts: bigint, reason: number): Uint8Array {
  const nb = Buffer.from(name, 'utf16le');
  const len = (0x4c + nb.length + 7) & ~7;
  const b = new Uint8Array(len);
  u32(b, 0, len); u16(b, 4, 3);
  u32(b, 8, entry); u16(b, 14, seq);
  u32(b, 24, parent); u16(b, 30, pseq);
  u64(b, 0x28, 999n); u64(b, 0x30, ts);
  u32(b, 0x38, reason); u32(b, 0x44, 0x20);
  u16(b, 0x48, nb.length); u16(b, 0x4a, 0x4c);
  b.set(nb, 0x4c);
  return b;
}

test('USN journal: sparse zeros skipped, v2 and v3 read, renames paired', async () => {
  const ts = 133100000000000000n;
  const recs = [
    usnV2('a.txt', 100, 2, 5, 5, 4096n, ts, 0x100),
    usnV2('a.txt', 100, 2, 5, 5, 4160n, ts + 1n, 0x1000),
    usnV2('b.txt', 100, 2, 5, 5, 4224n, ts + 2n, 0x2000),
    usnV2('gone.exe', 101, 7, 5, 5, 4288n, ts + 3n, 0x80000200),
    usnV3('v3.dat', 102, 1, 5, 5, ts + 4n, 0x100),
  ];
  const zeros = 3 * 16 * 1024 * 1024 + 4096; // across slice boundaries
  const total = zeros + recs.reduce((n, r) => n + r.length, 0) + 512;
  const file = new Uint8Array(total);
  let o = zeros;
  for (const r of recs) { file.set(r, o); o += r.length; }
  const t = await UsnTable.open(fromBytes('$J', file));
  assert.equal(t.count, 5);
  assert.equal(t.firstDataOffset, zeros);
  assert.equal(t.cell(0, 'name'), 'a.txt');
  assert.equal(t.cell(0, 'reasons'), 'FileCreate');
  assert.equal(t.cell(3, 'reasons'), 'FileDelete | Close');
  assert.equal(t.cell(3, 'ext'), '.exe');
  assert.equal(t.cell(4, 'ver'), '3');
  assert.equal(t.cell(4, 'entry'), '102');
  assert.equal(t.cell(0, 'ts'), '2022-10-11 22:13:20.0000000');
  assert.deepEqual(t.renames(), [[1, 2]]);
  assert.equal(t.unreadBytes, 0);
  assert.equal(t.sha256, createHash('sha256').update(file).digest('hex'));
});

test('USN record split across a slice boundary is still read', async () => {
  const ts = 133100000000000000n;
  const r = usnV2('split-name-across-boundary.txt', 7, 1, 5, 5, 1n, ts, 0x100);
  const at = 16 * 1024 * 1024 - 24;
  const file = new Uint8Array(at + r.length + 64);
  file.set(r, at);
  const t = await UsnTable.open(fromBytes('$J', file));
  assert.equal(t.count, 1);
  assert.equal(t.cell(0, 'name'), 'split-name-across-boundary.txt');
});

test('fixups are applied to a copy and checked', () => {
  const rec = new Uint8Array(1024);
  rec.set([0x46, 0x49, 0x4c, 0x45]);
  u16(rec, 4, 0x30); u16(rec, 6, 3);
  u16(rec, 0x30, 0xabcd); u16(rec, 0x32, 0x1111); u16(rec, 0x34, 0x2222);
  u16(rec, 510, 0xabcd); u16(rec, 1022, 0xabcd);
  const before = rec.slice();
  const { bytes, ok } = applyFixups(rec);
  assert.ok(ok);
  assert.equal(new DataView(bytes.buffer).getUint16(510, true), 0x1111);
  assert.equal(new DataView(bytes.buffer).getUint16(1022, true), 0x2222);
  assert.deepEqual(rec, before, 'the input is not changed');
  u16(rec, 1022, 0x0000);
  assert.equal(applyFixups(rec).ok, false);
});

test('run lists: lengths, signed offsets and sparse runs', () => {
  const b = new Uint8Array([0x21, 0x10, 0x00, 0x01, 0x11, 0x05, 0xf0, 0x01, 0x08, 0x00]);
  assert.deepEqual(runList(b, 0, b.length), [[16, 256], [5, 240], [8, null]]);
});

test('NTFS boot sector fields', () => {
  const b = new Uint8Array(512);
  b.set([0xeb, 0x52, 0x90], 0);
  b.set(Buffer.from('NTFS    '), 3);
  u16(b, 0x0b, 512); b[0x0d] = 8; b[0x15] = 0xf8;
  u32(b, 0x1c, 2048);
  u64(b, 0x28, 1000000n); u64(b, 0x30, 786432n); u64(b, 0x38, 2n);
  b[0x40] = 0xf6; b[0x44] = 0x01;
  u64(b, 0x48, 0x112233441a2b3c4dn);
  b[510] = 0x55; b[511] = 0xaa;
  const p = parseBootSector(b);
  assert.equal(p.fs, 'NTFS');
  assert.equal(p.clusterSize, 4096);
  assert.equal(p.mftRecordSize, 1024);
  assert.equal(p.indexRecordSize, 4096);
  assert.equal(p.serial, '1122-3344-1A2B-3C4D');
  assert.equal(p.serial32, '1A2B-3C4D');
  assert.ok(p.signatureOk);
});

test('CRC32 (GPT) and MBR entries', () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926);
  const m = new Uint8Array(512);
  u32(m, 440, 0x5e6f7a8b);
  m.set([0x80, 0x20, 0x21, 0x00, 0x07, 0x41, 0x01, 0x00], 446);
  u32(m, 446 + 8, 2048); u32(m, 446 + 12, 2048);
  m[510] = 0x55; m[511] = 0xaa;
  const p = parseMbr(m);
  assert.equal(p.diskSignature, 0x5e6f7a8b);
  assert.equal(p.entries[0].type, 7);
  assert.equal(p.entries[0].lbaStart, 2048);
  assert.equal(mountedDevicesMbr(0x5e6f7a8b, 2048), '8B 7A 6F 5E 00 00 10 00 00 00 00 00');
});
