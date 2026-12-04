import { test } from 'node:test';
import assert from 'node:assert/strict';
import { baseName, parseIFile, rbSuffix } from '../src/plugins/recyclebin/ifile';
import { buildZip, crc32 } from '../src/plugins/recyclebin/zip';
import { classify, downloadName, recycleBinPlugin, rStatus, type RecycleBinArtifact } from '../src/plugins/recyclebin';
import { fromBytes, context } from '../src/core/loader';
import { filetimeToString } from '../src/core/time';

const FT = 0x01dd6c6e8f008040n; // 2026-11-04 15:09:59.2360000 UTC (from the sample)

function utf16(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) { const c = ch.charCodeAt(0); out.push(c & 0xff, c >> 8); }
  return out;
}

export function makeI(version: 1 | 2, path: string, size: bigint, ft: bigint): Uint8Array {
  const head = new Uint8Array(0x18);
  const v = new DataView(head.buffer);
  v.setBigUint64(0, BigInt(version), true);
  v.setBigUint64(8, size, true);
  v.setBigUint64(0x10, ft, true);
  if (version === 1) {
    const b = new Uint8Array(544);
    b.set(head);
    b.set(utf16(path), 0x18);
    return b;
  }
  const chars = path.length + 1;
  const b = new Uint8Array(0x1c + chars * 2);
  b.set(head);
  new DataView(b.buffer).setUint32(0x18, chars, true);
  b.set(utf16(path), 0x1c);
  return b;
}

test('parses a version 2 $I file', () => {
  const p = parseIFile(makeI(2, 'C:\\Users\\a\\Desktop\\report.docx', 12345n, FT));
  assert.equal(p.version, 2);
  assert.equal(p.size, 12345n);
  assert.equal(p.path, 'C:\\Users\\a\\Desktop\\report.docx');
  assert.equal(p.pathChars, 31);
  assert.equal(filetimeToString(p.deleted), '2026-11-04 15:09:59.2360000');
  assert.deepEqual(p.warnings, []);
});

test('parses a version 1 $I file (544 bytes)', () => {
  const p = parseIFile(makeI(1, 'D:\\old\\file.txt', 7n, FT));
  assert.equal(p.version, 1);
  assert.equal(p.path, 'D:\\old\\file.txt');
  assert.equal(p.size, 7n);
  assert.deepEqual(p.warnings, []);
});

test('reports odd $I files without fixing them', () => {
  assert.throws(() => parseIFile(new Uint8Array(0)), /Empty file \(0 bytes\)/);
  assert.throws(() => parseIFile(new Uint8Array(10)), /Too short/);
  const bad = makeI(2, 'C:\\x', 1n, FT);
  new DataView(bad.buffer).setBigUint64(0, 3n, true);
  assert.throws(() => parseIFile(bad), /Unknown \$I header value 3/);
  const short = makeI(2, 'C:\\abcdef', 1n, FT).slice(0, 0x1c + 6);
  const p = parseIFile(short);
  assert.equal(p.path, 'C:\\');
  assert.match(p.warnings[0], /only 34 bytes/);
});

test('names: $I30 is not an item, suffix pairs $I with $R', () => {
  assert.equal(rbSuffix('$I30'), undefined);
  assert.deepEqual(rbSuffix('$IDPAMWQ'), { kind: 'I', suffix: 'DPAMWQ' });
  assert.deepEqual(rbSuffix('$R92PEYI.gif'), { kind: 'R', suffix: '92PEYI.gif' });
  assert.equal(rbSuffix('desktop.ini'), undefined);
  assert.equal(rbSuffix('$Recycle.Bin'), undefined);
  assert.equal(rbSuffix('$RECYCLE.BIN'), undefined);
  assert.equal(baseName('C:\\a\\b\\c.txt'), 'c.txt');
  const f = (p: string) => fromBytes(p.split('/').pop()!, new Uint8Array(1), p);
  assert.equal(classify(f('$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABCDEF/$I30')), undefined);
  assert.deepEqual(classify(f('$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABCDEF/sub/x.txt')), { kind: 'R', dir: '$Recycle.Bin/S-1-5-21-1-2-3-1001', suffix: 'ABCDEF', rel: 'sub/x.txt', rName: '$RABCDEF' });
});

test('crc32 and stored zip keep bytes unchanged', () => {
  assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);
  const data = new Uint8Array([1, 2, 3, 250, 0, 9]);
  const parts = buildZip([{ name: 'dir/a.bin', data }]);
  const all = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  const v = new DataView(all.buffer);
  assert.equal(v.getUint32(0, true), 0x04034b50);
  assert.equal(v.getUint16(8, true), 0); // stored
  assert.equal(v.getUint16(10, true), 0); // no time
  assert.equal(v.getUint16(12, true), 0); // no date
  assert.deepEqual(all.slice(30 + 9, 30 + 9 + 6), data);
  assert.equal(v.getUint32(all.length - 22, true), 0x06054b50);
});

test('opens a bin: pairs $I with $R file and folder, keeps singles and empties', async () => {
  const sid = '$Recycle.Bin/S-1-5-21-1-2-3-1001';
  const mk = (p: string, b: Uint8Array) => fromBytes(p.split('/').pop()!, b, p);
  const files = [
    mk(`${sid}/$IAAAAAA.txt`, makeI(2, 'C:\\Users\\a\\notes.txt', 5n, FT)),
    mk(`${sid}/$RAAAAAA.txt`, new TextEncoder().encode('hello')),
    mk(`${sid}/$IBBBBBB`, makeI(2, 'C:\\Users\\a\\proj', 7n, FT - 10n)),
    mk(`${sid}/$RBBBBBB/x.json`, new Uint8Array(3)),
    mk(`${sid}/$RBBBBBB/d/y.db`, new Uint8Array(4)),
    mk(`${sid}/$RBBBBBB/$I30`, new Uint8Array(4096)),
    mk(`${sid}/$ICCCCCC.gif`, new Uint8Array(0)),
    mk(`${sid}/$RDDDDDD.webp`, new Uint8Array(0)),
    mk(`${sid}/$I30`, new Uint8Array(4096)),
    mk(`${sid}/desktop.ini`, new Uint8Array(10)),
  ];
  const claims = await recycleBinPlugin.claim(files);
  assert.equal(claims.length, 1);
  assert.equal(claims[0].related.length + 1, 7);
  const art = await recycleBinPlugin.open(claims[0], context) as RecycleBinArtifact;
  const by = (s: string) => art.items.find((x) => x.suffix === s)!;
  assert.equal(rStatus(by('AAAAAA.txt')), 'found');
  assert.equal(downloadName(by('AAAAAA.txt')), 'notes.txt');
  assert.equal(by('AAAAAA.txt').deleted, '2026-11-04 15:09:59.2360000');
  const folder = by('BBBBBB');
  assert.equal(folder.rKind, 'folder');
  assert.deepEqual(folder.rFiles.map((f) => f.rel), ['d/y.db', 'x.json']);
  assert.equal(folder.rSize, 7);
  assert.equal(by('CCCCCC.gif').iError, 'Empty file (0 bytes), nothing to parse');
  assert.equal(rStatus(by('CCCCCC.gif')), 'missing');
  assert.equal(rStatus(by('DDDDDD.webp')), 'no-i');
  assert.deepEqual(art.sids, ['S-1-5-21-1-2-3-1001']);
});
