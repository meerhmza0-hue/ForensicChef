import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildScca, mamCompress, type FakePf } from './fixtures/prefetch';
import { exePath, hashFromName, looksLikePrefetch, parsePrefetch } from '../src/plugins/prefetch/scca';
import { xpressHuffmanDecompress } from '../src/plugins/prefetch/xpress';
import { filetimeToString } from '../src/core/time';
import { prefetchPlugin, type PrefetchArtifact } from '../src/plugins/prefetch';
import { fromBytes, context } from '../src/core/loader';
import { ranOnce, runTimeline, sameName, toolHits } from '../src/plugins/prefetch/dashboard';

const T = 134090000000000000n; // 2025-12-03 ...
const base = (version: FakePf['version'], variant?: 'v1' | 'v2'): FakePf => ({
  version, variant, exe: 'CMD.EXE', hash: 0x0bd30981, runCount: 12,
  runTimes: [T + 30n, T + 20n, T + 10n],
  files: ['\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS\\SYSTEM32\\NTDLL.DLL', '\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS\\SYSTEM32\\CMD.EXE'],
  volume: { path: '\\VOLUME{01d9000000000000-1a2b3c4d}', serial: 0x1a2b3c4d, created: 0x01d9000000000000n, dirs: ['\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS', '\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS\\SYSTEM32'], refs: [[0, 0], [1234, 5]] },
});

for (const [v, variant] of [[17], [23], [26], [30, 'v1'], [30, 'v2'], [31, 'v2']] as [FakePf['version'], ('v1' | 'v2')?][]) {
  test(`parses SCCA version ${v}${variant ? ` ${variant}` : ''}`, () => {
    const f = base(v, variant);
    const raw = buildScca(f);
    const copy = raw.slice();
    const p = parsePrefetch(raw);
    assert.deepEqual(raw, copy, 'input must not change');
    assert.equal(p.version, v);
    assert.equal(p.exeName, 'CMD.EXE');
    assert.equal(p.hash, 0x0bd30981);
    assert.equal(p.runCount, 12);
    assert.equal(p.runTimes.length, v === 17 || v === 23 ? 1 : 8);
    assert.equal(p.runTimes[0], T + 30n);
    if (p.runTimes.length === 8) assert.equal(p.runTimes[2], T + 10n);
    assert.deepEqual(p.filenames, f.files);
    assert.deepEqual(p.metrics.map((m) => m.fileName), f.files);
    if (v !== 17) assert.equal(p.metrics[1].mftEntry, 1001);
    assert.equal(p.volumes.length, 1);
    assert.equal(p.volumes[0].devicePath, f.volume.path);
    assert.equal(p.volumes[0].serial, 0x1a2b3c4d);
    assert.equal(filetimeToString(p.volumes[0].created), '2022-11-24 12:26:38.4140288');
    assert.deepEqual(p.volumes[0].dirs, f.volume.dirs);
    assert.deepEqual(p.volumes[0].fileRefs, [{ entry: 0, seq: 0 }, { entry: 1234, seq: 5 }]);
    assert.equal(exePath(p), f.files[1]);
    assert.deepEqual(p.warnings, []);
  });
}

test('MAM compressed file over several 64 KB blocks decompresses and parses', () => {
  const f = base(31, 'v2');
  f.files = Array.from({ length: 2500 }, (_, i) => `\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS\\SYSTEM32\\FILE${i}.DLL`).concat(['\\VOLUME{01d9000000000000-1a2b3c4d}\\WINDOWS\\SYSTEM32\\CMD.EXE']);
  const raw = buildScca(f);
  assert.ok(raw.length > 3 * 65536);
  const mam = mamCompress(raw);
  assert.ok(looksLikePrefetch(mam));
  const p = parsePrefetch(mam);
  assert.equal(p.compression?.decompressedSize, raw.length);
  assert.equal(p.filenames.length, 2501);
  assert.equal(p.filenames[2500], f.files[2500]);
  assert.equal(exePath(p), f.files[2500]);
});

test('decompressor handles matches (length and offset bits)', () => {
  // Hand-built block: symbols 'a' (0x61) length 1, match symbol 256+ (len 15 -> extra byte, offset bits 0) length 1.
  const lens = new Uint8Array(512);
  lens[0x61] = 1;
  lens[256 + 15] = 1; // match: length nibble 15, offset bits 0 (offset 1)
  const table = new Uint8Array(256);
  for (let i = 0; i < 256; i++) table[i] = lens[2 * i] | (lens[2 * i + 1] << 4);
  // Codes: 'a' = 0, match = 1. Stream: a, match(extra byte 7 -> length 15+7+3 = 25).
  // Bits: 0 1 then zeros. Words: first word 0b01000... = 0x4000.
  const stream = [0x00, 0x40, 0x00, 0x00, 7];
  const out = xpressHuffmanDecompress(Uint8Array.from([...table, ...stream]), 26);
  assert.equal(new TextDecoder().decode(out), 'a'.repeat(26));
});

test('hash from file name', () => {
  assert.equal(hashFromName('CMD.EXE-0BD30981.pf'), 0x0bd30981);
  assert.equal(hashFromName('Layout.ini'), undefined);
});

test('plugin leaves non-Prefetch files out and builds dashboard facts', async () => {
  const a = base(31, 'v2');
  const b = { ...base(31, 'v2'), hash: 0x11111111, runCount: 1, runTimes: [T + 99n] };
  const c = { ...base(31, 'v2'), exe: 'PSEXEC.EXE', hash: 0x22222222, files: ['\\VOLUME{X}\\USERS\\BOB\\DOWNLOADS\\PSEXEC.EXE'] };
  const files = [
    fromBytes('CMD.EXE-0BD30981.pf', mamCompress(buildScca(a))),
    fromBytes('CMD.EXE-11111111.pf', buildScca(b)),
    fromBytes('PSEXEC.EXE-22222222.pf', buildScca(c)),
    fromBytes('Layout.ini', new TextEncoder().encode('[OptimalLayoutFile]')),
    fromBytes('Other.ebd', mamCompress(new TextEncoder().encode('not a prefetch file at all, but MAM compressed'))),
  ];
  const claims = await prefetchPlugin.claim(files);
  assert.equal(claims.length, 1);
  assert.equal(1 + claims[0].related.length, 3);
  const art = (await prefetchPlugin.open(claims[0], context)) as PrefetchArtifact;
  assert.equal(art.entries.length, 3);
  assert.ok(art.entries.every((e) => e.pf && e.hashMatch));
  assert.equal(runTimeline(art.entries)[0].time, filetimeToString(T + 99n));
  assert.equal(ranOnce(art.entries).length, 1);
  assert.equal(sameName(art.entries)[0].entries.length, 2);
  assert.deepEqual(toolHits(art.entries).map((x) => x.tool), ['PsExec']);
});

test('$MFT loaded with the .pf files adds their MACB times (only from a Prefetch folder)', async () => {
  const { fileRecord } = await import('./fixtures/prefetch');
  const T0 = 134000000000000000n;
  const recs: Uint8Array[] = [];
  for (let i = 0; i < 40; i++) recs.push(new Uint8Array(1024));
  recs[0] = fileRecord({ seq: 1, inUse: true, dir: false, parent: 5, name: '$MFT', si: [T0, T0, T0, T0], fn: [T0, T0, T0, T0] });
  recs[5] = fileRecord({ seq: 5, inUse: true, dir: true, parent: 5, name: '.', si: [T0, T0, T0, T0], fn: [T0, T0, T0, T0] });
  recs[30] = fileRecord({ seq: 1, inUse: true, dir: true, parent: 5, name: 'Windows', si: [T0, T0, T0, T0], fn: [T0, T0, T0, T0] });
  recs[31] = fileRecord({ seq: 1, inUse: true, dir: true, parent: 30, name: 'Prefetch', si: [T0, T0, T0, T0], fn: [T0, T0, T0, T0] });
  // SI: created, modified, recordChanged, accessed
  recs[32] = fileRecord({ seq: 7, inUse: true, dir: false, parent: 31, name: 'CMD.EXE-0BD30981.pf', si: [T0 + 1n, T0 + 2n, T0 + 3n, T0 + 4n], fn: [T0 + 5n, T0 + 6n, T0 + 7n, T0 + 8n] });
  recs[33] = fileRecord({ seq: 2, inUse: true, dir: false, parent: 30, name: 'CMD.EXE-11111111.pf', si: [T0, T0, T0, T0], fn: [T0, T0, T0, T0] }); // not in Prefetch
  const mftBytes = new Uint8Array(40 * 1024);
  recs.forEach((r, i) => mftBytes.set(r, i * 1024));
  const a = base(31, 'v2');
  const b = { ...base(31, 'v2'), hash: 0x11111111 };
  const files = [fromBytes('CMD.EXE-0BD30981.pf', buildScca(a)), fromBytes('CMD.EXE-11111111.pf', buildScca(b)), fromBytes('$MFT', mftBytes)];
  const copy = mftBytes.slice();
  const claims = await prefetchPlugin.claim(files);
  const art = (await prefetchPlugin.open(claims[0], context)) as PrefetchArtifact;
  assert.deepEqual(mftBytes, copy);
  assert.equal(art.entries.length, 2);
  assert.ok(art.mft);
  assert.equal(art.sources.length, 3);
  const e = art.entries.find((x) => x.file.name === 'CMD.EXE-0BD30981.pf')!;
  assert.equal(e.mft.length, 1);
  assert.equal(e.mft[0].record, 32);
  assert.equal(e.mft[0].parentPath, '\\Windows\\Prefetch');
  assert.deepEqual(e.mft[0].si, { created: T0 + 1n, modified: T0 + 2n, recordChanged: T0 + 3n, accessed: T0 + 4n });
  assert.deepEqual(e.mft[0].fn, { created: T0 + 5n, modified: T0 + 6n, recordChanged: T0 + 7n, accessed: T0 + 8n });
  assert.equal(art.entries.find((x) => x.file.name === 'CMD.EXE-11111111.pf')!.mft.length, 0);
});
