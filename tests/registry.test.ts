import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { join } from 'node:path';

import { Hive, type RegKey } from '../src/plugins/registry/hive';
import { decodeValue, typeName } from '../src/plugins/registry/values';
import { scanDeleted } from '../src/plugins/registry/deleted';
import { applyTransactionLogs } from '../src/plugins/registry/txlog';
import { marvin32 } from '../src/plugins/registry/marvin';
import { registryPlugin } from '../src/plugins/registry';
import { fromBytes, loadEvidence } from '../src/core/loader';
import { sha256 } from '../src/core/hash';
import { filetimeToString } from '../src/core/time';
import type { OpenedArtifact, ResultTable } from '../src/core/plugin';

const FIX = join(process.cwd(), 'tests', 'fixtures');
const load = (n: string) => new Uint8Array(readFileSync(join(FIX, n)));
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

function walk(k: RegKey, out: RegKey[] = []): RegKey[] {
  out.push(k);
  for (const s of k.subkeys()) walk(s, out);
  return out;
}

test('pure SHA-256 matches node crypto', () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 1000, 4096 * 3 + 7]) {
    const b = new Uint8Array(randomBytes(n));
    assert.equal(Buffer.from(sha256(b)).toString('hex'), sha(b), `length ${n}`);
  }
});

test('Marvin32 matches published test vectors', () => {
  const seed = 0x004fb61a001bdbccn;
  const vec: [string, bigint][] = [
    ['', 0x30ed35c100cd3c7dn],
    ['af', 0x48e73fc77d75ddc1n],
    ['e70f', 0xb5f6e1fc485dbff8n],
    ['37f495', 0xf0b07c789b8cf7e8n],
  ];
  for (const [h, want] of vec) assert.equal(marvin32(new Uint8Array(Buffer.from(h, 'hex')), seed), want, h);
});

test('FILETIME formatting', () => {
  assert.equal(filetimeToString(133000000000000000n), '2022-06-18 04:26:40.0000000');
  assert.equal(filetimeToString(133000000000000001n), '2022-06-18 04:26:40.0000001');
  assert.equal(filetimeToString(0n), '');
});

test('every key and value matches the independent regipy dump', () => {
  const dump = JSON.parse(readFileSync(join(FIX, 'regipy_dump.json'), 'utf8')) as Record<
    string,
    { path: string; ts: string; values: { name: string; type: string }[] }[]
  >;
  for (const [file, keys] of Object.entries(dump)) {
    const hive = new Hive(load(file));
    const ours = new Map(walk(hive.root()).map((k) => [k.path, k]));
    for (const want of keys) {
      const k = ours.get(want.path);
      assert.ok(k, `${file}: key ${want.path} missing`);
      assert.equal(filetimeToString(k.lastWritten).slice(0, 19), want.ts, `${file}: ${want.path} timestamp`);
      const vals = k.values().map((v) => ({ name: v.name, type: typeName(v.type) }));
      vals.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
      assert.deepEqual(vals.map((v) => v.name), want.values.map((v) => v.name), `${file}: value names of ${want.path}`);
      // Compare types where both libraries use the standard REG_* names.
      vals.forEach((v, i) => {
        const w = want.values[i].type;
        if (/^REG_/.test(v.type) && w !== 'REG_FILETIME') assert.equal(v.type, w, `${file}: type of ${want.path}\\${v.name}`);
      });
    }
    // regipy lists every key except the root; we should have the same count.
    assert.equal(ours.size - 1, keys.filter((k) => k.path !== '').length, `${file}: key count`);
  }
});

test('value types decode correctly', () => {
  const hive = new Hive(load('clean.hiv'));
  const k = hive.get('Software\\Vendor')!;
  const d = (n: string) => {
    const v = k.value(n)!;
    return decodeValue(v.type, v.data()).full;
  };
  assert.equal(d(''), 'default value');
  assert.equal(d('Path'), 'C:\\Program Files\\Vendor\\app.exe');
  assert.equal(d('Expand'), '%SystemRoot%\\system32');
  assert.equal(d('Count'), '42');
  assert.equal(k.value('Count')!.inline, true);
  assert.equal(d('BigEndian'), '7');
  assert.equal(d('Quad'), '1234567890123');
  assert.equal(d('Multi'), 'one\ntwo');
  assert.equal(d('Ünïcode'), 'wide name');
  const big = k.value('Big')!.data();
  assert.equal(big.length, 40000);
  for (let i = 0; i < big.length; i += 997) assert.equal(big[i], (i * 7) & 0xff);
  assert.equal(k.value('Big')!.dataNote, '');
});

test('clean hive is not dirty and has a valid checksum', () => {
  const hive = new Hive(load('clean.hiv'));
  assert.equal(hive.base.checksumOk, true);
  assert.equal(hive.base.dirty, false);
  assert.equal(hive.warnings.length, 0);
});

test('deleted key and its value are recovered', () => {
  const hive = new Hive(load('clean.hiv'));
  const scan = scanDeleted(hive);
  const dk = scan.keys.find((k) => k.name === 'DeletedKey');
  assert.ok(dk, 'DeletedKey recovered');
  assert.equal(dk.deleted, true);
  assert.equal(dk.path, 'DeletedKey');
  const v = dk.value('GoneValue')!;
  assert.equal(decodeValue(v.type, v.data()).full, 'deleted data');
  assert.equal(v.dataNote, '');
  // Live keys must never be reported as deleted.
  assert.ok(!scan.keys.some((k) => k.name === 'Vendor'));
});

test('transaction log is applied to a copy and the original stays unchanged', () => {
  const hiveBytes = load('dirty.hiv');
  const logBytes = load('dirty.hiv.LOG1');
  const before = [sha(hiveBytes), sha(logBytes)];
  const raw = new Hive(hiveBytes);
  assert.equal(raw.base.dirty, true);
  const marker = (h: Hive) => decodeValue(1, h.get('System')!.value('Marker')!.data()).full;
  assert.equal(marker(raw), 'before');

  const res = applyTransactionLogs(hiveBytes, [{ name: 'dirty.hiv.LOG1', bytes: logBytes }]);
  assert.equal(res.applied, true, res.messages.join('; '));
  assert.equal(res.entriesApplied, 1);
  assert.deepEqual(res.logsUsed, ['dirty.hiv.LOG1']);
  const fixed = new Hive(res.bytes!);
  assert.equal(marker(fixed), 'after!');
  assert.equal(fixed.base.dirty, false);
  assert.equal(fixed.base.checksumOk, true);

  assert.deepEqual([sha(hiveBytes), sha(logBytes)], before, 'inputs untouched');
  assert.equal(marker(raw), 'before', 'raw view still shows the file as it is');
});

test('a log entry that fails its hash check is not applied', () => {
  const hiveBytes = load('dirty.hiv');
  const logBytes = load('dirty.hiv.LOG1').slice();
  logBytes[512 + 40 + 8 + 100] ^= 0xff; // damage a dirty page byte
  const res = applyTransactionLogs(hiveBytes, [{ name: 'bad.LOG1', bytes: logBytes }]);
  assert.equal(res.applied, false);
  assert.match(res.reports[0].note, /hash check/);
});

test('a clean hive does not need its logs', () => {
  const res = applyTransactionLogs(load('clean.hiv'), [{ name: 'x.LOG1', bytes: load('dirty.hiv.LOG1') }]);
  assert.equal(res.applied, false);
  assert.match(res.messages[0], /not dirty/);
});

async function openAll(names: string[]): Promise<OpenedArtifact[]> {
  const files = names.map((n) => fromBytes(n, load(n), `case/${n}`));
  const res = await loadEvidence([registryPlugin], files);
  assert.deepEqual(res.errors, []);
  return res.opened;
}

function bookmark(art: OpenedArtifact, id: string): ResultTable {
  const b = art.bookmarks().find((x) => x.id === id);
  assert.ok(b, `bookmark ${id}`);
  return b.run();
}

test('loader pairs a hive with its log, applies it and verifies hashes', async () => {
  const [art] = await openAll(['dirty.hiv', 'dirty.hiv.LOG1']);
  assert.equal(art.sources.length, 2);
  assert.ok(art.sources.every((s) => s.unchanged === true));
  assert.equal(art.activeView, 'applied');
  assert.ok(art.status().some((s) => /logs applied/.test(s.label)));
  art.setView!('raw');
  assert.ok(art.status().some((s) => /raw file/.test(s.label)));
});

test('loader skips files that are not hives', async () => {
  const files = [fromBytes('notes.txt', new TextEncoder().encode('hello world, not a hive'.repeat(40)))];
  const res = await loadEvidence([registryPlugin], files);
  assert.equal(res.opened.length, 0);
  assert.equal(res.skipped.length, 1);
});

test('NTUSER bookmarks', async () => {
  const [art] = await openAll(['NTUSER.DAT']);
  const rd = bookmark(art, 'ntuser.recentdocs');
  assert.deepEqual(rd.rows.filter((r) => r.cells.group === '(all)').map((r) => r.cells.name), ['new.docx', 'old.txt']);
  const ua = bookmark(art, 'ntuser.userassist');
  assert.equal(ua.rows[0].cells.program, '%SystemRoot%\\System32\\notepad.exe');
  assert.equal(ua.rows[0].cells.runs, '5');
  assert.equal(ua.rows[0].cells.lastRun, '2022-06-18 04:26:40.0000000');
  assert.equal(ua.rows[0].cells.focusTime, '0h 1m 5s');
  assert.deepEqual(bookmark(art, 'ntuser.typedpaths').rows.map((r) => r.cells.entry), ['C:\\Evidence', '\\\\server\\share']);
  assert.deepEqual(bookmark(art, 'ntuser.wordwheel').rows.map((r) => r.cells.entry), ['secret plans']);
  assert.equal(bookmark(art, 'ntuser.run').rows[0].cells.command, 'C:\\Users\\u\\AppData\\upd.exe');
  // Every row links back into the tree.
  for (const r of rd.rows) assert.ok(art.findNode(r.goto!.nodeId));
});

test('SYSTEM bookmarks', async () => {
  const [art] = await openAll(['SYSTEM']);
  const us = bookmark(art, 'system.usbstor').rows[0].cells;
  assert.equal(us.vendor, 'Kingston');
  assert.equal(us.product, 'DataTraveler');
  assert.equal(us.serial, 'ABC123&0');
  assert.equal(us.mounted, 'E:');
  assert.equal(us.firstInstall, '2022-06-18 04:26:40.0000000');
  assert.equal(us.lastArrival, '2022-06-18 04:26:41.0000000');
  assert.equal(us.lastRemoval, '2022-06-18 04:26:42.0000000');
  const u = bookmark(art, 'system.usb').rows[0].cells;
  assert.equal(u.vid, '0951');
  assert.equal(u.description, 'USB Mass Storage Device');
  const md = bookmark(art, 'system.mounteddevices').rows;
  assert.equal(md.find((r) => r.cells.name === '\\DosDevices\\C:')!.cells.kind, 'MBR disk');
  assert.equal(bookmark(art, 'system.computername').rows[0].cells.value, 'WORKSTATION-7');
  const tz = bookmark(art, 'system.timezone').rows;
  assert.equal(tz.find((r) => r.cells.property === 'Time zone')!.cells.value, 'Pakistan Standard Time');
  assert.equal(tz.find((r) => r.cells.property === 'Bias')!.cells.value, '-300 minutes (UTC+05:00)');
  const net = bookmark(art, 'system.network').rows[0].cells;
  assert.equal(net.ip, '192.168.1.20');
  assert.equal(net.leaseObtained, '2023-11-14 22:13:20');
});

test('SOFTWARE bookmarks', async () => {
  const [art] = await openAll(['SOFTWARE']);
  const app = bookmark(art, 'software.installed').rows[0].cells;
  assert.equal(app.name, '7-Zip 23.01');
  assert.equal(app.installDate, '2024-01-05');
  const os = bookmark(art, 'software.osversion');
  assert.equal(os.rows.find((r) => r.cells.property === 'Build')!.cells.value, '22631');
  assert.ok(os.notes!.some((n) => /Windows 11/.test(n)));
  assert.equal(bookmark(art, 'software.run').rows[0].cells.name, 'SecurityHealth');
});

test('SAM bookmarks', async () => {
  const [art] = await openAll(['SAM']);
  const u = bookmark(art, 'sam.users').rows[0].cells;
  assert.equal(u.rid, '1001');
  assert.equal(u.user, 'analyst');
  assert.equal(u.fullName, 'Case Analyst');
  assert.equal(u.lastLogin, '2022-06-18 04:26:40.0000000');
  assert.equal(u.expires, 'Never');
  assert.equal(u.logins, '17');
  assert.equal(u.failed, '2');
  assert.equal(u.flags, 'Normal user account, Password does not expire');
});

test('search finds keys, value names and string data', async () => {
  const [art] = await openAll(['clean.hiv']);
  assert.ok(art.search('vendor', 50).some((h) => h.match === 'Key name'));
  assert.ok(art.search('app.exe', 50).some((h) => h.where.endsWith('\\Path')));
});

test('each hive gets a category for the sidebar toggles', async () => {
  const arts = await openAll(['SAM', 'SOFTWARE', 'SYSTEM', 'NTUSER.DAT', 'clean.hiv']);
  assert.deepEqual(arts.map((a) => a.category), ['SAM', 'SOFTWARE', 'SYSTEM', 'NTUSER', 'Other']);
});

test('a hive, its .SAV backup and its logs are grouped into one entry', async () => {
  const files = [
    fromBytes('SOFTWARE', load('SOFTWARE'), 'case/config/SOFTWARE'),
    fromBytes('SOFTWARE.SAV', load('SOFTWARE'), 'case/config/SOFTWARE.SAV'),
    fromBytes('dirty.hiv', load('dirty.hiv'), 'case/config/dirty.hiv'),
    fromBytes('dirty.hiv.LOG1', load('dirty.hiv.LOG1'), 'case/config/dirty.hiv.LOG1'),
    fromBytes('SOFTWARE.SAV', load('SOFTWARE'), 'case/other/SOFTWARE.SAV'),
  ];
  const res = await loadEvidence([registryPlugin], files);
  assert.deepEqual(res.errors, []);
  assert.equal(res.opened.length, 3);
  const [sw, dirty, savOnly] = res.opened;
  assert.equal(sw.title, 'SOFTWARE');
  assert.deepEqual(sw.sources.map((s) => s.role), ['Hive', 'Setup backup (.SAV)']);
  assert.deepEqual(sw.views!.map((v) => v.id), ['raw', 'sav']);
  sw.setView!('sav');
  assert.ok(sw.status().some((s) => /setup backup/.test(s.label)));
  assert.equal(bookmark(sw, 'software.installed').rows[0].cells.name, '7-Zip 23.01');
  assert.deepEqual(dirty.views!.map((v) => v.id), ['applied', 'raw']);
  assert.equal(savOnly.title, 'SOFTWARE.SAV (setup backup)');
  assert.equal(savOnly.category, 'SOFTWARE');
  assert.equal(savOnly.views, undefined);
});

test('root key is labelled with the hive name', async () => {
  const [art] = await openAll(['SYSTEM']);
  const root = art.roots()[0];
  assert.equal(root.label, 'SYSTEM (root)');
  assert.match(root.table().subtitle!, /stored root key name "ROOT"/);
});
