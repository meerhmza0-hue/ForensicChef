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
import { hashPresent } from '../src/plugins/registry/bookmarks/sam';
import { hasHidden, revealText, splitHidden } from '../src/core/hidden';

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
  const us = bookmark(art, 'system.usbstor').rows.find((r) => r.cells.vendor === 'Kingston')!.cells;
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
  assert.equal(md.find((r) => r.cells.name === '\\DosDevices\\T:')!.cells.kind, 'TrueCrypt volume');
  const card = bookmark(art, 'system.usbstor').rows.find((r) => r.cells.product === 'Multi-Card')!.cells;
  assert.equal(card.pip, '7&24e8d74f&0');
  assert.equal(card.mounted, 'F:');
  assert.ok(!bookmark(art, 'system.usbstor').notes!.some((n) => /0066 \/ 0067/.test(n)), 'no old-system note when a device has 0066');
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
  assert.equal(u.password, 'Yes');
  assert.ok(u.keyWrite);
  const t = bookmark(art, 'sam.users');
  assert.equal(t.columns.find((c) => c.key === 'created')!.label, 'Created or last renamed (UTC)');
  assert.equal(t.rows.find((r) => r.cells.user === 'nopass')!.cells.password, 'No');
  assert.ok(t.notes!.some((n) => /does not mean the account has no password/.test(n)));
});

test('SAM password-set check reads only the hash entry sizes', () => {
  const v = (entryLen: number, blob: Uint8Array) => {
    const b = new Uint8Array(0xcc + blob.length);
    const dv = new DataView(b.buffer);
    dv.setUint32(0xa8, 0, true);
    dv.setUint32(0xac, entryLen, true);
    b.set(blob, 0xcc);
    return b;
  };
  const hdr = (rev: number, len: number) => { const x = new Uint8Array(len); new DataView(x.buffer).setUint16(2, rev, true); return x; };
  assert.equal(hashPresent(v(0x14, hdr(1, 0x14)), 0xa8), 'Yes');
  assert.equal(hashPresent(v(4, hdr(1, 4)), 0xa8), 'No');
  assert.equal(hashPresent(v(0x38, hdr(2, 0x38)), 0xa8), 'Yes');
  assert.equal(hashPresent(v(0x18, hdr(2, 0x18)), 0xa8), 'No');
  assert.equal(hashPresent(v(0, new Uint8Array(0)), 0xa8), 'No');
  assert.equal(hashPresent(v(0x14, hdr(7, 0x14)), 0xa8), '', 'unknown revision is not guessed');
  assert.equal(hashPresent(v(0x40, hdr(2, 0x10)), 0xa8), '', 'entry past the end of V');
});

test('hidden characters are found and shown as markers', () => {
  assert.equal(hasHidden('Run'), false);
  assert.equal(hasHidden('svc\u202Eexe.txt'), true);
  assert.equal(revealText('a\u00A0b\u202Ec'), 'a\u27e8U+00A0\u27e9b\u27e8U+202E\u27e9c');
  assert.equal(revealText('line1\nline2\tend'), 'line1\nline2\tend');
  assert.deepEqual(splitHidden('\u200Bx').map((p) => p.hidden), [true, false]);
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

test('Tier A SYSTEM bookmarks', async () => {
  const [art] = await openAll(['SYSTEM']);
  const shim = bookmark(art, 'system.shimcache');
  assert.deepEqual(shim.rows.map((r) => r.cells.path), ['C:\\Tools\\mimikatz.exe', 'C:\\Windows\\notepad.exe']);
  assert.equal(shim.rows[0].cells.lastModified, '2022-06-18 04:26:47.0000000');
  assert.ok(shim.notes!.some((n) => /Windows 10\/11, 2 entries/.test(n)));
  const bam = bookmark(art, 'system.bam').rows;
  assert.equal(bam.length, 1);
  assert.equal(bam[0].cells.program, '\\Device\\HarddiskVolume3\\Tools\\mimikatz.exe');
  assert.equal(bam[0].cells.lastRun, '2022-06-18 04:26:49.0000000');
  const svc = bookmark(art, 'system.services').rows.find((r) => r.cells.name === 'EvilSvc')!.cells;
  assert.equal(svc.start, 'Automatic');
  assert.equal(svc.type, 'Own process');
  assert.equal(svc.image, 'C:\\Windows\\Temp\\svc.exe');
  assert.equal(bookmark(art, 'system.shutdown').rows[0].cells.value, '2022-06-18 04:26:48.0000000');
  const share = bookmark(art, 'system.shares').rows[0].cells;
  assert.deepEqual([share.name, share.path, share.type, share.maxUses], ['Loot', 'C:\\Loot', 'Disk', 'Unlimited']);
  const bt = bookmark(art, 'system.bluetooth').rows[0].cells;
  assert.deepEqual([bt.address, bt.name, bt.lastSeen], ['A1:B2:C3:D4:E5:F6', 'Galaxy Buds', '2022-06-18 04:26:41.0000000']);
  const ra = bookmark(art, 'system.remoteaccess').rows;
  const rdp = ra.find((r) => r.cells.setting === 'Remote Desktop')!;
  assert.equal(rdp.cells.meaning, 'Allowed');
  assert.equal(rdp.tone, 'warn');
  assert.equal(ra.find((r) => r.cells.setting === 'Network Level Authentication')!.cells.meaning, 'Not required');
  const fs = bookmark(art, 'system.filesystem').rows;
  assert.equal(fs.find((r) => r.cells.setting === 'NTFS last-access time updates')!.cells.meaning, 'Disabled (system managed)');
  assert.equal(fs.find((r) => r.cells.setting === 'Prefetch')!.cells.meaning, 'Disabled');
  assert.equal(bookmark(art, 'system.select').rows[0].cells.value, '1');
});

test('Tier A SOFTWARE bookmarks', async () => {
  const [art] = await openAll(['SOFTWARE']);
  const tasks = bookmark(art, 'software.tasks').rows;
  assert.equal(tasks.length, 2);
  // \Backup has an SD, so this hive writes SDs and \Updater without one is hidden.
  assert.equal(tasks.find((r) => r.cells.path === '\\Backup')!.cells.inTree, 'Yes');
  assert.equal(tasks.find((r) => r.cells.path === '\\Backup')!.cells.state, 'Disabled');
  const t = tasks.find((r) => r.cells.path === '\\Updater')!;
  assert.equal(t.cells.path, '\\Updater');
  assert.equal(t.cells.actions, 'C:\\Windows\\Temp\\beacon.exe -silent');
  assert.equal(t.cells.created, '2022-06-18 04:26:40.0000000');
  assert.equal(t.cells.lastRun, '2022-06-18 04:26:50.0000000');
  assert.equal(t.cells.state, 'Ready');
  assert.equal(t.cells.inTree, 'Hidden'); // Tree entry without SD
  assert.equal(t.tone, 'warn');
  const p = bookmark(art, 'software.profiles').rows[0].cells;
  assert.deepEqual([p.sid, p.path, p.loaded], ['S-1-5-21-1-2-3-1001', 'C:\\Users\\analyst', '2022-06-18 04:26:40.0000000']);
  const logon = bookmark(art, 'software.logon').rows;
  assert.equal(logon.find((r) => r.cells.property === 'Last logged-on user')!.cells.value, '.\\analyst');
  assert.equal(logon.find((r) => r.cells.property === 'Shell')!.tone, 'warn');
  assert.match(logon.find((r) => r.cells.property === 'Stored auto-logon password')!.cells.value, /^Present \(7 characters/);
  const net = bookmark(art, 'software.networklist').rows[0].cells;
  assert.deepEqual([net.name, net.type, net.category, net.firstConnected, net.lastConnected, net.gateway], ['CoffeeShop WiFi', 'Wireless', 'Public', '2024-03-01 09:15:00.000', '2024-03-02 18:30:05.000', '00:11:22:AA:BB:CC']);
  const ifeo = bookmark(art, 'software.ifeo').rows;
  assert.equal(ifeo.length, 1);
  assert.deepEqual([ifeo[0].cells.program, ifeo[0].cells.value], ['sethc.exe', 'C:\\Windows\\System32\\cmd.exe']);
  const sa = bookmark(art, 'software.startupapproved').rows[0].cells;
  assert.deepEqual([sa.name, sa.state], ['SecurityHealth', 'Enabled']);
  const def = bookmark(art, 'software.defender').rows[0];
  assert.deepEqual([def.cells.area, def.cells.setting], ['Exclusions\\Paths', 'C:\\Windows\\Temp']);
  assert.equal(def.tone, 'warn');
});

test('Tier A NTUSER bookmarks', async () => {
  const [art] = await openAll(['NTUSER.DAT']);
  assert.deepEqual(bookmark(art, 'ntuser.runmru').rows.map((r) => r.cells.command), ['powershell -ep bypass', 'cmd']);
  const urls = bookmark(art, 'ntuser.typedurls').rows;
  assert.deepEqual(urls.map((r) => r.cells.url), ['https://example.org/upload', 'C:\\Temp']);
  assert.equal(urls[0].cells.typed, '2022-06-18 04:26:46.0000000');
  assert.ok(urls[0].cells.lastWrite, 'url1 carries the key last write');
  assert.equal(urls[1].cells.lastWrite, '');
  const dlg = bookmark(art, 'ntuser.comdlg32').rows;
  assert.equal(dlg.find((r) => r.cells.list === 'Opened / saved')!.cells.path, 'C:\\Evidence\\report final.docx');
  const lv = dlg.find((r) => r.cells.list === 'Last folder per program')!.cells;
  assert.deepEqual([lv.program, lv.path], ['WINWORD.EXE', 'D:\\Cases']);
  assert.equal(dlg.find((r) => r.cells.list === 'Programs that used a dialog')!.cells.program, 'notepad.exe');
  const mp = bookmark(art, 'ntuser.mountpoints2').rows;
  assert.deepEqual(mp.map((r) => [r.cells.kind, r.cells.name]), [['Network share', '\\\\fileserver\\evidence'], ['Volume GUID', '{aaaaaaaa-1111-2222-3333-444444444444}']]);
  const rdp = bookmark(art, 'ntuser.rdp').rows;
  assert.deepEqual(rdp.map((r) => r.cells.server), ['10.0.0.5', 'dc01.corp.local', '10.0.0.5']);
  assert.equal(rdp[2].cells.user, 'CORP\\admin');
  const mru = bookmark(art, 'ntuser.officemru').rows[0].cells;
  assert.equal(mru.path, 'C:\\Users\\u\\Documents\\plan.docx');
  assert.equal(mru.time, filetimeToString(0x01d8836a1c9d8000n));
  const trust = bookmark(art, 'ntuser.officetrust').rows[0];
  assert.equal(trust.cells.document, '%USERPROFILE%\\Downloads\\invoice.docm');
  assert.equal(trust.cells.action, 'Enabled content (macros)');
  assert.equal(bookmark(art, 'ntuser.officeidentity').rows[0].cells.email, 'john@example.org');
  const sa = bookmark(art, 'ntuser.startupapproved').rows;
  const upd = sa.find((r) => r.cells.name === 'Updater')!.cells;
  assert.deepEqual([upd.state, upd.disabledAt], ['Disabled', '2022-06-18 04:26:45.0000000']);
  assert.equal(sa.find((r) => r.cells.name === 'OneDrive')!.cells.state, 'Enabled');
  assert.equal(bookmark(art, 'ntuser.sysinternals').rows[0].cells.tool, 'PsExec');
  const sf = bookmark(art, 'ntuser.shellfolders').rows;
  assert.equal(sf.find((r) => r.cells.folder === 'Personal')!.tone, 'warn');
  assert.equal(sf.find((r) => r.cells.folder === 'Desktop')!.tone, undefined);
});

test('every bookmark runs on every fixture hive without throwing and has a section', async () => {
  for (const f of ['NTUSER.DAT', 'SYSTEM', 'SOFTWARE', 'SAM']) {
    const [art] = await openAll([f]);
    for (const b of art.bookmarks()) {
      assert.ok(b.section, `${b.id} has a section`);
      const t = b.run();
      assert.ok(Array.isArray(t.rows), b.id);
      for (const r of t.rows) assert.ok(r.goto, `${b.id}: row links to the tree`);
    }
  }
});

test('ShimCache decoder handles the Windows 7 64-bit and 8.1 formats', async () => {
  const { parseShimCache } = await import('../src/plugins/registry/bookmarks/shimcache');
  // Windows 7 x64: header 128, one 48-byte entry, path after the table.
  const path = Buffer.from('C:\\a.exe', 'utf16le');
  const w7 = new Uint8Array(128 + 48 + path.length);
  const v = new DataView(w7.buffer);
  v.setUint32(0, 0xbadc0fee, true);
  v.setUint32(4, 1, true);
  v.setUint16(128, path.length, true);
  v.setUint16(130, path.length, true);
  v.setBigUint64(136, BigInt(128 + 48), true);
  v.setBigUint64(144, 133000000000000000n, true);
  v.setUint32(152, 2, true); // executed
  w7.set(path, 128 + 48);
  const r7 = parseShimCache(w7);
  assert.equal(r7.format, 'Windows 7 / Server 2008 R2 (64-bit)');
  assert.deepEqual([r7.entries[0].path, r7.entries[0].executed, r7.entries[0].lastModified], ['C:\\a.exe', 'Yes', '2022-06-18 04:26:40.0000000']);
  // Windows 8.1: header 0x80, "10ts" entries with a package name and flags.
  const body = Buffer.concat([u16le(path.length), path, u16le(0), u32le(0), u32le(0), u64le(133000000000000000n), u32le(0)]);
  const w81 = Buffer.concat([Buffer.concat([u32le(0x80), Buffer.alloc(0x7c)]), Buffer.from('10ts'), u32le(0), u32le(body.length), body]);
  const r81 = parseShimCache(new Uint8Array(w81));
  assert.equal(r81.format, 'Windows 8.1');
  assert.deepEqual([r81.entries[0].path, r81.entries[0].executed], ['C:\\a.exe', 'No']);
});

function u16le(n: number) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
function u32le(n: number) { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; }
function u64le(n: bigint) { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; }

test('Persistence bookmarks (handbook batch A)', async () => {
  const [sw, sys, nu] = await openAll(['SOFTWARE', 'SYSTEM', 'NTUSER.DAT']);
  // Shim databases: Custom joined to InstalledSDB, orphan database listed too.
  const sdb = bookmark(sw, 'software.shimdb').rows;
  assert.equal(sdb.length, 2);
  assert.deepEqual([sdb[0].cells.program, sdb[0].cells.path, sdb[0].cells.description, sdb[0].tone], ['notepad.exe', 'C:\\Windows\\AppPatch\\Custom\\evil.sdb', 'Fix it', 'warn']);
  assert.equal(sdb[0].cells.installed, '2022-06-18 04:26:51.0000000');
  assert.equal(sdb[1].cells.path, 'C:\\Windows\\AppPatch\\Custom\\orphan.sdb');
  const sdbCol = bookmark(sw, 'software.shimdb').columns.find((c) => c.key === 'installed')!;
  assert.ok(!/\((utc|local|no time zone)/i.test(sdbCol.label), 'install stamp carries no time zone claim');
  // AppInit_DLLs.
  const ai = bookmark(sw, 'software.appinit').rows;
  assert.equal(ai.find((r) => r.cells.setting.startsWith('AppInit_DLLs'))!.cells.value, 'C:\\Windows\\Temp\\hook.dll');
  assert.equal(ai.find((r) => r.cells.setting.startsWith('LoadAppInit_DLLs'))!.cells.value, '1 (Yes)');
  // Winlogon Notify.
  const nt = bookmark(sw, 'software.winlogonnotify').rows[0].cells;
  assert.deepEqual([nt.name, nt.dll, nt.events], ['evilnotify', 'C:\\Windows\\Temp\\n.dll', 'Logon=WLEventLogon']);
  // Shell extensions joined to CLSID, path-less first and flagged.
  const se = bookmark(sw, 'software.shellext').rows;
  assert.deepEqual(se.map((r) => [r.cells.dll, r.cells.explicit, r.tone ?? '']), [['ntshrui.dll', 'No', 'warn'], ['C:\\Windows\\System32\\shdocvw.dll', 'Yes', '']]);
  assert.equal(se[1].cells.name, 'Full path extension');
  // BHO.
  const b = bookmark(sw, 'software.bho').rows[0].cells;
  assert.deepEqual([b.name, b.dll], ['Toolbar Helper', 'C:\\ProgramData\\tb\\bho.dll']);
  // Svchost.
  const sv = bookmark(sw, 'software.svchost').rows.find((r) => r.cells.group === 'netsvcs')!.cells;
  assert.deepEqual([sv.services, sv.count], ['BITS, EvilSvc', '2']);
  // Run key note for "!" RunOnce.
  assert.ok((bookmark(nu, 'ntuser.run').notes ?? []).some((n) => n.includes('starts with "!"') && n.startsWith('At least one')));
  assert.ok(!(bookmark(sw, 'software.run').notes ?? []).some((n) => n.startsWith('At least one')));
  // NTUSER load/run.
  const lr = bookmark(nu, 'ntuser.loadrun').rows;
  assert.deepEqual(lr.map((r) => [r.cells.name, r.cells.value, r.tone ?? '']), [['load', 'C:\\Users\\u\\AppData\\load.exe', 'warn'], ['run', '', '']]);
  // LEGACY_*.
  const lg = bookmark(sys, 'system.legacy').rows[0].cells;
  assert.deepEqual([lg.name, lg.service, lg.first, lg.last], ['EVILSVC', 'EvilSvc', '2022-06-18 04:26:40.5000000', '2022-06-18 04:26:52.0000000']);
  // Persistent routes.
  const rt = bookmark(sys, 'system.routes').rows[0].cells;
  assert.deepEqual([rt.dest, rt.mask, rt.gateway, rt.metric], ['10.9.0.0', '255.255.0.0', '192.168.1.254', '1']);
  // Services diff: changed image path, only-in-current, only-in-other.
  const d = bookmark(sys, 'system.servicesdiff').rows;
  const img = d.find((r) => r.cells.service === 'EvilSvc' && r.cells.field === 'Image path')!;
  assert.deepEqual([img.cells.change, img.cells.current, img.cells.other, img.tone], ['Changed', 'C:\\Windows\\Temp\\svc.exe', 'C:\\Windows\\System32\\good.exe', 'warn']);
  assert.equal(d.find((r) => r.cells.service === 'EvilSvc' && r.cells.field === 'Start')!.cells.other, '3');
  assert.ok(d.some((r) => r.cells.service === 'OldSvc' && r.cells.change === 'Only in ControlSet002'));
  assert.ok(d.some((r) => r.cells.service === 'bam' && r.cells.change === 'Only in ControlSet001'));
  // Every row links into the tree.
  for (const art of [sw, sys, nu]) {
    for (const bm of art.bookmarks().filter((x) => /shimdb|appinit|winlogonnotify|shellext|bho|svchost|legacy|routes|servicesdiff|loadrun/.test(x.id))) {
      for (const r of bm.run().rows) assert.ok(art.findNode(r.goto!.nodeId), `${bm.id} ${r.key}`);
    }
  }
});

test('User activity and account bookmarks (handbook batch B)', async () => {
  const [nu, sw, sam] = await openAll(['NTUSER.DAT', 'SOFTWARE', 'SAM']);
  // Adobe: c1, c2, c10 in numeric order; sDate tagged by its own text.
  const ad = bookmark(nu, 'ntuser.adobe').rows;
  assert.deepEqual(ad.map((r) => r.cells.entry), ['c1', 'c2', 'c10']);
  assert.deepEqual([ad[0].cells.file, ad[0].cells.pages, ad[0].cells.size, ad[0].cells.sDate], ['/C/Users/u/Downloads/invoice.pdf', '3', '52011', "D:20240301091500+05'00'"]);
  assert.equal(ad[1].cells.file, '/C/Users/u/old.pdf', 'UTF-16 text in a binary value');
  assert.deepEqual(ad.map((r) => r.cellTz?.sDate), ['offset', 'utc', 'none']);
  // Paint MRU: File1 newest, key time on that row only.
  const ap = bookmark(nu, 'ntuser.applets').rows;
  assert.deepEqual(ap.map((r) => [r.cells.name, r.cells.entry, r.cells.lastWrite !== '']), [['File1', 'C:\\Users\\u\\Pictures\\new.png', true], ['File2', 'C:\\Users\\u\\Pictures\\old.png', false]]);
  const ac = bookmark(nu, 'ntuser.acmru').rows;
  assert.deepEqual(ac.map((r) => [r.cells.source, r.cells.entry]), [['5603 (Files or folders search)', 'passwords.xls'], ['5603 (Files or folders search)', 'budget']]);
  assert.equal(bookmark(nu, 'ntuser.vnc').rows.find((r) => r.cells.name === '00')!.cells.entry, '10.0.0.9:1');
  const oa = bookmark(nu, 'ntuser.officeaddins').rows[0].cells;
  assert.deepEqual([oa.app, oa.progId, oa.name, oa.loadBehavior], ['Word', 'Evil.Connect', 'Evil Connect', '3']);
  assert.equal(bookmark(sw, 'software.officeaddins').rows[0].cells.manifest, 'file:///C:/addins/m.vsto|vstolocal');
  // Audio registrations.
  const au = bookmark(nu, 'ntuser.audio').rows[0].cells;
  assert.deepEqual([au.program, au.input], ['\\Device\\TrueCryptVolumeP\\Tor\\App\\Firefox\\firefox.exe', '{00000000-0000-0000-0000-000000000000}']);
  assert.equal(au.output, '{0.0.0.00000000}.{e64c029e-480d-424c-a775-2fd663e1442f}');
  // UserAssist settings notes.
  const uan = bookmark(nu, 'ntuser.userassist').notes ?? [];
  assert.ok(uan.some((n) => n.startsWith('UserAssist\\Settings NoLog = 1')));
  assert.ok(uan.some((n) => n.startsWith('Policies\\Explorer NoInstrumentation = 1')));
  assert.ok(!uan.some((n) => n.includes('NoEncrypt')));
  // SOFTWARE.
  const ld = bookmark(sw, 'software.landesk').rows[0].cells;
  assert.deepEqual([ld.program, ld.user, ld.runs, ld.first, ld.last], ['C:/Tools/nc.exe', 'CORP\\admin', '4', '2022-06-18 04:26:40.0000000', '2022-06-18 04:26:53.0000000']);
  assert.ok(!bookmark(sw, 'software.landesk').columns.some((c) => /First|Last Started/.test(c.label) && /\((utc|local|no time zone)/i.test(c.label)));
  assert.deepEqual(Object.values(bookmark(sw, 'software.networkcards').rows[0].cells).slice(0, 3), ['7', 'Intel(R) PRO/1000 MT', '{11111111-2222-3333-4444-555555555555}']);
  assert.equal(bookmark(sw, 'software.osversion').rows.find((r) => r.cells.property.startsWith('Service pack'))!.cells.value, 'Service Pack 1');
  // SAM: hint, deleted user, groups.
  const us = bookmark(sam, 'sam.users').rows;
  assert.equal(us.find((r) => r.cells.user === 'analyst')!.cells.hint, 'my dog');
  const del = us.find((r) => r.cells.rid === '1003')!;
  assert.deepEqual([del.cells.user, del.cells.state, del.tone], ['olduser', 'Deleted (recovered)', 'deleted']);
  assert.ok(sam.findNode(del.goto!.nodeId));
  const gr = bookmark(sam, 'sam.groups').rows;
  const adm = gr.find((r) => r.cells.group === 'Administrators')!;
  assert.deepEqual([adm.cells.domain, adm.cells.rid, adm.cells.count, adm.tone], ['Builtin', '544', '3', 'warn']);
  assert.equal(adm.cells.members, 'S-1-5-21-1-2-3-500, analyst (S-1-5-21-1-2-3-1001), S-1-5-21-9-9-9-1105');
  assert.ok((bookmark(sam, 'sam.groups').notes ?? [])[0].includes('S-1-5-21-1-2-3;'));
  assert.equal(gr.find((r) => r.cells.group === 'Remote Desktop Users')!.cells.count, '0');
  for (const a of [nu, sw]) {
    for (const bm of a.bookmarks().filter((x) => /adobe|applets|acmru|vnc|officeaddins|audio|landesk|networkcards/.test(x.id))) {
      for (const r of bm.run().rows) assert.ok(a.findNode(r.goto!.nodeId), `${bm.id} ${r.key}`);
    }
  }
});

test('Settings, hive-wide checks and value slack (handbook batch C)', async () => {
  const [sys, sw, nu] = await openAll(['SYSTEM', 'SOFTWARE', 'NTUSER.DAT']);
  const ev = bookmark(sys, 'system.evidencesettings').rows;
  const get = (label: string) => ev.find((r) => r.cells.setting === label)!;
  assert.deepEqual([get('Hibernation').cells.value, get('Hibernation').cells.meaning, get('Hibernation').tone], ['0x00000000 (0)', 'Off', 'warn']);
  assert.equal(get('Crash dump type').cells.meaning, 'None');
  assert.equal(get('File name tunnelling (max entries)').cells.meaning, 'Off');
  assert.deepEqual([get('Firewall: PublicProfile').cells.meaning, get('Firewall: PublicProfile').tone], ['Off', 'warn']);
  assert.equal(get('Firewall: StandardProfile').cells.meaning, 'On');
  assert.equal(get('Firewall exception: StandardProfile').cells.value, 'C:\\Windows\\Temp\\svc.exe:*:Enabled:svc');
  assert.deepEqual(bookmark(sys, 'system.knowndlls').rows.map((r) => r.cells.dll), ['kernel32.dll', 'ntdll.dll']);
  // Recycle Bin bypass.
  const rb = bookmark(nu, 'ntuser.recyclesettings').rows;
  assert.deepEqual(rb.map((r) => [r.cells.setting, r.cells.value, r.tone]), [['NukeOnDelete', '1', 'warn'], ['NoRecycleFiles', '1', 'warn']]);
  // Hive-wide checks.
  const ck = bookmark(sw, 'software.checks').rows;
  const find = (check: string) => ck.filter((r) => r.cells.check.startsWith(check));
  assert.equal(find('Hidden characters in value name')[0].cells.value, 'Up⟨U+202E⟩date');
  assert.equal(find('Data starts with MZ')[0].cells.value, 'Blob');
  assert.equal(find('Text holds a Base64 program')[0].cells.value, 'Packed');
  assert.ok(find('Script or command text').some((r) => r.cells.detail === 'powershell -enc SQBFAFgA' && !r.tone));
  const big = find('Binary value of 4096 bytes');
  assert.deepEqual(big.map((r) => [r.cells.value, r.cells.size]), [['BigCfg', '5000']]);
  assert.equal(ck[0].tone, 'warn', 'highlighted rows first');
  for (const r of ck) assert.ok(sw.findNode(r.goto!.nodeId));
  assert.equal(bookmark(sys, 'system.checks').rows.filter((r) => r.tone === 'warn').length, 0);
  // Value slack: a 64-byte string in a 72-byte cell (68 data bytes) leaves 4 bytes.
  const hive = new Hive(new Uint8Array(readFileSync(join(FIX, 'clean.hiv'))));
  const v = hive.get('Software\\Vendor')!.value('Path')!;
  assert.equal(v.size, 64);
  assert.equal(v.slack().length, 4);
  assert.equal(hive.get('Software\\Vendor')!.value('Count')!.slack().length, 0, 'inline data has no slack');
  assert.equal(hive.get('Software\\Vendor')!.value('Big')!.slack().length, 0, 'big data is not checked for slack');
});
